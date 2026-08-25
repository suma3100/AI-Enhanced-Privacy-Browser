const fs = require('fs');
const { ethers } = require('ethers');
const { readBlockchainAuditConfig } = require('./blockchainAuditConfig');

const ADAPTER_ERROR_CODES = Object.freeze({
  CHAIN_UNAVAILABLE: 'CHAIN_UNAVAILABLE',
  INVALID_CONFIGURATION: 'INVALID_CONFIGURATION',
  INVALID_EVENT_KEY: 'INVALID_EVENT_KEY',
  INVALID_EVENT_HASH: 'INVALID_EVENT_HASH',
  CONTRACT_NOT_DEPLOYED: 'CONTRACT_NOT_DEPLOYED',
  CONTRACT_UNAVAILABLE: 'CONTRACT_UNAVAILABLE',
  ANCHOR_NOT_FOUND: 'ANCHOR_NOT_FOUND',
  DUPLICATE_ANCHOR: 'DUPLICATE_ANCHOR',
  UNAUTHORIZED_WRITER: 'UNAUTHORIZED_WRITER',
  TRANSACTION_FAILED: 'TRANSACTION_FAILED',
  READ_FAILED: 'READ_FAILED',
  UNKNOWN_BLOCKCHAIN_ERROR: 'UNKNOWN_BLOCKCHAIN_ERROR'
});

const LOWERCASE_SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;
const CONTRACT_ERROR_SELECTORS = Object.freeze({
  AuditProofAlreadyExists: ethers.id('AuditProofAlreadyExists(bytes32)').slice(0, 10),
  NotAuthorizedWriter: ethers.id('NotAuthorizedWriter()').slice(0, 10),
  AuditProofNotFound: ethers.id('AuditProofNotFound(bytes32)').slice(0, 10)
});

function safeFailure(code, message, details) {
  return {
    ok: false,
    code,
    message,
    details
  };
}

function normalizeBytes32Hex(value, fieldName, errorCode) {
  if (typeof value !== 'string' || !LOWERCASE_SHA256_HEX_PATTERN.test(value)) {
    throw Object.assign(
      new Error(`${fieldName} must be a 64-character lowercase hexadecimal SHA-256 value`),
      { adapterCode: errorCode }
    );
  }

  return `0x${value}`;
}

function strip0xBytes32(value) {
  const normalized = String(value || '').toLowerCase();
  return normalized.startsWith('0x') ? normalized.slice(2) : normalized;
}

function isoUtcToUnixSeconds(value) {
  if (typeof value === 'number' || typeof value === 'bigint') {
    const integer = Number(value);
    if (!Number.isSafeInteger(integer) || integer <= 0) {
      throw new Error('occurredAt must be a positive safe integer Unix timestamp');
    }
    return integer;
  }

  if (typeof value !== 'string' || !value.endsWith('Z')) {
    throw new Error('occurredAt must be an ISO UTC timestamp ending in Z or Unix epoch seconds');
  }

  const millis = Date.parse(value);
  if (!Number.isFinite(millis)) {
    throw new Error('occurredAt must be a valid ISO UTC timestamp');
  }

  const seconds = Math.floor(millis / 1000);
  if (!Number.isSafeInteger(seconds) || seconds <= 0) {
    throw new Error('occurredAt timestamp is outside the supported range');
  }
  return seconds;
}

function loadContractAbi(artifactPath) {
  if (!artifactPath || typeof artifactPath !== 'string') {
    throw new Error('Contract artifact path is not configured');
  }

  const artifact = JSON.parse(fs.readFileSync(artifactPath, 'utf8'));
  if (!Array.isArray(artifact.abi)) {
    throw new Error('Contract artifact does not contain an ABI');
  }
  return artifact.abi;
}

function collectErrorValues(error, values = []) {
  if (!error || typeof error !== 'object') {
    return values;
  }

  for (const value of Object.values(error)) {
    if (typeof value === 'string') {
      values.push(value);
    } else if (value && typeof value === 'object') {
      collectErrorValues(value, values);
    }
  }

  return values;
}

function errorIncludesSelector(error, selector) {
  return collectErrorValues(error).some((value) => value.startsWith(selector));
}

function mapBlockchainError(error, fallbackCode) {
  const text = [
    error && error.adapterCode,
    error && error.shortMessage,
    error && error.reason,
    error && error.message
  ].filter(Boolean).join(' ');

  if (error && error.adapterCode) {
    return error.adapterCode;
  }
  if (/AuditProofAlreadyExists/.test(text) || errorIncludesSelector(error, CONTRACT_ERROR_SELECTORS.AuditProofAlreadyExists)) {
    return ADAPTER_ERROR_CODES.DUPLICATE_ANCHOR;
  }
  if (/NotAuthorizedWriter/.test(text) || errorIncludesSelector(error, CONTRACT_ERROR_SELECTORS.NotAuthorizedWriter)) {
    return ADAPTER_ERROR_CODES.UNAUTHORIZED_WRITER;
  }
  if (/AuditProofNotFound/.test(text) || errorIncludesSelector(error, CONTRACT_ERROR_SELECTORS.AuditProofNotFound)) {
    return ADAPTER_ERROR_CODES.ANCHOR_NOT_FOUND;
  }
  if (/ECONNREFUSED|network|failed to detect network|could not coalesce error|connect/i.test(text)) {
    return ADAPTER_ERROR_CODES.CHAIN_UNAVAILABLE;
  }
  if (/call revert exception|could not decode result data|no code/i.test(text)) {
    return ADAPTER_ERROR_CODES.CONTRACT_UNAVAILABLE;
  }

  return fallbackCode || ADAPTER_ERROR_CODES.UNKNOWN_BLOCKCHAIN_ERROR;
}

function createBlockchainAuditAdapter(options = {}) {
  const config = readBlockchainAuditConfig(options.config || options);
  let abi;
  let provider;
  let contract;
  let signerContract;

  function getProvider() {
    if (!provider) {
      provider = new ethers.JsonRpcProvider(config.rpcUrl);
    }
    return provider;
  }

  function getAbi() {
    if (!abi) {
      abi = loadContractAbi(config.contractArtifactPath);
    }
    return abi;
  }

  function validateContractAddress() {
    if (!ethers.isAddress(config.contractAddress)) {
      throw Object.assign(new Error('Audit contract address is not configured or invalid'), {
        adapterCode: ADAPTER_ERROR_CODES.INVALID_CONFIGURATION
      });
    }
    return config.contractAddress;
  }

  function getReadContract() {
    if (!contract) {
      contract = new ethers.Contract(validateContractAddress(), getAbi(), getProvider());
    }
    return contract;
  }

  function getSignerContract() {
    if (!config.writerPrivateKey) {
      throw Object.assign(new Error('Audit writer private key is not configured'), {
        adapterCode: ADAPTER_ERROR_CODES.INVALID_CONFIGURATION
      });
    }
    if (!signerContract) {
      const wallet = new ethers.Wallet(config.writerPrivateKey, getProvider());
      signerContract = new ethers.Contract(validateContractAddress(), getAbi(), wallet);
    }
    return signerContract;
  }

  async function connect() {
    try {
      const activeProvider = getProvider();
      const network = await activeProvider.getNetwork();
      const chainId = network.chainId.toString();
      const expectedChainId = config.expectedChainId ? String(config.expectedChainId) : '';

      if (expectedChainId && chainId !== expectedChainId) {
        return safeFailure(
          ADAPTER_ERROR_CODES.INVALID_CONFIGURATION,
          'Connected blockchain chain ID does not match SecureSphere audit configuration',
          { chainId, expectedChainId }
        );
      }

      return {
        ok: true,
        chainId,
        rpcUrl: config.rpcUrl,
        contractAddress: config.contractAddress || null
      };
    } catch (error) {
      return safeFailure(
        mapBlockchainError(error, ADAPTER_ERROR_CODES.CHAIN_UNAVAILABLE),
        'SecureSphere audit blockchain is unavailable'
      );
    }
  }

  async function loadContract() {
    const connection = await connect();
    if (!connection.ok) {
      return connection;
    }

    try {
      const contractAddress = validateContractAddress();
      const code = await getProvider().getCode(contractAddress);
      if (!code || code === '0x') {
        return safeFailure(
          ADAPTER_ERROR_CODES.CONTRACT_NOT_DEPLOYED,
          'SecureSphere audit contract is not deployed at the configured address',
          { contractAddress }
        );
      }

      getReadContract();
      return {
        ok: true,
        chainId: connection.chainId,
        contractAddress
      };
    } catch (error) {
      return safeFailure(
        mapBlockchainError(error, ADAPTER_ERROR_CODES.CONTRACT_UNAVAILABLE),
        'SecureSphere audit contract is unavailable'
      );
    }
  }

  async function hasAnchor(eventKey) {
    let eventKeyBytes32;
    try {
      eventKeyBytes32 = normalizeBytes32Hex(eventKey, 'eventKey', ADAPTER_ERROR_CODES.INVALID_EVENT_KEY);
    } catch (error) {
      return safeFailure(mapBlockchainError(error), error.message);
    }

    const loaded = await loadContract();
    if (!loaded.ok) {
      return loaded;
    }

    try {
      return {
        ok: true,
        exists: await getReadContract().hasAuditProof(eventKeyBytes32)
      };
    } catch (error) {
      return safeFailure(
        mapBlockchainError(error, ADAPTER_ERROR_CODES.READ_FAILED),
        'Failed to read SecureSphere audit proof existence'
      );
    }
  }

  async function getAnchor(eventKey) {
    let eventKeyBytes32;
    try {
      eventKeyBytes32 = normalizeBytes32Hex(eventKey, 'eventKey', ADAPTER_ERROR_CODES.INVALID_EVENT_KEY);
    } catch (error) {
      return safeFailure(mapBlockchainError(error), error.message);
    }

    const existsResult = await hasAnchor(eventKey);
    if (!existsResult.ok) {
      return existsResult;
    }
    if (!existsResult.exists) {
      return safeFailure(
        ADAPTER_ERROR_CODES.ANCHOR_NOT_FOUND,
        'SecureSphere audit proof was not found on the blockchain'
      );
    }

    try {
      const proof = await getReadContract().getAuditProof(eventKeyBytes32);
      return {
        ok: true,
        exists: true,
        proof: {
          eventKey: strip0xBytes32(proof.eventKey),
          eventHash: strip0xBytes32(proof.eventHash),
          eventTypeCode: Number(proof.eventTypeCode),
          schemaVersion: Number(proof.schemaVersion),
          occurredAt: Number(proof.occurredAt),
          sequence: Number(proof.sequence)
        },
        chainId: (await getProvider().getNetwork()).chainId.toString(),
        contractAddress: config.contractAddress
      };
    } catch (error) {
      return safeFailure(
        mapBlockchainError(error, ADAPTER_ERROR_CODES.READ_FAILED),
        'Failed to retrieve SecureSphere audit proof'
      );
    }
  }

  async function anchorProof({ eventKey, eventHash, eventTypeCode, schemaVersion, occurredAt }) {
    let proof;
    try {
      proof = {
        eventKey: normalizeBytes32Hex(eventKey, 'eventKey', ADAPTER_ERROR_CODES.INVALID_EVENT_KEY),
        eventHash: normalizeBytes32Hex(eventHash, 'eventHash', ADAPTER_ERROR_CODES.INVALID_EVENT_HASH),
        eventTypeCode: Number(eventTypeCode),
        schemaVersion: Number(schemaVersion),
        occurredAt: isoUtcToUnixSeconds(occurredAt)
      };

      if (!Number.isInteger(proof.eventTypeCode) || proof.eventTypeCode < 1 || proof.eventTypeCode > 8) {
        throw Object.assign(new Error('eventTypeCode must be an integer from 1 through 8'), {
          adapterCode: ADAPTER_ERROR_CODES.INVALID_CONFIGURATION
        });
      }
      if (!Number.isInteger(proof.schemaVersion) || proof.schemaVersion < 1 || proof.schemaVersion > 65535) {
        throw Object.assign(new Error('schemaVersion must be an integer from 1 through 65535'), {
          adapterCode: ADAPTER_ERROR_CODES.INVALID_CONFIGURATION
        });
      }
    } catch (error) {
      return safeFailure(mapBlockchainError(error, ADAPTER_ERROR_CODES.INVALID_CONFIGURATION), error.message);
    }

    const loaded = await loadContract();
    if (!loaded.ok) {
      return loaded;
    }

    try {
      const tx = await getSignerContract().anchorAuditProof(
        proof.eventKey,
        proof.eventHash,
        proof.eventTypeCode,
        proof.schemaVersion,
        proof.occurredAt
      );
      const receipt = await tx.wait();

      if (!receipt || receipt.status !== 1) {
        return safeFailure(
          ADAPTER_ERROR_CODES.TRANSACTION_FAILED,
          'SecureSphere audit anchor transaction failed'
        );
      }

      return {
        ok: true,
        transactionHash: receipt.hash,
        blockNumber: receipt.blockNumber,
        chainId: loaded.chainId,
        contractAddress: loaded.contractAddress,
        occurredAt: proof.occurredAt
      };
    } catch (error) {
      return safeFailure(
        mapBlockchainError(error, ADAPTER_ERROR_CODES.TRANSACTION_FAILED),
        'SecureSphere audit anchor transaction was rejected or failed'
      );
    }
  }

  return {
    connect,
    loadContract,
    hasAnchor,
    getAnchor,
    anchorProof,
    getConfig() {
      return {
        rpcUrl: config.rpcUrl,
        contractAddress: config.contractAddress || null,
        expectedChainId: String(config.expectedChainId || ''),
        contractArtifactPath: config.contractArtifactPath,
        writerConfigured: Boolean(config.writerPrivateKey)
      };
    }
  };
}

module.exports = {
  ADAPTER_ERROR_CODES,
  createBlockchainAuditAdapter,
  isoUtcToUnixSeconds,
  normalizeBytes32Hex,
  strip0xBytes32
};
