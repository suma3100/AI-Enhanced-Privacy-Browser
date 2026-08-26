const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { ethers } = require('ethers');

const { EVENT_TYPES } = require('../src/features/security-audit/auditEventTypes');
const { createAuditRepository } = require('../src/features/security-audit/auditRepository');
const { createAuditService } = require('../src/features/security-audit/auditService');
const { deriveAuditEventKey, hashAuditEvent } = require('../src/features/security-audit/hashService');
const {
  ADAPTER_ERROR_CODES,
  createBlockchainAuditAdapter,
  isoUtcToUnixSeconds
} = require('../src/features/security-audit/blockchainAdapter');

const RPC_PORT = 18545;
const RPC_URL = `http://127.0.0.1:${RPC_PORT}`;
const HARDHAT_CHAIN_ID = '31337';
const OWNER_PRIVATE_KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const WRITER_PRIVATE_KEY = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d';
const UNAUTHORIZED_PRIVATE_KEY = '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a';
const TEST_EVENT_ID = '7f7f0831-f571-4fcb-a8c0-a667fb47d255';
const MISSING_EVENT_ID = '8eb8f03e-a03f-4f7e-9292-5763ef455ecd';
const UNAUTHORIZED_EVENT_ID = '1a6a67b6-2c9c-48d0-bf5f-3132cb61cfba';

function wait(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForRpc(url, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  let lastError;

  while (Date.now() < deadline) {
    try {
      const provider = new ethers.JsonRpcProvider(url);
      const network = await provider.getNetwork();
      return network.chainId.toString();
    } catch (error) {
      lastError = error;
      await wait(500);
    }
  }

  throw lastError || new Error('Timed out waiting for Hardhat RPC');
}

function startHardhatNode() {
  const hardhatCli = path.resolve(__dirname, '../node_modules/hardhat/internal/cli/bootstrap.js');
  const child = spawn(process.execPath, [
    hardhatCli,
    '--config',
    'blockchain/hardhat.config.js',
    'node',
    '--hostname',
    '127.0.0.1',
    '--port',
    String(RPC_PORT)
  ], {
    cwd: path.resolve(__dirname, '..'),
    stdio: ['ignore', 'pipe', 'pipe']
  });

  let output = '';
  child.stdout.on('data', (chunk) => {
    output += chunk.toString();
  });
  child.stderr.on('data', (chunk) => {
    output += chunk.toString();
  });

  return {
    child,
    getOutput: () => output,
    async stop() {
      if (child.exitCode !== null) {
        return;
      }

      child.kill();
      await Promise.race([
        new Promise((resolve) => child.once('exit', resolve)),
        wait(5000)
      ]);
    }
  };
}

async function deployContract() {
  const artifactPath = path.resolve(
    __dirname,
    '../blockchain/artifacts/contracts/SecureSphereSecurityAudit.sol/SecureSphereSecurityAudit.json'
  );
  const artifact = JSON.parse(fs.readFileSync(artifactPath, 'utf8'));
  const provider = new ethers.JsonRpcProvider(RPC_URL);
  const owner = new ethers.Wallet(OWNER_PRIVATE_KEY, provider);
  const writer = new ethers.Wallet(WRITER_PRIVATE_KEY, provider);
  const factory = new ethers.ContractFactory(artifact.abi, artifact.bytecode, owner);
  const contract = await factory.deploy(writer.address);
  await contract.waitForDeployment();

  return {
    contractAddress: await contract.getAddress(),
    artifactPath
  };
}

function createDeterministicAuditEvent() {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'securesphere-audit-adapter-'));
  const repository = createAuditRepository({
    databasePath: path.join(tempRoot, 'security-audit.db')
  });
  const fixedTime = new Date('2026-08-25T12:00:00.000Z');
  const service = createAuditService({ repository, now: () => fixedTime });

  try {
    const event = service.recordSecurityEvent({
      eventId: TEST_EVENT_ID,
      eventType: EVENT_TYPES.PHISHING_DECISION,
      details: {
        targetUrl: 'https://demo:secret@example.test/login?token=abc123&campaign=security#fragment',
        decision: 'block',
        riskScore: 90,
        phishingProbabilityBasisPoints: 9049,
        stage2Result: 'phishing',
        modelVersion: 'V2',
        modelDisplayName: 'Calibrated Random Forest',
        reasonCodes: ['SUSPICIOUS_URL_PATTERN'],
        password: 'must-never-be-stored',
        userIp: '203.0.113.50'
      }
    });

    return {
      event,
      eventKey: deriveAuditEventKey(event.eventId),
      eventHash: hashAuditEvent(event)
    };
  } finally {
    repository.close();
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
}

function makeAdapter({ contractAddress, artifactPath, writerPrivateKey = WRITER_PRIVATE_KEY, rpcUrl = RPC_URL }) {
  return createBlockchainAuditAdapter({
    config: {
      rpcUrl,
      contractAddress,
      writerPrivateKey,
      expectedChainId: HARDHAT_CHAIN_ID,
      contractArtifactPath: artifactPath
    }
  });
}

async function run() {
  const hardhat = startHardhatNode();

  try {
    const chainId = await waitForRpc(RPC_URL);
    assert.strictEqual(chainId, HARDHAT_CHAIN_ID);

    const { contractAddress, artifactPath } = await deployContract();
    const adapter = makeAdapter({ contractAddress, artifactPath });
    const auditProof = createDeterministicAuditEvent();

    const connection = await adapter.connect();
    assert.strictEqual(connection.ok, true);
    assert.strictEqual(connection.chainId, HARDHAT_CHAIN_ID);

    const loaded = await adapter.loadContract();
    assert.strictEqual(loaded.ok, true);
    assert.strictEqual(loaded.contractAddress, contractAddress);

    const anchor = await adapter.anchorProof({
      eventKey: auditProof.eventKey,
      eventHash: auditProof.eventHash,
      eventTypeCode: auditProof.event.eventTypeCode,
      schemaVersion: auditProof.event.schemaVersion,
      occurredAt: auditProof.event.occurredAtUtc
    });
    assert.strictEqual(anchor.ok, true);
    assert.match(anchor.transactionHash, /^0x[0-9a-fA-F]{64}$/);
    assert.strictEqual(Number.isInteger(anchor.blockNumber), true);
    assert.strictEqual(anchor.occurredAt, isoUtcToUnixSeconds(auditProof.event.occurredAtUtc));

    const retrieved = await adapter.getAnchor(auditProof.eventKey);
    assert.strictEqual(retrieved.ok, true);
    assert.strictEqual(retrieved.exists, true);
    assert.strictEqual(retrieved.proof.eventKey, auditProof.eventKey);
    assert.strictEqual(retrieved.proof.eventHash, auditProof.eventHash);
    assert.strictEqual(retrieved.proof.eventTypeCode, auditProof.event.eventTypeCode);
    assert.strictEqual(retrieved.proof.schemaVersion, auditProof.event.schemaVersion);
    assert.strictEqual(retrieved.proof.occurredAt, anchor.occurredAt);
    assert.strictEqual(retrieved.proof.sequence >= 1, true);

    const missingKey = deriveAuditEventKey(MISSING_EVENT_ID);
    const missing = await adapter.getAnchor(missingKey);
    assert.strictEqual(missing.ok, false);
    assert.strictEqual(missing.code, ADAPTER_ERROR_CODES.ANCHOR_NOT_FOUND);

    const invalidHash = await adapter.anchorProof({
      eventKey: deriveAuditEventKey('9cb1af1a-4ec9-4067-9a5f-aa58e2b93155'),
      eventHash: 'bad-hash',
      eventTypeCode: 1,
      schemaVersion: 1,
      occurredAt: formatAuditTimestamp(auditProof.event.occurredAtUtc)
    });
    assert.strictEqual(invalidHash.ok, false);
    assert.strictEqual(invalidHash.code, ADAPTER_ERROR_CODES.INVALID_EVENT_HASH);

    const duplicate = await adapter.anchorProof({
      eventKey: auditProof.eventKey,
      eventHash: auditProof.eventHash,
      eventTypeCode: auditProof.event.eventTypeCode,
      schemaVersion: auditProof.event.schemaVersion,
      occurredAt: auditProof.event.occurredAtUtc
    });
    assert.strictEqual(duplicate.ok, false);
    assert.strictEqual(duplicate.code, ADAPTER_ERROR_CODES.DUPLICATE_ANCHOR);

    const unauthorizedAdapter = makeAdapter({
      contractAddress,
      artifactPath,
      writerPrivateKey: UNAUTHORIZED_PRIVATE_KEY
    });
    const unauthorized = await unauthorizedAdapter.anchorProof({
      eventKey: deriveAuditEventKey(UNAUTHORIZED_EVENT_ID),
      eventHash: auditProof.eventHash,
      eventTypeCode: auditProof.event.eventTypeCode,
      schemaVersion: auditProof.event.schemaVersion,
      occurredAt: auditProof.event.occurredAtUtc
    });
    assert.strictEqual(unauthorized.ok, false);
    assert.strictEqual(unauthorized.code, ADAPTER_ERROR_CODES.UNAUTHORIZED_WRITER);

    const unavailableAdapter = makeAdapter({
      contractAddress,
      artifactPath,
      rpcUrl: 'http://127.0.0.1:9'
    });
    const unavailable = await unavailableAdapter.connect();
    assert.strictEqual(unavailable.ok, false);
    assert.strictEqual(unavailable.code, ADAPTER_ERROR_CODES.CHAIN_UNAVAILABLE);

    console.log(JSON.stringify({
      ok: true,
      step: 'Blockchain Security Audit Phase D',
      chainId,
      contractAddress,
      transactionHash: anchor.transactionHash,
      blockNumber: anchor.blockNumber,
      retrievedSequence: retrieved.proof.sequence,
      missingProofCode: missing.code,
      invalidHashCode: invalidHash.code,
      duplicateCode: duplicate.code,
      unauthorizedCode: unauthorized.code,
      unavailableCode: unavailable.code,
      note: 'No SecureSphere browser runtime module was invoked by this self-test.'
    }, null, 2));
  } catch (error) {
    const nodeOutput = hardhat.getOutput();
    console.error(`Hardhat node emitted ${nodeOutput.length} characters before failure; output suppressed.`);
    throw error;
  } finally {
    await hardhat.stop();
  }
}

run();
