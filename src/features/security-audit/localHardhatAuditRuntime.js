const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const { ethers } = require('ethers');
const { createBlockchainAuditAdapter } = require('./blockchainAdapter');
const { readBlockchainAuditConfig } = require('./blockchainAuditConfig');

const DEFAULT_OWNER_PRIVATE_KEY =
  '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const DEFAULT_WRITER_PRIVATE_KEY =
  '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d';
const DEFAULT_RPC_URL = 'http://127.0.0.1:8545';
const DEFAULT_CHAIN_ID = '31337';

function wait(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function parseRpcPort(rpcUrl) {
  try {
    const parsed = new URL(rpcUrl);
    return Number(parsed.port || (parsed.protocol === 'https:' ? 443 : 80));
  } catch {
    return 8545;
  }
}

function nodeExecutable(env = process.env, appIsPackaged = false) {
  if (env.SECURESPHERE_NODE_PATH) {
    return env.SECURESPHERE_NODE_PATH;
  }

  if (appIsPackaged && process.execPath) {
    return process.execPath;
  }

  return env.npm_node_execpath || 'node';
}

async function readChainId(rpcUrl) {
  const provider = new ethers.JsonRpcProvider(rpcUrl);
  const network = await provider.getNetwork();
  return network.chainId.toString();
}

async function waitForRpc(rpcUrl, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  let lastError;

  while (Date.now() < deadline) {
    try {
      return await readChainId(rpcUrl);
    } catch (error) {
      lastError = error;
      await wait(500);
    }
  }

  throw lastError || new Error('Timed out waiting for local Hardhat RPC');
}

async function deployContract({
  rpcUrl,
  artifactPath,
  ownerPrivateKey,
  writerPrivateKey
}) {
  const artifact = JSON.parse(fs.readFileSync(artifactPath, 'utf8'));
  const provider = new ethers.JsonRpcProvider(rpcUrl);
  const owner = new ethers.Wallet(ownerPrivateKey, provider);
  const writer = new ethers.Wallet(writerPrivateKey, provider);
  const factory = new ethers.ContractFactory(artifact.abi, artifact.bytecode, owner);
  const contract = await factory.deploy(writer.address);
  await contract.waitForDeployment();

  return contract.getAddress();
}

async function codeExistsAt(rpcUrl, contractAddress) {
  if (!ethers.isAddress(contractAddress)) {
    return false;
  }

  const provider = new ethers.JsonRpcProvider(rpcUrl);
  const code = await provider.getCode(contractAddress);
  return Boolean(code && code !== '0x');
}

function shouldManageLocalHardhat({ env }) {
  if (env.SECURESPHERE_AUDIT_MANAGE_HARDHAT === '0') {
    return false;
  }

  if (env.SECURESPHERE_AUDIT_MANAGE_HARDHAT === '1') {
    return true;
  }

  // Development manages Hardhat.
  // Packaged SecureSphere manages Anvil instead.
  return true;
}

function readPackagedRuntimeMetadata(metadataPath, expectedChainId) {
  try {
    if (!metadataPath || !fs.existsSync(metadataPath)) {
      return null;
    }

    const metadata = JSON.parse(fs.readFileSync(metadataPath, 'utf8'));

    if (String(metadata.chainId || '') !== String(expectedChainId)) {
      return null;
    }

    if (!ethers.isAddress(String(metadata.contractAddress || ''))) {
      return null;
    }

    return metadata;
  } catch {
    return null;
  }
}

function writePackagedRuntimeMetadata(
  metadataPath,
  expectedChainId,
  contractAddress
) {
  fs.writeFileSync(
    metadataPath,
    JSON.stringify(
      {
        version: 1,
        chainId: String(expectedChainId),
        contractAddress,
        updatedAtUtc: new Date().toISOString()
      },
      null,
      2
    ),
    'utf8'
  );
}

async function createLocalHardhatAuditRuntime({
  projectRoot,
  env = process.env,
  appIsPackaged = false,
  dataDirectory = null,
  logger = console
} = {}) {
  if (appIsPackaged && !dataDirectory) {
    return {
      ok: false,
      adapter: null,
      managed: false,
      rpcUrl: DEFAULT_RPC_URL,
      rpcPort: parseRpcPort(DEFAULT_RPC_URL),
      chainId: null,
      contractAddress: null,
      error: 'Persistent security audit chain data directory is not configured',
      async stop() {}
    };
  }

  if (appIsPackaged) {
    fs.mkdirSync(dataDirectory, { recursive: true });
  }

  const runtimeRoot = appIsPackaged
    ? path.join(process.resourcesPath, 'security-audit')
    : projectRoot;

  const statePath = appIsPackaged
    ? path.join(dataDirectory, 'state.json')
    : null;

  const metadataPath = appIsPackaged
    ? path.join(dataDirectory, 'runtime.json')
    : null;

  const expectedChainId =
    env.SECURESPHERE_AUDIT_EXPECTED_CHAIN_ID || DEFAULT_CHAIN_ID;

  const persistedMetadata = appIsPackaged
    ? readPackagedRuntimeMetadata(metadataPath, expectedChainId)
    : null;

  const configuredContractAddress =
    env.SECURESPHERE_AUDIT_CONTRACT_ADDRESS ||
    persistedMetadata?.contractAddress ||
    '';

  const config = readBlockchainAuditConfig({
    rpcUrl: env.SECURESPHERE_AUDIT_RPC_URL || DEFAULT_RPC_URL,
    expectedChainId,
    writerPrivateKey:
      env.SECURESPHERE_AUDIT_WRITER_PRIVATE_KEY ||
      DEFAULT_WRITER_PRIVATE_KEY,
    contractAddress: configuredContractAddress,
    contractArtifactPath: appIsPackaged
      ? path.join(
          runtimeRoot,
          'artifacts',
          'SecureSphereSecurityAudit.json'
        )
      : undefined
  });

  const manageLocalChain = shouldManageLocalHardhat({
    env,
    appIsPackaged
  });

  const hardhatConfigPath = path.join(
    projectRoot,
    'blockchain',
    'hardhat.config.js'
  );

  const hardhatCliPath = path.join(
    projectRoot,
    'node_modules',
    'hardhat',
    'internal',
    'cli',
    'bootstrap.js'
  );

  const anvilExecutablePath = appIsPackaged
    ? path.join(
        process.resourcesPath,
        'security-audit-anvil',
        'anvil.exe'
      )
    : null;

  const rpcPort = parseRpcPort(config.rpcUrl);
  let child = null;

  async function stop() {
    if (!child || child.exitCode !== null) {
      return;
    }

    // Anvil periodically persists its state. Give the final interval
    // enough time to complete before terminating the process.
    if (appIsPackaged) {
      await wait(1250);
    }

    child.kill();

    await Promise.race([
      new Promise((resolve) => child.once('exit', resolve)),
      wait(5000)
    ]);
  }

  function attachChildLogging(label) {
    child.stdout?.on('data', (chunk) => {
      if (env.SECURESPHERE_AUDIT_CHAIN_DEBUG === '1') {
        logger.log(
          `[security-audit:chain] ${chunk.toString().trim()}`
        );
      }
    });

    child.stderr?.on('data', (chunk) => {
      if (env.SECURESPHERE_AUDIT_CHAIN_DEBUG === '1') {
        logger.warn(
          `[security-audit:chain] ${chunk.toString().trim()}`
        );
      }
    });

    child.once('exit', (code) => {
      if (code !== null && code !== 0) {
        logger.warn(
          `[security-audit] Managed ${label} node exited:`,
          code
        );
      }
    });
  }

  async function startPackagedAnvil() {
    if (!fs.existsSync(anvilExecutablePath)) {
      throw new Error(
        'Bundled Anvil executable is not available'
      );
    }

    child = spawn(
      anvilExecutablePath,
      [
        '--host',
        '127.0.0.1',
        '--port',
        String(rpcPort),
        '--chain-id',
        String(config.expectedChainId),
        '--state',
        statePath,
        '--state-interval',
        '1',
        '--preserve-historical-states'
      ],
      {
        cwd: dataDirectory,
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true
      }
    );

    attachChildLogging('Anvil');
  }

  async function startDevelopmentHardhat() {
    if (!fs.existsSync(hardhatCliPath)) {
      throw new Error(
        'Hardhat CLI is not available in node_modules'
      );
    }

    child = spawn(
      nodeExecutable(env, false),
      [
        hardhatCliPath,
        '--config',
        hardhatConfigPath,
        'node',
        '--hostname',
        '127.0.0.1',
        '--port',
        String(rpcPort)
      ],
      {
        cwd: projectRoot,
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true
      }
    );

    attachChildLogging('Hardhat');
  }

  async function ensureRpc() {
    try {
      return await waitForRpc(config.rpcUrl, 1500);
    } catch (initialError) {
      if (!manageLocalChain) {
        throw initialError;
      }

      if (appIsPackaged) {
        await startPackagedAnvil();
      } else {
        await startDevelopmentHardhat();
      }

      return waitForRpc(config.rpcUrl, 30000);
    }
  }

  try {
    const chainId = await ensureRpc();

    if (chainId !== String(config.expectedChainId)) {
      throw new Error(
        `Local blockchain chain ID ${chainId} did not match expected ${config.expectedChainId}`
      );
    }

    let contractAddress = config.contractAddress;

    if (
      contractAddress &&
      await codeExistsAt(config.rpcUrl, contractAddress)
    ) {
      logger.log(
        '[security-audit] Using configured audit contract:',
        contractAddress
      );
    } else {
      if (!manageLocalChain && !contractAddress) {
        throw new Error(
          'Audit contract address is not configured'
        );
      }

      if (!fs.existsSync(config.contractArtifactPath)) {
        throw new Error(
          'Audit contract artifact is not available; run npm run audit:contract:compile'
        );
      }

      contractAddress = await deployContract({
        rpcUrl: config.rpcUrl,
        artifactPath: config.contractArtifactPath,
        ownerPrivateKey:
          env.SECURESPHERE_AUDIT_OWNER_PRIVATE_KEY ||
          DEFAULT_OWNER_PRIVATE_KEY,
        writerPrivateKey: config.writerPrivateKey
      });

      logger.log(
        appIsPackaged
          ? '[security-audit] Deployed persistent Anvil audit contract:'
          : '[security-audit] Deployed local Hardhat audit contract:',
        contractAddress
      );
    }

    if (appIsPackaged) {
      writePackagedRuntimeMetadata(
        metadataPath,
        chainId,
        contractAddress
      );
    }

    return {
      ok: true,
      adapter: createBlockchainAuditAdapter({
        config: {
          ...config,
          contractAddress
        }
      }),
      managed: Boolean(child),
      rpcUrl: config.rpcUrl,
      rpcPort,
      chainId,
      contractAddress,
      statePath,
      metadataPath,
      stop
    };
  } catch (error) {
    await stop();

    return {
      ok: false,
      adapter: null,
      managed: false,
      rpcUrl: config.rpcUrl,
      rpcPort,
      chainId: null,
      contractAddress:
        configuredContractAddress || null,
      error: error.message,
      async stop() {}
    };
  }
}

module.exports = {
  DEFAULT_CHAIN_ID,
  DEFAULT_RPC_URL,
  DEFAULT_WRITER_PRIVATE_KEY,
  createLocalHardhatAuditRuntime,
  waitForRpc
};
