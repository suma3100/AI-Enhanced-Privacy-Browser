const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { DatabaseSync } = require('node:sqlite');
const { ethers } = require('ethers');

const { createBlockchainAuditAdapter } = require('../src/features/security-audit/blockchainAdapter');
const { createSecurityAuditRuntime } = require('../src/features/security-audit/runtimeAuditRecorder');

const RPC_PORT = 18548;
const RPC_URL = `http://127.0.0.1:${RPC_PORT}`;
const UNAVAILABLE_RPC_URL = 'http://127.0.0.1:9';
const HARDHAT_CHAIN_ID = '31337';
const OWNER_PRIVATE_KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const WRITER_PRIVATE_KEY = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d';
const VERIFIED_EVENT_ID = '7f7f0831-f571-4fcb-a8c0-a667fb47d255';
const PENDING_EVENT_ID = '8eb8f03e-a03f-4f7e-9292-5763ef455ecd';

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

function makeAdapter({ contractAddress, artifactPath, rpcUrl = RPC_URL }) {
  return createBlockchainAuditAdapter({
    config: {
      rpcUrl,
      contractAddress,
      writerPrivateKey: WRITER_PRIVATE_KEY,
      expectedChainId: HARDHAT_CHAIN_ID,
      contractArtifactPath: artifactPath
    }
  });
}

function phishingResult(decision = 'block') {
  return {
    finalUrl: 'https://demo:secret@example.test/login?token=abc123&campaign=security#fragment',
    finalDecision: decision,
    risk_score: 90,
    phishingProbability: 0.9049434527,
    stage2Verdict: 'unsafe',
    modelVersion: 'V2',
    modelDisplayName: 'Calibrated Random Forest',
    combinedReasons: ['SUSPICIOUS_URL_PATTERN']
  };
}

function tamperRiskScore(databasePath, eventId, riskScore) {
  const database = new DatabaseSync(databasePath);
  try {
    const row = database.prepare('SELECT details_json FROM security_audit_events WHERE event_id = ?').get(eventId);
    const details = JSON.parse(row.details_json);
    details.riskScore = riskScore;
    // TEST/DEMO ONLY: proves the UI-facing verifier reports tampering.
    database.prepare('UPDATE security_audit_events SET details_json = ? WHERE event_id = ?')
      .run(JSON.stringify(details), eventId);
  } finally {
    database.close();
  }
}

async function run() {
  const hardhat = startHardhatNode();
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'securesphere-audit-ui-'));
  const databasePath = path.join(tempRoot, 'security-audit.db');
  let runtime;

  try {
    const chainId = await waitForRpc(RPC_URL);
    assert.strictEqual(chainId, HARDHAT_CHAIN_ID);

    const { contractAddress, artifactPath } = await deployContract();
    runtime = createSecurityAuditRuntime({
      databasePath,
      blockchainAdapter: makeAdapter({ contractAddress, artifactPath }),
      now: () => new Date('2026-08-25T12:00:00.000Z')
    });

    const verifiedEvent = await runtime.recordPhishingDecision(
      phishingResult('block'),
      { eventId: VERIFIED_EVENT_ID }
    );
    assert.strictEqual(verifiedEvent.blockchainAnchored, true);

    const unavailableRuntime = createSecurityAuditRuntime({
      databasePath,
      blockchainAdapter: makeAdapter({
        contractAddress,
        artifactPath,
        rpcUrl: UNAVAILABLE_RPC_URL
      }),
      now: () => new Date('2026-08-25T12:01:00.000Z')
    });
    const pendingEvent = await unavailableRuntime.recordPhishingDecision(
      phishingResult('warn'),
      { eventId: PENDING_EVENT_ID }
    );
    assert.strictEqual(pendingEvent.anchorStatus, 'pending');
    unavailableRuntime.close();

    const listed = runtime.listRecentEventsForUi(20);
    assert.strictEqual(listed.length, 2);
    assert.strictEqual(listed[0].eventId, PENDING_EVENT_ID);
    assert.strictEqual(listed[0].anchorStatus, 'pending');
    assert.strictEqual(listed[1].eventId, VERIFIED_EVENT_ID);
    assert.strictEqual(listed[1].anchorStatus, 'anchored');
    assert.strictEqual(Object.prototype.hasOwnProperty.call(listed[0], 'details'), false);
    assert.strictEqual(Object.prototype.hasOwnProperty.call(listed[0], 'originalEventHash'), false);

    const verified = await runtime.verifyEventForUi(VERIFIED_EVENT_ID);
    assert.strictEqual(verified.status, 'VERIFIED');
    assert.strictEqual(verified.currentDatabaseHash, verified.blockchainHash);

    tamperRiskScore(databasePath, VERIFIED_EVENT_ID, 10);
    const tampered = await runtime.verifyEventForUi(VERIFIED_EVENT_ID);
    assert.strictEqual(tampered.status, 'TAMPERED');
    assert.notStrictEqual(tampered.currentDatabaseHash, tampered.blockchainHash);

    const pending = await runtime.verifyEventForUi(PENDING_EVENT_ID);
    assert.strictEqual(pending.status, 'NOT_ANCHORED');

    const invalid = await runtime.verifyEventForUi('not-a-uuid');
    assert.strictEqual(invalid.status, 'VERIFICATION_ERROR');

    console.log(JSON.stringify({
      ok: true,
      step: 'Blockchain Security Audit Phase H',
      listCount: listed.length,
      newestFirstEventId: listed[0].eventId,
      verifiedStatus: verified.status,
      tamperedStatus: tampered.status,
      pendingStatus: pending.status,
      invalidStatus: invalid.status,
      safeFieldsOnly: true,
      note: 'Self-test exercises UI-facing audit list and verify operations without launching the browser.'
    }, null, 2));

  } catch (error) {
    const nodeOutput = hardhat.getOutput();
    console.error(`Hardhat node emitted ${nodeOutput.length} characters before failure; output suppressed.`);
    throw error;
  } finally {
    if (runtime) {
      runtime.close();
    }
    fs.rmSync(tempRoot, { recursive: true, force: true });
    await hardhat.stop();
  }
}

run();
