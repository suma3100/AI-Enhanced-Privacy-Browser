const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { DatabaseSync } = require('node:sqlite');
const { ethers } = require('ethers');

const { EVENT_TYPES } = require('../src/features/security-audit/auditEventTypes');
const { createAuditRepository } = require('../src/features/security-audit/auditRepository');
const { createAuditService } = require('../src/features/security-audit/auditService');
const { createBlockchainAuditAdapter } = require('../src/features/security-audit/blockchainAdapter');
const { deriveAuditEventKey, hashAuditEvent } = require('../src/features/security-audit/hashService');

const RPC_PORT = 18547;
const RPC_URL = `http://127.0.0.1:${RPC_PORT}`;
const UNAVAILABLE_RPC_URL = 'http://127.0.0.1:9';
const HARDHAT_CHAIN_ID = '31337';
const OWNER_PRIVATE_KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const WRITER_PRIVATE_KEY = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d';

const NORMAL_EVENT_ID = '7f7f0831-f571-4fcb-a8c0-a667fb47d255';
const UNAVAILABLE_EVENT_ID = '8eb8f03e-a03f-4f7e-9292-5763ef455ecd';
const CHANGED_BEFORE_ANCHOR_EVENT_ID = '1a6a67b6-2c9c-48d0-bf5f-3132cb61cfba';
const EXISTING_PROOF_EVENT_ID = '9cb1af1a-4ec9-4067-9a5f-aa58e2b93155';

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
    artifactPath,
    contract: new ethers.Contract(await contract.getAddress(), artifact.abi, provider)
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

function makeService(repository) {
  const fixedTime = new Date('2026-08-25T12:00:00.000Z');
  return createAuditService({ repository, now: () => fixedTime });
}

function phishingEventInput(eventId, riskScore = 90) {
  return {
    eventId,
    eventType: EVENT_TYPES.PHISHING_DECISION,
    details: {
      targetUrl: 'https://demo:secret@example.test/login?token=abc123&campaign=security#fragment',
      decision: 'block',
      riskScore,
      phishingProbabilityBasisPoints: 9049,
      stage2Result: 'phishing',
      modelVersion: 'v2',
      modelDisplayName: 'Calibrated Random Forest',
      reasonCodes: ['SUSPICIOUS_URL_PATTERN'],
      password: 'must-never-be-stored',
      userIp: '203.0.113.50'
    }
  };
}

function openRawDatabase(repository) {
  return new DatabaseSync(repository.databasePath);
}

function tamperRiskScore(repository, eventId, riskScore) {
  const db = openRawDatabase(repository);
  try {
    const row = db.prepare('SELECT details_json FROM security_audit_events WHERE event_id = ?').get(eventId);
    const details = JSON.parse(row.details_json);
    details.riskScore = riskScore;
    // TEST/DEMO ONLY: controlled mutation proves pre-anchor retry safety.
    db.prepare('UPDATE security_audit_events SET details_json = ? WHERE event_id = ?')
      .run(JSON.stringify(details), eventId);
  } finally {
    db.close();
  }
}

async function run() {
  const hardhat = startHardhatNode();
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'securesphere-audit-anchor-'));
  const repository = createAuditRepository({
    databasePath: path.join(tempRoot, 'security-audit.db')
  });

  try {
    const chainId = await waitForRpc(RPC_URL);
    assert.strictEqual(chainId, HARDHAT_CHAIN_ID);

    const { contractAddress, artifactPath, contract } = await deployContract();
    const liveAdapter = makeAdapter({ contractAddress, artifactPath });
    const unavailableAdapter = makeAdapter({
      contractAddress,
      artifactPath,
      rpcUrl: UNAVAILABLE_RPC_URL
    });
    const service = makeService(repository);

    const normal = await service.recordSecurityEventWithAnchor({
      ...phishingEventInput(NORMAL_EVENT_ID),
      blockchainAdapter: liveAdapter
    });
    assert.strictEqual(normal.eventRecorded, true);
    assert.strictEqual(normal.blockchainAnchored, true);
    assert.strictEqual(normal.anchorStatus, 'anchored');
    assert.strictEqual(repository.getEventById(normal.eventId).eventId, normal.eventId);

    const normalAnchor = repository.getAnchorByEventId(normal.eventId);
    assert.strictEqual(normalAnchor.anchorStatus, 'anchored');
    assert.strictEqual(normalAnchor.eventKey, normal.eventKey);
    assert.strictEqual(normalAnchor.originalEventHash, normal.eventHash);
    assert.match(normalAnchor.transactionHash, /^0x[0-9a-fA-F]{64}$/);
    assert.strictEqual(Number.isInteger(normalAnchor.blockNumber), true);
    assert.strictEqual((await liveAdapter.getAnchor(normal.eventKey)).proof.eventHash, normal.eventHash);

    const unavailable = await service.recordSecurityEventWithAnchor({
      ...phishingEventInput(UNAVAILABLE_EVENT_ID),
      blockchainAdapter: unavailableAdapter
    });
    assert.strictEqual(unavailable.eventRecorded, true);
    assert.strictEqual(unavailable.blockchainAnchored, false);
    assert.strictEqual(unavailable.anchorStatus, 'pending');
    assert.strictEqual(unavailable.blockchainErrorCode, 'CHAIN_UNAVAILABLE');
    assert.strictEqual(repository.getEventById(unavailable.eventId).eventId, unavailable.eventId);
    assert.strictEqual(repository.getAnchorByEventId(unavailable.eventId).originalEventHash, unavailable.eventHash);

    const retry = await service.retryPendingAnchors({ blockchainAdapter: liveAdapter, limit: 10 });
    const retried = retry.results.find((result) => result.eventId === unavailable.eventId);
    assert.strictEqual(retried.blockchainAnchored, true);
    assert.strictEqual(retried.anchorStatus, 'anchored');
    assert.strictEqual(repository.getAnchorByEventId(unavailable.eventId).anchorStatus, 'anchored');
    assert.strictEqual((await liveAdapter.getAnchor(unavailable.eventKey)).proof.eventHash, unavailable.eventHash);

    const auditCountAfterRetry = await contract.auditCount();
    const retryAgain = await service.retryPendingAnchors({ blockchainAdapter: liveAdapter, limit: 10 });
    assert.strictEqual(retryAgain.attempted, 0);
    assert.strictEqual(await contract.auditCount(), auditCountAfterRetry);

    const changedBeforeAnchor = await service.recordSecurityEventWithAnchor({
      ...phishingEventInput(CHANGED_BEFORE_ANCHOR_EVENT_ID),
      blockchainAdapter: unavailableAdapter
    });
    assert.strictEqual(changedBeforeAnchor.anchorStatus, 'pending');
    tamperRiskScore(repository, changedBeforeAnchor.eventId, 10);
    const changedRetry = await service.retryPendingAnchors({ blockchainAdapter: liveAdapter, limit: 10 });
    const changedResult = changedRetry.results.find((result) => result.eventId === changedBeforeAnchor.eventId);
    assert.strictEqual(changedResult.blockchainAnchored, false);
    assert.strictEqual(changedResult.anchorStatus, 'failed');
    assert.strictEqual(changedResult.blockchainErrorCode, 'LOCAL_RECORD_CHANGED_BEFORE_ANCHOR');
    assert.strictEqual(repository.getAnchorByEventId(changedBeforeAnchor.eventId).lastError, 'LOCAL_RECORD_CHANGED_BEFORE_ANCHOR');
    assert.strictEqual((await liveAdapter.hasAnchor(changedBeforeAnchor.eventKey)).exists, false);

    const failingService = createAuditService({
      repository: {
        insertEvent() {
          throw new Error('controlled database failure');
        }
      }
    });
    const databaseFailure = await failingService.recordSecurityEventWithAnchor({
      ...phishingEventInput('5cdbda93-7eb8-4ed9-98b4-54619dd205bc'),
      blockchainAdapter: liveAdapter
    });
    assert.strictEqual(databaseFailure.eventRecorded, false);
    assert.strictEqual(databaseFailure.databaseError, true);
    assert.strictEqual(databaseFailure.errorCode, 'DATABASE_RECORD_FAILED');

    const existingProof = await service.recordSecurityEventWithAnchor({
      ...phishingEventInput(EXISTING_PROOF_EVENT_ID),
      blockchainAdapter: unavailableAdapter
    });
    assert.strictEqual(existingProof.anchorStatus, 'pending');
    const existingEvent = repository.getEventById(existingProof.eventId);
    const directAnchor = await liveAdapter.anchorProof({
      eventKey: deriveAuditEventKey(existingEvent.eventId),
      eventHash: hashAuditEvent(existingEvent),
      eventTypeCode: existingEvent.eventTypeCode,
      schemaVersion: existingEvent.schemaVersion,
      occurredAt: existingEvent.occurredAtUtc
    });
    assert.strictEqual(directAnchor.ok, true);
    const auditCountBeforeReconcile = await contract.auditCount();
    const reconcile = await service.retryPendingAnchors({ blockchainAdapter: liveAdapter, limit: 10 });
    const reconciled = reconcile.results.find((result) => result.eventId === existingProof.eventId);
    assert.strictEqual(reconciled.blockchainAnchored, true);
    assert.strictEqual(reconciled.reconciledExistingProof, true);
    assert.strictEqual(await contract.auditCount(), auditCountBeforeReconcile);
    assert.strictEqual(repository.getAnchorByEventId(existingProof.eventId).anchorStatus, 'anchored');

    console.log(JSON.stringify({
      ok: true,
      step: 'Blockchain Security Audit Phase F',
      chainId,
      contractAddress,
      normalAnchorStatus: normal.anchorStatus,
      unavailableAnchorStatus: unavailable.anchorStatus,
      retryAnchorStatus: retried.anchorStatus,
      retryAgainAttempted: retryAgain.attempted,
      changedBeforeAnchorCode: changedResult.blockchainErrorCode,
      databaseFailureRecorded: databaseFailure.eventRecorded,
      reconciledExistingProof: reconciled.reconciledExistingProof,
      auditCount: Number(await contract.auditCount()),
      note: 'No SecureSphere browser runtime module was invoked by this self-test.'
    }, null, 2));
  } catch (error) {
    const nodeOutput = hardhat.getOutput();
    console.error(`Hardhat node emitted ${nodeOutput.length} characters before failure; output suppressed.`);
    throw error;
  } finally {
    repository.close();
    fs.rmSync(tempRoot, { recursive: true, force: true });
    await hardhat.stop();
  }
}

run();
