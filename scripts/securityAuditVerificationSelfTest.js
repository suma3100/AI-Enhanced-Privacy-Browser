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
const {
  VERIFICATION_STATUSES,
  createVerificationService
} = require('../src/features/security-audit/verificationService');

const RPC_PORT = 18546;
const RPC_URL = `http://127.0.0.1:${RPC_PORT}`;
const HARDHAT_CHAIN_ID = '31337';
const OWNER_PRIVATE_KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const WRITER_PRIVATE_KEY = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d';
const EVENT_ID = '7f7f0831-f571-4fcb-a8c0-a667fb47d255';
const UNANCHORED_EVENT_ID = '8eb8f03e-a03f-4f7e-9292-5763ef455ecd';
const MISSING_CHAIN_PROOF_EVENT_ID = '1a6a67b6-2c9c-48d0-bf5f-3132cb61cfba';
const UNSUPPORTED_SCHEMA_EVENT_ID = '9cb1af1a-4ec9-4067-9a5f-aa58e2b93155';
const MISSING_DB_EVENT_ID = '5cdbda93-7eb8-4ed9-98b4-54619dd205bc';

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

function createService(repository) {
  const fixedTime = new Date('2026-08-25T12:00:00.000Z');
  return createAuditService({ repository, now: () => fixedTime });
}

function recordPhishingDecision(service, eventId, riskScore = 90) {
  return service.recordSecurityEvent({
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
  });
}

function openRawDatabase(repository) {
  return new DatabaseSync(repository.databasePath);
}

function insertLocalAnchorMetadata(repository, event, eventKey, eventHash, anchorResult) {
  const db = openRawDatabase(repository);
  try {
    db.prepare(`
      INSERT INTO blockchain_anchors (
        event_id,
        event_key,
        original_event_hash,
        hash_algorithm,
        anchor_status,
        chain_id,
        contract_address,
        transaction_hash,
        block_number,
        anchored_at_utc,
        last_error
      ) VALUES (?, ?, ?, 'SHA-256', 'anchored', ?, ?, ?, ?, ?, NULL)
    `).run(
      event.eventId,
      eventKey,
      eventHash,
      HARDHAT_CHAIN_ID,
      anchorResult.contractAddress,
      anchorResult.transactionHash || null,
      anchorResult.blockNumber || null,
      new Date('2026-08-25T12:00:05.000Z').toISOString()
    );
  } finally {
    db.close();
  }
}

function tamperRiskScore(repository, eventId, riskScore) {
  const db = openRawDatabase(repository);
  try {
    const row = db.prepare('SELECT details_json FROM security_audit_events WHERE event_id = ?').get(eventId);
    const details = JSON.parse(row.details_json);
    details.riskScore = riskScore;
    // TEST/DEMO ONLY: controlled mutation proves blockchain-backed tamper detection.
    db.prepare('UPDATE security_audit_events SET details_json = ? WHERE event_id = ?')
      .run(JSON.stringify(details), eventId);
  } finally {
    db.close();
  }
}

function tamperConvenienceHash(repository, eventId, replacementHash) {
  const db = openRawDatabase(repository);
  try {
    // TEST/DEMO ONLY: proves SQLite original_event_hash is not the authority.
    db.prepare('UPDATE blockchain_anchors SET original_event_hash = ? WHERE event_id = ?')
      .run(replacementHash, eventId);
  } finally {
    db.close();
  }
}

function setUnsupportedSchemaVersion(repository, eventId) {
  const db = openRawDatabase(repository);
  try {
    db.prepare('UPDATE security_audit_events SET schema_version = ? WHERE event_id = ?')
      .run(999, eventId);
  } finally {
    db.close();
  }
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

async function run() {
  const hardhat = startHardhatNode();
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'securesphere-audit-verify-'));
  const repository = createAuditRepository({
    databasePath: path.join(tempRoot, 'security-audit.db')
  });

  try {
    const chainId = await waitForRpc(RPC_URL);
    assert.strictEqual(chainId, HARDHAT_CHAIN_ID);

    const { contractAddress, artifactPath } = await deployContract();
    const adapter = makeAdapter({ contractAddress, artifactPath });
    const service = createService(repository);
    const verificationService = createVerificationService({ repository, blockchainAdapter: adapter });

    const event = recordPhishingDecision(service, EVENT_ID);
    const eventKey = deriveAuditEventKey(event.eventId);
    const eventHash = hashAuditEvent(event);
    const anchor = await adapter.anchorProof({
      eventKey,
      eventHash,
      eventTypeCode: event.eventTypeCode,
      schemaVersion: event.schemaVersion,
      occurredAt: formatAuditTimestamp(event.occurredAtUtc)
    });
    assert.strictEqual(anchor.ok, true);
    insertLocalAnchorMetadata(repository, event, eventKey, eventHash, anchor);

    const verified = await verificationService.verifyEvent(event.eventId);
    assert.strictEqual(verified.status, VERIFICATION_STATUSES.VERIFIED);
    assert.strictEqual(verified.currentDatabaseHash, verified.blockchainHash);
    assert.strictEqual(verified.eventKey, eventKey);

    tamperRiskScore(repository, event.eventId, 10);
    const tampered = await verificationService.verifyEvent(event.eventId);
    assert.strictEqual(tampered.status, VERIFICATION_STATUSES.TAMPERED);
    assert.notStrictEqual(tampered.currentDatabaseHash, tampered.blockchainHash);
    assert.strictEqual(tampered.blockchainHash, eventHash);

    tamperConvenienceHash(repository, event.eventId, tampered.currentDatabaseHash);
    const convenienceHashTampered = await verificationService.verifyEvent(event.eventId);
    assert.strictEqual(convenienceHashTampered.status, VERIFICATION_STATUSES.TAMPERED);
    assert.notStrictEqual(convenienceHashTampered.currentDatabaseHash, convenienceHashTampered.blockchainHash);
    assert.strictEqual(convenienceHashTampered.blockchainHash, eventHash);

    const missingRecord = await verificationService.verifyEvent(MISSING_DB_EVENT_ID);
    assert.strictEqual(missingRecord.status, VERIFICATION_STATUSES.DATABASE_RECORD_NOT_FOUND);

    const unanchoredEvent = recordPhishingDecision(service, UNANCHORED_EVENT_ID);
    const unanchored = await verificationService.verifyEvent(unanchoredEvent.eventId);
    assert.strictEqual(unanchored.status, VERIFICATION_STATUSES.NOT_ANCHORED);

    const missingProofEvent = recordPhishingDecision(service, MISSING_CHAIN_PROOF_EVENT_ID);
    const missingProofEventKey = deriveAuditEventKey(missingProofEvent.eventId);
    const missingProofEventHash = hashAuditEvent(missingProofEvent);
    insertLocalAnchorMetadata(repository, missingProofEvent, missingProofEventKey, missingProofEventHash, {
      contractAddress,
      transactionHash: '0x1111111111111111111111111111111111111111111111111111111111111111',
      blockNumber: 999
    });
    const missingProof = await verificationService.verifyEvent(missingProofEvent.eventId);
    assert.strictEqual(missingProof.status, VERIFICATION_STATUSES.ANCHOR_NOT_FOUND);

    const unavailableVerification = createVerificationService({
      repository,
      blockchainAdapter: makeAdapter({ contractAddress, artifactPath, rpcUrl: 'http://127.0.0.1:9' })
    });
    const unavailable = await unavailableVerification.verifyEvent(missingProofEvent.eventId);
    assert.strictEqual(unavailable.status, VERIFICATION_STATUSES.CHAIN_UNAVAILABLE);

    const unsupportedEvent = recordPhishingDecision(service, UNSUPPORTED_SCHEMA_EVENT_ID);
    setUnsupportedSchemaVersion(repository, unsupportedEvent.eventId);
    const unsupported = await verificationService.verifyEvent(unsupportedEvent.eventId);
    assert.strictEqual(unsupported.status, VERIFICATION_STATUSES.UNSUPPORTED_SCHEMA);

    console.log(JSON.stringify({
      ok: true,
      step: 'Blockchain Security Audit Phase E',
      chainId,
      contractAddress,
      verifiedStatus: verified.status,
      tamperedStatus: tampered.status,
      convenienceHashTamperedStatus: convenienceHashTampered.status,
      missingRecordStatus: missingRecord.status,
      unanchoredStatus: unanchored.status,
      missingProofStatus: missingProof.status,
      unavailableStatus: unavailable.status,
      unsupportedSchemaStatus: unsupported.status,
      originalBlockchainHash: eventHash,
      tamperedDatabaseHash: tampered.currentDatabaseHash,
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
