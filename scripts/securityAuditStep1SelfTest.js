const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const {
  EVENT_TYPES
} = require('../src/features/security-audit/auditEventTypes');
const {
  createAuditRepository
} = require('../src/features/security-audit/auditRepository');
const {
  createAuditService
} = require('../src/features/security-audit/auditService');

const TEST_EVENT_ID = '7f7f0831-f571-4fcb-a8c0-a667fb47d255';

function run() {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'securesphere-audit-step1-'));
  const databasePath = path.join(tempRoot, 'security-audit.db');
  const repository = createAuditRepository({ databasePath });
  const fixedTime = new Date('2026-08-25T12:00:00.000Z');
  const service = createAuditService({ repository, now: () => fixedTime });

  try {
    const stored = service.recordSecurityEvent({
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

        // These fields are deliberately supplied to prove the strict schema
        // allowlist prevents unrelated/private values from being persisted.
        password: 'must-never-be-stored',
        userIp: '203.0.113.50',
        cookies: 'must-never-be-stored'
      }
    });

    assert.strictEqual(repository.countEvents(), 1);
    assert.strictEqual(repository.countAnchors(), 0);
    assert.strictEqual(stored.eventTypeCode, 1);
    assert.strictEqual(stored.schemaVersion, 1);
    assert.strictEqual(stored.sourceModule, 'phishing');
    assert.strictEqual(stored.details.decision, 'block');
    assert.strictEqual(stored.details.riskScore, 90);

    assert.strictEqual(Object.prototype.hasOwnProperty.call(stored.details, 'password'), false);
    assert.strictEqual(Object.prototype.hasOwnProperty.call(stored.details, 'userIp'), false);
    assert.strictEqual(Object.prototype.hasOwnProperty.call(stored.details, 'cookies'), false);

    const storedUrl = new URL(stored.details.targetUrl);
    assert.strictEqual(storedUrl.username, '');
    assert.strictEqual(storedUrl.password, '');
    assert.strictEqual(storedUrl.hash, '');
    assert.strictEqual(storedUrl.searchParams.get('token'), 'REDACTED');
    assert.strictEqual(storedUrl.searchParams.get('campaign'), 'security');

    console.log(JSON.stringify({
      ok: true,
      step: 'Blockchain Security Audit Step 1',
      databaseCreated: fs.existsSync(databasePath),
      eventCount: repository.countEvents(),
      anchorCount: repository.countAnchors(),
      eventType: stored.eventType,
      eventId: stored.eventId,
      sanitizedUrl: stored.details.targetUrl,
      privateFieldsPersisted: false,
      note: 'No existing SecureSphere module was invoked by this self-test.'
    }, null, 2));
  } finally {
    repository.close();
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
}

run();
