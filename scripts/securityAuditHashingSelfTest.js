const assert = require('assert');

const { EVENT_TYPES } = require('../src/features/security-audit/auditEventTypes');
const {
  canonicalJsonStringify,
  canonicalizeAuditEvent
} = require('../src/features/security-audit/canonicalizer');
const {
  deriveAuditEventKey,
  hashAuditEvent
} = require('../src/features/security-audit/hashService');
const {
  sanitizeSecurityEventDetails
} = require('../src/features/security-audit/auditSanitizer');

const EVENT_ID = '7f7f0831-f571-4fcb-a8c0-a667fb47d255';
const OTHER_EVENT_ID = '8eb8f03e-a03f-4f7e-9292-5763ef455ecd';

function makeEvent(overrides = {}) {
  return {
    eventId: EVENT_ID,
    eventType: EVENT_TYPES.PHISHING_DECISION,
    eventTypeCode: 1,
    occurredAtUtc: '2026-08-25T12:00:00.000Z',
    sourceModule: 'phishing',
    severity: 'high',
    schemaVersion: 1,
    details: {
      targetUrl: 'https://example.test/login?campaign=security&token=REDACTED',
      decision: 'block',
      riskScore: 90,
      phishingProbabilityBasisPoints: 9049,
      stage2Result: 'phishing',
      modelVersion: 'V2',
      modelDisplayName: 'Calibrated Random Forest',
      reasonCodes: ['SUSPICIOUS_URL_PATTERN']
    },
    ...overrides
  };
}

function assertThrowsWithMessage(fn, expectedText) {
  assert.throws(fn, (error) => {
    assert.match(error.message, expectedText);
    return true;
  });
}

function run() {
  const eventA = makeEvent();
  const eventB = {
    schemaVersion: 1,
    severity: 'high',
    sourceModule: 'phishing',
    occurredAtUtc: '2026-08-25T12:00:00.000Z',
    eventTypeCode: 1,
    eventType: EVENT_TYPES.PHISHING_DECISION,
    eventId: EVENT_ID,
    details: {
      reasonCodes: ['SUSPICIOUS_URL_PATTERN'],
      modelDisplayName: 'Calibrated Random Forest',
      modelVersion: 'V2',
      stage2Result: 'phishing',
      phishingProbabilityBasisPoints: 9049,
      riskScore: 90,
      decision: 'block',
      targetUrl: 'https://example.test/login?campaign=security&token=REDACTED'
    }
  };

  const canonicalA = canonicalizeAuditEvent(eventA);
  const canonicalB = canonicalizeAuditEvent(eventB);
  assert.strictEqual(canonicalA, canonicalB);
  assert.strictEqual(hashAuditEvent(eventA), hashAuditEvent(eventB));

  assert.notStrictEqual(
    hashAuditEvent(eventA),
    hashAuditEvent(makeEvent({ details: { ...eventA.details, riskScore: 10 } }))
  );
  assert.notStrictEqual(
    hashAuditEvent(eventA),
    hashAuditEvent(makeEvent({ details: { ...eventA.details, decision: 'warn' } }))
  );

  assert.strictEqual(deriveAuditEventKey(EVENT_ID), deriveAuditEventKey(EVENT_ID.toUpperCase()));
  assert.notStrictEqual(deriveAuditEventKey(EVENT_ID), deriveAuditEventKey(OTHER_EVENT_ID));

  const rawDetailsWithPrivateFields = {
    ...eventA.details,
    targetUrl: 'https://demo:secret@example.test/login?token=abc123&campaign=security#private',
    password: 'must-never-be-stored',
    cookies: 'must-never-be-stored',
    userIp: '203.0.113.50'
  };
  const sanitizedDetails = sanitizeSecurityEventDetails(EVENT_TYPES.PHISHING_DECISION, rawDetailsWithPrivateFields);
  const sanitizedEvent = makeEvent({ details: sanitizedDetails });
  const equivalentSanitizedEvent = makeEvent({
    details: {
      ...eventA.details,
      targetUrl: 'https://example.test/login?token=REDACTED&campaign=security'
    }
  });
  assert.strictEqual(hashAuditEvent(sanitizedEvent), hashAuditEvent(equivalentSanitizedEvent));
  assert.strictEqual(Object.prototype.hasOwnProperty.call(sanitizedDetails, 'password'), false);
  assert.strictEqual(Object.prototype.hasOwnProperty.call(sanitizedDetails, 'cookies'), false);
  assert.strictEqual(Object.prototype.hasOwnProperty.call(sanitizedDetails, 'userIp'), false);

  assert.strictEqual(
    canonicalJsonStringify({ z: { b: 2, a: 1 }, a: true }),
    '{"a":true,"z":{"a":1,"b":2}}'
  );

  assertThrowsWithMessage(
    () => canonicalizeAuditEvent(makeEvent({ details: { ...eventA.details, password: 'blocked' } })),
    /Unapproved canonical audit detail field/
  );
  assertThrowsWithMessage(
    () => canonicalizeAuditEvent(makeEvent({ details: { ...eventA.details, riskScore: 90.5 } })),
    /must be an integer/
  );
  assertThrowsWithMessage(
    () => canonicalizeAuditEvent(makeEvent({ details: { ...eventA.details, riskScore: Number.NaN } })),
    /must be an integer/
  );
  assertThrowsWithMessage(
    () => canonicalizeAuditEvent(makeEvent({ details: { ...eventA.details, riskScore: undefined } })),
    /must be an integer/
  );
  assertThrowsWithMessage(
    () => canonicalizeAuditEvent(makeEvent({ details: { ...eventA.details, riskScore: Infinity } })),
    /must be an integer/
  );

  const canonical = JSON.parse(canonicalA);
  assert.strictEqual(canonical.occurredAt, '2026-08-25T12:00:00.000Z');
  assert.strictEqual(canonical.occurredAt.endsWith('Z'), true);
  assert.deepStrictEqual(Object.keys(canonical).sort(), Object.keys(canonical));

  console.log(JSON.stringify({
    ok: true,
    step: 'Blockchain Security Audit Phase B',
    canonicalBytesUtf8: Buffer.byteLength(canonicalA, 'utf8'),
    eventHash: hashAuditEvent(eventA),
    eventHashHexLength: hashAuditEvent(eventA).length,
    eventKey: deriveAuditEventKey(EVENT_ID),
    eventKeyHexLength: deriveAuditEventKey(EVENT_ID).length,
    equivalentCanonicalOutputStable: true,
    insertionOrderStable: true,
    approvedFieldChangesAffectHash: true,
    privateFieldsInfluenceCanonicalHash: false,
    invalidValuesRejected: true,
    note: 'No existing SecureSphere security/privacy module was invoked by this self-test.'
  }, null, 2));
}

run();
