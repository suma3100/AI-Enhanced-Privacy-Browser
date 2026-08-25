const crypto = require('crypto');
const { canonicalizeAuditEventToBuffer } = require('./canonicalizer');

const EVENT_KEY_PREFIX = 'securesphere:audit-event:';
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;

function sha256Hex(bufferOrString) {
  return crypto
    .createHash('sha256')
    .update(bufferOrString)
    .digest('hex');
}

function hashAuditEvent(event) {
  const eventHash = sha256Hex(canonicalizeAuditEventToBuffer(event));
  if (!SHA256_HEX_PATTERN.test(eventHash)) {
    throw new Error('Generated audit event hash is not a lowercase SHA-256 hex digest');
  }
  return eventHash;
}

function deriveAuditEventKey(eventId) {
  const normalizedEventId = String(eventId || '').toLowerCase();
  const eventKey = sha256Hex(`${EVENT_KEY_PREFIX}${normalizedEventId}`);
  if (!SHA256_HEX_PATTERN.test(eventKey)) {
    throw new Error('Generated audit event key is not a lowercase SHA-256 hex digest');
  }
  return eventKey;
}

module.exports = {
  EVENT_KEY_PREFIX,
  deriveAuditEventKey,
  hashAuditEvent,
  sha256Hex
};
