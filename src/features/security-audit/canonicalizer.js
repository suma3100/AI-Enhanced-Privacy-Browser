const {
  AUDIT_SCHEMA_NAME,
  AUDIT_SCHEMA_VERSION,
  SEVERITIES,
  getEventDefinition
} = require('./auditEventTypes');
const { getEventDetailSchema } = require('./eventSchemas');
const { sanitizeSecurityEventDetails } = require('./auditSanitizer');

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function normalizeUtcTimestamp(value, fieldName) {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new Error(`${fieldName} must be a valid UTC timestamp`);
  }

  const normalized = date.toISOString();
  if (!normalized.endsWith('Z')) {
    throw new Error(`${fieldName} must be normalized to UTC`);
  }
  return normalized;
}

function assertApprovedDetailFields(eventType, details) {
  if (!details || typeof details !== 'object' || Array.isArray(details)) {
    throw new Error('Canonical audit event details must be an object');
  }

  const schema = getEventDetailSchema(eventType);
  for (const fieldName of Object.keys(details)) {
    if (!Object.prototype.hasOwnProperty.call(schema, fieldName)) {
      throw new Error(`Unapproved canonical audit detail field: ${fieldName}`);
    }
  }
}

function assertCanonicalValue(value, path) {
  if (value === undefined) {
    throw new Error(`Canonical audit value cannot be undefined: ${path}`);
  }

  if (value === null || typeof value === 'string' || typeof value === 'boolean') {
    return;
  }

  if (typeof value === 'number') {
    if (!Number.isInteger(value) || !Number.isFinite(value)) {
      throw new Error(`Canonical audit number must be a finite integer: ${path}`);
    }
    return;
  }

  if (Array.isArray(value)) {
    value.forEach((item, index) => assertCanonicalValue(item, `${path}[${index}]`));
    return;
  }

  if (typeof value === 'object') {
    for (const [key, childValue] of Object.entries(value)) {
      assertCanonicalValue(childValue, `${path}.${key}`);
    }
    return;
  }

  throw new Error(`Unsupported canonical audit value at ${path}`);
}

function canonicalJsonStringify(value) {
  assertCanonicalValue(value, '$');

  if (value === null || typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    return JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    return `[${value.map(canonicalJsonStringify).join(',')}]`;
  }

  const keys = Object.keys(value).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJsonStringify(value[key])}`).join(',')}}`;
}

function buildCanonicalAuditEvent(event) {
  if (!event || typeof event !== 'object' || Array.isArray(event)) {
    throw new Error('Canonical audit event must be an object');
  }

  const eventType = event.eventType;
  const definition = getEventDefinition(eventType);
  const eventId = String(event.eventId || '').toLowerCase();
  if (!UUID_PATTERN.test(eventId)) {
    throw new Error('Canonical audit eventId must be a UUID');
  }

  const schemaVersion = Number(event.schemaVersion);
  if (schemaVersion !== AUDIT_SCHEMA_VERSION) {
    throw new Error(`Unsupported canonical audit schema version: ${String(event.schemaVersion)}`);
  }

  const sourceModule = event.sourceModule || definition.sourceModule;
  if (sourceModule !== definition.sourceModule) {
    throw new Error('Canonical audit source module does not match the event type');
  }

  const severity = event.severity || definition.defaultSeverity;
  if (!SEVERITIES.includes(severity)) {
    throw new Error(`Unsupported canonical audit severity: ${String(severity || '')}`);
  }

  assertApprovedDetailFields(eventType, event.details);
  const details = sanitizeSecurityEventDetails(eventType, event.details);

  const canonicalEvent = {
    schema: AUDIT_SCHEMA_NAME,
    eventId,
    eventType,
    occurredAt: normalizeUtcTimestamp(event.occurredAtUtc || event.occurredAt, 'occurredAt'),
    source: sourceModule,
    severity,
    details
  };

  assertCanonicalValue(canonicalEvent, '$');
  return canonicalEvent;
}

function canonicalizeAuditEvent(event) {
  return canonicalJsonStringify(buildCanonicalAuditEvent(event));
}

function canonicalizeAuditEventToBuffer(event) {
  return Buffer.from(canonicalizeAuditEvent(event), 'utf8');
}

module.exports = {
  buildCanonicalAuditEvent,
  canonicalJsonStringify,
  canonicalizeAuditEvent,
  canonicalizeAuditEventToBuffer
};
