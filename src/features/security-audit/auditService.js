const crypto = require('crypto');
const {
  AUDIT_SCHEMA_VERSION,
  SEVERITIES,
  getEventDefinition
} = require('./auditEventTypes');
const {
  sanitizeSecurityEventDetails
} = require('./auditSanitizer');

function normalizeUtcTimestamp(value, fieldName) {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new Error(`${fieldName} must be a valid date/time`);
  }
  return date.toISOString();
}

function createAuditService({ repository, now = () => new Date() }) {
  if (!repository || typeof repository.insertEvent !== 'function') {
    throw new Error('A security audit repository is required');
  }

  return {
    recordSecurityEvent({
      eventId = crypto.randomUUID(),
      eventType,
      occurredAt = now(),
      severity,
      details
    }) {
      const definition = getEventDefinition(eventType);
      const normalizedSeverity = severity || definition.defaultSeverity;

      if (!SEVERITIES.includes(normalizedSeverity)) {
        throw new Error(`Unsupported audit severity: ${String(normalizedSeverity || '')}`);
      }

      const event = {
        eventId: String(eventId).toLowerCase(),
        eventType,
        eventTypeCode: definition.code,
        occurredAtUtc: normalizeUtcTimestamp(occurredAt, 'occurredAt'),
        sourceModule: definition.sourceModule,
        severity: normalizedSeverity,
        schemaVersion: AUDIT_SCHEMA_VERSION,
        details: sanitizeSecurityEventDetails(eventType, details),
        createdAtUtc: normalizeUtcTimestamp(now(), 'createdAt')
      };

      return repository.insertEvent(event);
    },

    getEvent(eventId) {
      return repository.getEventById(eventId);
    },

    listEvents(limit) {
      return repository.listEvents(limit);
    }
  };
}

module.exports = {
  createAuditService
};
