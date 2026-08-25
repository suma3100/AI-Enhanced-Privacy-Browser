const AUDIT_SCHEMA_VERSION = 1;
const AUDIT_SCHEMA_NAME = 'securesphere.security-audit.v1';

const EVENT_TYPES = Object.freeze({
  PHISHING_DECISION: 'PHISHING_DECISION',
  PHISHING_WARNING_SHOWN: 'PHISHING_WARNING_SHOWN',
  PROCEED_ANYWAY: 'PROCEED_ANYWAY',
  MALICIOUS_SITE_REPORTED: 'MALICIOUS_SITE_REPORTED',
  FALSE_POSITIVE_CORRECTED: 'FALSE_POSITIVE_CORRECTED',
  MODEL_VERSION_CHANGED: 'MODEL_VERSION_CHANGED',
  SECURITY_SETTING_CHANGED: 'SECURITY_SETTING_CHANGED',
  PRIVACY_MODE_CHANGED: 'PRIVACY_MODE_CHANGED'
});

const EVENT_DEFINITIONS = Object.freeze({
  [EVENT_TYPES.PHISHING_DECISION]: Object.freeze({
    code: 1,
    sourceModule: 'phishing',
    defaultSeverity: 'high'
  }),
  [EVENT_TYPES.PHISHING_WARNING_SHOWN]: Object.freeze({
    code: 2,
    sourceModule: 'phishing',
    defaultSeverity: 'warning'
  }),
  [EVENT_TYPES.PROCEED_ANYWAY]: Object.freeze({
    code: 3,
    sourceModule: 'phishing',
    defaultSeverity: 'high'
  }),
  [EVENT_TYPES.MALICIOUS_SITE_REPORTED]: Object.freeze({
    code: 4,
    sourceModule: 'phishing',
    defaultSeverity: 'high'
  }),
  [EVENT_TYPES.FALSE_POSITIVE_CORRECTED]: Object.freeze({
    code: 5,
    sourceModule: 'phishing',
    defaultSeverity: 'warning'
  }),
  [EVENT_TYPES.MODEL_VERSION_CHANGED]: Object.freeze({
    code: 6,
    sourceModule: 'phishing',
    defaultSeverity: 'info'
  }),
  [EVENT_TYPES.SECURITY_SETTING_CHANGED]: Object.freeze({
    code: 7,
    sourceModule: 'security-settings',
    defaultSeverity: 'warning'
  }),
  [EVENT_TYPES.PRIVACY_MODE_CHANGED]: Object.freeze({
    code: 8,
    sourceModule: 'ip-privacy',
    defaultSeverity: 'info'
  })
});

const EVENT_TYPE_CODES = Object.freeze(
  Object.fromEntries(
    Object.entries(EVENT_DEFINITIONS).map(([eventType, definition]) => [
      eventType,
      definition.code
    ])
  )
);

const SEVERITIES = Object.freeze(['info', 'warning', 'high', 'critical']);

function getEventDefinition(eventType) {
  const definition = EVENT_DEFINITIONS[eventType];
  if (!definition) {
    throw new Error(`Unsupported security audit event type: ${String(eventType || '')}`);
  }
  return definition;
}

module.exports = {
  AUDIT_SCHEMA_NAME,
  AUDIT_SCHEMA_VERSION,
  EVENT_TYPES,
  EVENT_DEFINITIONS,
  EVENT_TYPE_CODES,
  SEVERITIES,
  getEventDefinition
};
