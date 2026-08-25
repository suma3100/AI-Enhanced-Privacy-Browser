const { EVENT_TYPES } = require('./auditEventTypes');

const SECURITY_SETTING_KEYS = Object.freeze([
  'phishingProtection',
  'trackerBlocking',
  'fingerprintProtection',
  'ipPrivacyMode',
  'warnThreshold',
  'blockThreshold',
  'secureDnsEnabled',
  'allowlistVersion'
]);

const EVENT_DETAIL_SCHEMAS = Object.freeze({
  [EVENT_TYPES.PHISHING_DECISION]: Object.freeze({
    targetUrl: { type: 'url', required: true },
    decision: { type: 'enum', values: ['warn', 'block'], required: true },
    riskScore: { type: 'integer', min: 0, max: 100, required: true },
    phishingProbabilityBasisPoints: {
      type: 'integer',
      min: 0,
      max: 10000,
      required: false,
      nullable: true
    },
    stage2Result: {
      type: 'enum',
      values: ['safe', 'phishing', 'uncertain', 'not_run', 'unavailable'],
      required: false,
      nullable: true
    },
    modelVersion: { type: 'string', maxLength: 64, required: true },
    modelDisplayName: { type: 'string', maxLength: 120, required: false },
    reasonCodes: {
      type: 'stringArray',
      maxItems: 20,
      maxItemLength: 160,
      required: false
    }
  }),

  [EVENT_TYPES.PHISHING_WARNING_SHOWN]: Object.freeze({
    decisionEventId: { type: 'uuid', required: true },
    warningLevel: { type: 'enum', values: ['warn', 'block'], required: true }
  }),

  [EVENT_TYPES.PROCEED_ANYWAY]: Object.freeze({
    decisionEventId: { type: 'uuid', required: true },
    action: { type: 'enum', values: ['proceed_anyway'], required: true }
  }),

  [EVENT_TYPES.MALICIOUS_SITE_REPORTED]: Object.freeze({
    targetUrl: { type: 'url', required: true },
    reportCategory: { type: 'string', maxLength: 64, required: true },
    reportSource: {
      type: 'enum',
      values: ['user', 'system', 'external_feed'],
      required: true
    }
  }),

  [EVENT_TYPES.FALSE_POSITIVE_CORRECTED]: Object.freeze({
    originalEventId: { type: 'uuid', required: true },
    previousClassification: {
      type: 'enum',
      values: ['warn', 'block'],
      required: true
    },
    correctedClassification: {
      type: 'enum',
      values: ['allow', 'warn'],
      required: true
    },
    correctionReasonCode: { type: 'string', maxLength: 96, required: true }
  }),

  [EVENT_TYPES.MODEL_VERSION_CHANGED]: Object.freeze({
    previousModelVersion: {
      type: 'string',
      maxLength: 64,
      required: false,
      nullable: true
    },
    newModelVersion: { type: 'string', maxLength: 64, required: true },
    modelAlgorithm: { type: 'string', maxLength: 120, required: true },
    modelArtifactHash: {
      type: 'sha256Hex',
      required: false,
      nullable: true
    }
  }),

  [EVENT_TYPES.SECURITY_SETTING_CHANGED]: Object.freeze({
    settingKey: {
      type: 'enum',
      values: SECURITY_SETTING_KEYS,
      required: true
    },
    oldValue: { type: 'primitive', required: true, nullable: true },
    newValue: { type: 'primitive', required: true, nullable: true }
  }),

  [EVENT_TYPES.PRIVACY_MODE_CHANGED]: Object.freeze({
    previousMode: {
      type: 'enum',
      values: ['off', 'standard_privacy'],
      required: true
    },
    newMode: {
      type: 'enum',
      values: ['off', 'standard_privacy'],
      required: true
    },
    reasonCode: { type: 'string', maxLength: 96, required: false }
  })
});

function getEventDetailSchema(eventType) {
  const schema = EVENT_DETAIL_SCHEMAS[eventType];
  if (!schema) {
    throw new Error(`No audit detail schema is defined for ${String(eventType || '')}`);
  }
  return schema;
}

module.exports = {
  SECURITY_SETTING_KEYS,
  EVENT_DETAIL_SCHEMAS,
  getEventDetailSchema
};
