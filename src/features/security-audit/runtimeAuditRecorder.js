const path = require('path');
const { EVENT_TYPES } = require('./auditEventTypes');
const { createAuditRepository } = require('./auditRepository');
const { createAuditService } = require('./auditService');
const { createBlockchainAuditAdapter } = require('./blockchainAdapter');
const {
  VERIFICATION_STATUSES,
  createVerificationService
} = require('./verificationService');

const IMPORTANT_SECURITY_SETTING_KEYS = Object.freeze([
  'phishingProtection',
  'trackerBlocking',
  'fingerprintProtection'
]);

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function probabilityToBasisPoints(value) {
  if (value === null || typeof value === 'undefined') {
    return null;
  }

  const probability = Number(value);
  if (!Number.isFinite(probability)) {
    return null;
  }

  return Math.min(10000, Math.max(0, Math.round(probability * 10000)));
}

function normalizeRiskScore(result) {
  const riskScore = Number(result?.stage1RiskScore ?? result?.risk_score ?? result?.riskScore);
  if (!Number.isFinite(riskScore)) {
    return 0;
  }
  return Math.min(100, Math.max(0, Math.round(riskScore)));
}

function normalizeStage2Result(value) {
  const stage2 = String(value || '').toLowerCase();
  if (stage2 === 'unsafe' || stage2 === 'phishing') {
    return 'phishing';
  }
  if (stage2 === 'safe') {
    return 'safe';
  }
  if (stage2 === 'skipped' || stage2 === 'not_run') {
    return 'not_run';
  }
  if (stage2 === 'unavailable') {
    return 'unavailable';
  }
  return 'uncertain';
}

function reasonCodesFromResult(result) {
  const values = Array.isArray(result?.combinedReasons)
    ? result.combinedReasons
    : (Array.isArray(result?.reasons) ? result.reasons : [result?.reason]);

  return values
    .map((value) => String(value || '').trim())
    .filter(Boolean)
    .slice(0, 20);
}

function mapPrivacyMode(mode) {
  const normalized = String(mode || '').toLowerCase();
  if (normalized === 'direct') {
    return 'off';
  }
  if (normalized === 'relay' || normalized === 'standard' || normalized === 'standard_privacy') {
    return 'standard_privacy';
  }
  return '';
}

function hasConfiguredBlockchainWriter(env = process.env) {
  return Boolean(
    env.SECURESPHERE_AUDIT_CONTRACT_ADDRESS &&
    env.SECURESPHERE_AUDIT_WRITER_PRIVATE_KEY
  );
}

function createSecurityAuditRuntime({
  databasePath,
  blockchainAdapter = null,
  now
}) {
  const repository = createAuditRepository({ databasePath });
  const auditService = createAuditService({ repository, now });
  const verificationService = createVerificationService({
    repository,
    blockchainAdapter: blockchainAdapter || {
      getAnchor() {
        return Promise.resolve({
          ok: false,
          code: 'CHAIN_UNAVAILABLE',
          message: 'Security audit blockchain adapter is not configured'
        });
      }
    }
  });

  async function recordWithAnchor(eventInput) {
    return auditService.recordSecurityEventWithAnchor({
      ...eventInput,
      blockchainAdapter
    });
  }

  return {
    repository,

    recordPhishingDecision(result, options = {}) {
      const decision = String(result?.finalDecision || result?.decision || '').toLowerCase();
      if (decision !== 'warn' && decision !== 'block') {
        return Promise.resolve({
          eventRecorded: false,
          skipped: true,
          reason: 'PHISHING_DECISION audits only warn/block decisions'
        });
      }

      return recordWithAnchor({
        eventId: options.eventId,
        eventType: EVENT_TYPES.PHISHING_DECISION,
        details: {
          targetUrl: result.finalUrl || result.load_url || result.url,
          decision,
          riskScore: normalizeRiskScore(result),
          phishingProbabilityBasisPoints: probabilityToBasisPoints(
            result.stage1Probability ?? result.phishingProbability
          ),
          stage2Result: normalizeStage2Result(result.stage2Verdict),
          modelVersion: result.modelVersion || result.model_used || 'V2',
          modelDisplayName: result.modelDisplayName || 'Calibrated Random Forest',
          reasonCodes: reasonCodesFromResult(result)
        }
      });
    },

    recordPhishingWarningShown({ decisionEventId, warningLevel }, options = {}) {
      if (!UUID_PATTERN.test(String(decisionEventId || ''))) {
        return Promise.resolve({
          eventRecorded: false,
          skipped: true,
          reason: 'Missing PHISHING_DECISION event correlation ID'
        });
      }

      return recordWithAnchor({
        eventId: options.eventId,
        eventType: EVENT_TYPES.PHISHING_WARNING_SHOWN,
        details: {
          decisionEventId,
          warningLevel
        }
      });
    },

    recordProceedAnyway({ decisionEventId }, options = {}) {
      if (!UUID_PATTERN.test(String(decisionEventId || ''))) {
        return Promise.resolve({
          eventRecorded: false,
          skipped: true,
          reason: 'Missing PHISHING_DECISION event correlation ID'
        });
      }

      return recordWithAnchor({
        eventId: options.eventId,
        eventType: EVENT_TYPES.PROCEED_ANYWAY,
        details: {
          decisionEventId,
          action: 'proceed_anyway'
        }
      });
    },

    recordSecuritySettingChanged({ settingKey, oldValue, newValue }, options = {}) {
      if (!IMPORTANT_SECURITY_SETTING_KEYS.includes(settingKey) || oldValue === newValue) {
        return Promise.resolve({
          eventRecorded: false,
          skipped: true,
          reason: 'Setting is not audited or did not change'
        });
      }

      return recordWithAnchor({
        eventId: options.eventId,
        eventType: EVENT_TYPES.SECURITY_SETTING_CHANGED,
        details: {
          settingKey,
          oldValue,
          newValue
        }
      });
    },

    recordPrivacyModeChanged({ previousMode, newMode, reasonCode = 'user_setting_change' }, options = {}) {
      const previousAuditMode = mapPrivacyMode(previousMode);
      const newAuditMode = mapPrivacyMode(newMode);
      if (!previousAuditMode || !newAuditMode || previousAuditMode === newAuditMode) {
        return Promise.resolve({
          eventRecorded: false,
          skipped: true,
          reason: 'Privacy mode is not audited or did not change'
        });
      }

      return recordWithAnchor({
        eventId: options.eventId,
        eventType: EVENT_TYPES.PRIVACY_MODE_CHANGED,
        details: {
          previousMode: previousAuditMode,
          newMode: newAuditMode,
          reasonCode
        }
      });
    },

    retryPendingAnchors(options = {}) {
      return auditService.retryPendingAnchors({
        ...options,
        blockchainAdapter: options.blockchainAdapter || blockchainAdapter
      });
    },

    listRecentEventsForUi(limit = 20) {
      return repository.listRecentEventsWithAnchors(limit).map((event) => ({
        eventId: event.eventId,
        eventType: event.eventType,
        occurredAtUtc: event.occurredAtUtc,
        severity: event.severity,
        schemaVersion: event.schemaVersion,
        sourceModule: event.sourceModule,
        anchorStatus: event.anchor?.anchorStatus || 'not_anchored',
        transactionHash: event.anchor?.transactionHash || null,
        blockNumber: event.anchor?.blockNumber || null,
        chainId: event.anchor?.chainId || null,
        anchoredAtUtc: event.anchor?.anchoredAtUtc || null
      }));
    },

    async verifyEventForUi(eventId) {
      const normalizedEventId = String(eventId || '').toLowerCase();
      if (!UUID_PATTERN.test(normalizedEventId)) {
        return {
          ok: false,
          status: VERIFICATION_STATUSES.VERIFICATION_ERROR,
          eventId: normalizedEventId || null,
          message: 'Invalid audit event ID'
        };
      }

      const result = await verificationService.verifyEvent(normalizedEventId);
      return {
        ok: result.ok,
        status: result.status,
        eventId: result.eventId || normalizedEventId,
        eventKey: result.eventKey || null,
        currentDatabaseHash: result.currentDatabaseHash || null,
        blockchainHash: result.blockchainHash || null,
        eventType: result.eventType || null,
        schemaVersion: result.schemaVersion || null,
        chainId: result.chainId || null,
        contractAddress: result.contractAddress || null,
        transactionHash: result.transactionHash || null,
        blockNumber: result.blockNumber || null,
        proofSequence: result.proofSequence || null,
        localAnchorStatus: result.localAnchorStatus || null,
        adapterCode: result.adapterCode || null
      };
    },

    close() {
      repository.close();
    }
  };
}

function createSecurityAuditRuntimeFromEnvironment({
  userDataPath,
  env = process.env
}) {
  const databasePath = path.join(userDataPath, 'security-audit', 'security-audit.db');
  const blockchainAdapter = hasConfiguredBlockchainWriter(env)
    ? createBlockchainAuditAdapter()
    : null;

  return createSecurityAuditRuntime({
    databasePath,
    blockchainAdapter
  });
}

module.exports = {
  IMPORTANT_SECURITY_SETTING_KEYS,
  createSecurityAuditRuntime,
  createSecurityAuditRuntimeFromEnvironment,
  mapPrivacyMode,
  probabilityToBasisPoints
};
