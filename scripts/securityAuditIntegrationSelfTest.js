const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { createBlockchainAuditAdapter } = require('../src/features/security-audit/blockchainAdapter');
const { createSecurityAuditRuntime } = require('../src/features/security-audit/runtimeAuditRecorder');

const VALID_CONTRACT_ADDRESS = '0x0000000000000000000000000000000000000001';
const WRITER_PRIVATE_KEY = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d';
const ARTIFACT_PATH = path.resolve(
  __dirname,
  '../blockchain/artifacts/contracts/SecureSphereSecurityAudit.sol/SecureSphereSecurityAudit.json'
);

function makeUnavailableAdapter() {
  return createBlockchainAuditAdapter({
    config: {
      rpcUrl: 'http://127.0.0.1:9',
      contractAddress: VALID_CONTRACT_ADDRESS,
      writerPrivateKey: WRITER_PRIVATE_KEY,
      expectedChainId: '31337',
      contractArtifactPath: ARTIFACT_PATH
    }
  });
}

function samplePhishingResult(overrides = {}) {
  return {
    url: 'https://demo:secret@example.test/login?token=abc123&campaign=security#fragment',
    load_url: 'https://demo:secret@example.test/login?token=abc123&campaign=security#fragment',
    finalUrl: 'https://demo:secret@example.test/login?token=abc123&campaign=security#fragment',
    finalDecision: 'block',
    risk_score: 90,
    phishingProbability: 0.9049434527,
    stage2Verdict: 'unsafe',
    modelVersion: 'V2',
    modelDisplayName: 'Calibrated Random Forest',
    combinedReasons: ['SUSPICIOUS_URL_PATTERN'],
    ...overrides
  };
}

function run() {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'securesphere-audit-integration-'));
  const runtime = createSecurityAuditRuntime({
    databasePath: path.join(tempRoot, 'security-audit.db'),
    blockchainAdapter: makeUnavailableAdapter(),
    now: () => new Date('2026-08-25T12:00:00.000Z')
  });

  return Promise.resolve()
    .then(async () => {
      const originalResult = samplePhishingResult();
      const phishing = await runtime.recordPhishingDecision(originalResult);
      assert.strictEqual(phishing.eventRecorded, true);
      assert.strictEqual(phishing.anchorStatus, 'pending');
      assert.strictEqual(phishing.blockchainAnchored, false);
      assert.strictEqual(phishing.blockchainErrorCode, 'CHAIN_UNAVAILABLE');

      const phishingEvent = runtime.repository.getEventById(phishing.eventId);
      assert.strictEqual(phishingEvent.eventType, 'PHISHING_DECISION');
      assert.strictEqual(phishingEvent.details.decision, 'block');
      assert.strictEqual(phishingEvent.details.phishingProbabilityBasisPoints, 9049);
      assert.strictEqual(phishingEvent.details.riskScore, 90);
      assert.strictEqual(phishingEvent.details.stage2Result, 'phishing');
      assert.strictEqual(phishingEvent.details.targetUrl.includes('secret'), false);
      assert.strictEqual(new URL(phishingEvent.details.targetUrl).searchParams.get('token'), 'REDACTED');
      assert.strictEqual(runtime.repository.getAnchorByEventId(phishing.eventId).anchorStatus, 'pending');

      const allow = await runtime.recordPhishingDecision(samplePhishingResult({
        finalDecision: 'allow',
        decision: 'allow'
      }));
      assert.strictEqual(allow.eventRecorded, false);
      assert.strictEqual(runtime.repository.countEvents(), 1);

      const shown = await runtime.recordPhishingWarningShown({
        decisionEventId: phishing.eventId,
        warningLevel: 'block'
      });
      assert.strictEqual(shown.eventRecorded, true);
      assert.strictEqual(runtime.repository.getEventById(shown.eventId).eventType, 'PHISHING_WARNING_SHOWN');

      const proceed = await runtime.recordProceedAnyway({
        decisionEventId: phishing.eventId
      });
      assert.strictEqual(proceed.eventRecorded, true);
      assert.strictEqual(runtime.repository.getEventById(proceed.eventId).eventType, 'PROCEED_ANYWAY');

      const setting = await runtime.recordSecuritySettingChanged({
        settingKey: 'trackerBlocking',
        oldValue: true,
        newValue: false
      });
      assert.strictEqual(setting.eventRecorded, true);
      const settingEvent = runtime.repository.getEventById(setting.eventId);
      assert.strictEqual(settingEvent.eventType, 'SECURITY_SETTING_CHANGED');
      assert.deepStrictEqual(Object.keys(settingEvent.details).sort(), ['newValue', 'oldValue', 'settingKey']);

      const cosmetic = await runtime.recordSecuritySettingChanged({
        settingKey: 'startupPage',
        oldValue: 'a',
        newValue: 'b'
      });
      assert.strictEqual(cosmetic.eventRecorded, false);

      const privacy = await runtime.recordPrivacyModeChanged({
        previousMode: 'direct',
        newMode: 'relay'
      });
      assert.strictEqual(privacy.eventRecorded, true);
      const privacyEvent = runtime.repository.getEventById(privacy.eventId);
      assert.strictEqual(privacyEvent.eventType, 'PRIVACY_MODE_CHANGED');
      assert.strictEqual(privacyEvent.details.previousMode, 'off');
      assert.strictEqual(privacyEvent.details.newMode, 'standard_privacy');
      assert.strictEqual(Object.prototype.hasOwnProperty.call(privacyEvent.details, 'targetUrl'), false);
      assert.strictEqual(Object.prototype.hasOwnProperty.call(privacyEvent.details, 'userIp'), false);

      console.log(JSON.stringify({
        ok: true,
        step: 'Blockchain Security Audit Phase G',
        phishingDecisionEvent: phishing.eventId,
        phishingAnchorStatus: phishing.anchorStatus,
        warningShownRecorded: shown.eventRecorded,
        proceedAnywayRecorded: proceed.eventRecorded,
        securitySettingRecorded: setting.eventRecorded,
        cosmeticSettingSkipped: cosmetic.skipped,
        privacyModeRecorded: privacy.eventRecorded,
        totalEvents: runtime.repository.countEvents(),
        note: 'No SecureSphere browser runtime or renderer module was invoked by this self-test.'
      }, null, 2));
    })
    .finally(() => {
      runtime.close();
      fs.rmSync(tempRoot, { recursive: true, force: true });
    });
}

run();
