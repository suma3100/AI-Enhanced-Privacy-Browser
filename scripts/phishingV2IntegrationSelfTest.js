const assert = require('assert');
const fs = require('fs');
const path = require('path');

const {
  createPhishingService,
  DETECTOR_SCRIPT,
  VERIFIER_SCRIPT,
  resolvePythonExecutable
} = require('../src/features/phishing/phishingService');
const {
  decidePhishingNavigation
} = require('../src/features/phishing/navigationRouting');
const {
  combinePhishingDecisions
} = require('../src/features/phishing/decisionCombiner');
const {
  normalizeAddressInput
} = require('../src/utils/urlUtils');

const projectRoot = path.resolve(__dirname, '..');
const servicePath = path.join(projectRoot, 'src', 'features', 'phishing', 'phishingService.js');
const source = fs.readFileSync(servicePath, 'utf8');
const rendererSource = fs.readFileSync(path.join(projectRoot, 'src', 'renderer', 'app.js'), 'utf8');

assert.equal(DETECTOR_SCRIPT, path.join('ml', 'runtime', 'phishing_detector_v2.py'));
assert.equal(VERIFIER_SCRIPT, path.join('ml', 'runtime', 'secondary_phishing_verifier.py'));
assert.ok(!source.includes('anaconda3'), 'phishingService.js must not contain an Anaconda path');
assert.ok(!source.includes('C:\\\\Users\\\\'), 'phishingService.js must not contain a hard-coded user path');
assert.ok(
  source.includes('resolvePackagedRuntimeExecutable'),
  'Phishing service must resolve the bundled packaged runtime'
);

assert.ok(
  source.includes('process.resourcesPath'),
  'Packaged phishing runtime must be resolved from Electron resources'
);

assert.ok(
  source.includes('SecureSpherePhishingRuntime.exe'),
  'Packaged phishing runtime executable must be configured'
);

assert.match(
  source,
  /const args\s*=\s*usePackagedRuntime\s*\?\s*\[command,\s*url\]\s*:\s*\[scriptPath,\s*url\]/s,
  'Packaged runtime must receive [command, url] and development Python must receive [scriptPath, url]'
);

assert.ok(
  source.includes('spawn(executable, args'),
  'Phishing runtime must spawn the selected executable with explicit arguments'
);
assert.ok(source.includes('shell: false'), 'Detector process must run without shell interpolation');
assert.ok(!/google\.com|github\.com|microsoftonline\.com|amazon\.in/i.test(source), 'phishing service must not contain domain-specific overrides');
assert.ok(!/phishingProbability\s*[+\-*/]=|risk_score\s*[+\-*/]=|riskScore\s*[+\-*/]=/.test(source), 'phishing service must not modify Stage-1 scores');
assert.ok(source.includes('safeVerificationCache'), 'Safe verification results must be cached briefly');
assert.ok(source.includes('verifierInflight'), 'Duplicate verification scans must share an in-flight promise');
assert.ok(source.includes("result.finalDecision === 'warn' || result.finalDecision === 'block'"), 'Warning tokens must be created only from finalDecision');
const demoFunctionStart = source.indexOf('function createDemoWarningPageUrl');
const runtimeFunctionStart = source.indexOf('function runRuntimeJson');

assert.ok(
  demoFunctionStart >= 0,
  'Demo phishing warning function must exist'
);

assert.ok(
  runtimeFunctionStart > demoFunctionStart,
  'Runtime launcher must appear after the demo warning function'
);

const demoFunctionSource = source.slice(
  demoFunctionStart,
  runtimeFunctionStart
);

assert.ok(
  !demoFunctionSource.includes('runDetector'),
  'Demo warning must not call the Stage-1 detector'
);

assert.ok(
  !demoFunctionSource.includes('runVerifier'),
  'Demo warning must not call the Stage-2 verifier'
);

assert.ok(
  !demoFunctionSource.includes('runRuntimeJson'),
  'Demo warning must not launch the phishing runtime'
);

assert.ok(
  !demoFunctionSource.includes('spawn('),
  'Demo warning must not spawn any external process'
);

const demoService = createPhishingService({ projectRoot, enabled: true });
const demoWarningUrl = demoService.createDemoWarningPageUrl();
assert.ok(
  demoWarningUrl.startsWith('privabrowse://phishing-warning/?token='),
  'Demo URL must produce the existing warning page'
);
const demoToken = new URL(demoWarningUrl).searchParams.get('token');
const demoState = demoService.getWarningPageState(demoToken);
assert.equal(demoState.result.demoMode, true, 'Demo warning state must be marked as demo mode');
assert.equal(demoState.result.finalDecision, 'warn', 'Demo warning must use warn final decision');
assert.equal(demoState.result.finalUrl, 'https://demo.invalid/login/verify');
assert.equal(demoState.result.stage1RiskScore, 78);
assert.equal(demoState.result.modelDisplayName, 'Calibrated Random Forest');
assert.equal(demoState.result.stage2Verdict, 'uncertain');
assert.equal(demoState.result.redirectCount, 0);
assert.equal(
  demoState.result.reason,
  'Demo mode: the destination contains suspicious URL patterns and could not be verified safely.'
);
assert.equal(
  demoService.proceedWarning(demoToken),
  'privabrowse://welcome/',
  'Proceed Anyway in demo mode must not navigate to demo.invalid'
);
assert.equal(
  demoService.getStatus().lastResult.demoMode,
  true,
  'Demo mode must not require a Python detector or verifier result'
);

const configured = path.join(projectRoot, 'fake-python.exe');
const originalPython = process.env.PHISHING_PYTHON;
process.env.PHISHING_PYTHON = configured;
assert.equal(resolvePythonExecutable(projectRoot), configured);
if (typeof originalPython === 'string') {
  process.env.PHISHING_PYTHON = originalPython;
} else {
  delete process.env.PHISHING_PYTHON;
}

const resolved = resolvePythonExecutable(projectRoot);
if (typeof originalPython === 'string' && originalPython.trim()) {
  assert.equal(resolved, originalPython.trim());
} else {
  assert.ok(
    resolved.endsWith(path.join('.venv', 'Scripts', 'python.exe')) ||
    resolved.endsWith(path.join('venv', 'Scripts', 'python.exe')) ||
    resolved === 'python' ||
    resolved === 'python3',
    `Unexpected Python resolution: ${resolved}`
  );
}

function assertRouting(result, expectedAction, message) {
  const route = decidePhishingNavigation(result);
  assert.equal(route.action, expectedAction, message);
  return route;
}

assertRouting(
  { finalDecision: 'allow', decision: 'block', prediction: 'phishing', warningPageUrl: 'privabrowse://phishing-warning/?token=bad' },
  'allow',
  'finalDecision=allow must never route to a warning token'
);
assertRouting(
  { finalDecision: 'warn', decision: 'allow', prediction: 'legitimate', warningPageUrl: 'privabrowse://phishing-warning/?token=warn' },
  'warn',
  'finalDecision=warn must create the warning flow even when prediction is legitimate'
);
assertRouting(
  { finalDecision: 'block', decision: 'allow', prediction: 'legitimate', warningPageUrl: 'privabrowse://phishing-warning/?token=block' },
  'block',
  'finalDecision=block must create the blocked flow'
);
assertRouting(
  { decision: 'allow', prediction: 'phishing', riskScore: 99, phishingProbability: 0.99 },
  'allow',
  'prediction=phishing with decision=allow must allow'
);
assertRouting(
  {
    decision: 'allow',
    prediction: 'phishing',
    riskScore: 99,
    phishingProbability: 0.99,
    networkError: 'ERR_NAME_NOT_RESOLVED'
  },
  'allow',
  'allow plus network failure must remain normal navigation/network-error handling'
);
assertRouting(
  {
    finalDecision: 'block',
    decision: 'block',
    stage1Decision: 'unavailable',
    stage2Verdict: 'skipped',
    unavailable: true,
    detectorError: true,
    prediction: 'unknown',
    warningPageUrl: 'privabrowse://phishing-warning/?token=unavailable'
  },
  'block',
  'detector unavailable must fail closed and block navigation'
);
assert.ok(
  source.includes(
    'Phishing protection is unavailable, so SecureSphere blocked this navigation for safety.'
  ),
  'Detector failure must use the explicit fail-closed protection-unavailable policy'
);

function combine(stage1Decision, stage2Verdict, extraStage2 = {}) {
  return combinePhishingDecisions(
    {
      decision: stage1Decision,
      phishingProbability: stage1Decision === 'block' ? 0.93 : 0.84,
      risk_score: stage1Decision === 'block' ? 93 : 84,
      modelVersion: 'V2',
      modelDisplayName: 'Calibrated Random Forest',
      reasons: ['Stage-1 URL characteristics were suspicious.']
    },
    stage2Verdict
      ? {
        verdict: stage2Verdict,
        confidence: stage2Verdict === 'safe' ? 0.7 : 0.9,
        reasons: ['Secondary verification reason.'],
        ...extraStage2
      }
      : null
  );
}

assert.equal(combine('allow', null).finalDecision, 'allow', 'Stage-1 allow must skip Stage-2 and allow');
assert.equal(combine('allow', null).verificationUsed, false, 'Stage-1 allow should not require Stage-2');
assert.equal(combine('warn', 'safe').finalDecision, 'allow', 'Stage-1 warn + Stage-2 safe must allow');
assert.equal(combine('warn', 'unsafe').finalDecision, 'block', 'Stage-1 warn + Stage-2 unsafe must block');
assert.equal(combine('warn', 'uncertain').finalDecision, 'warn', 'Stage-1 warn + Stage-2 uncertain must warn');
assert.equal(combine('block', 'safe').finalDecision, 'warn', 'Stage-1 block + Stage-2 safe must downgrade to warn');
const borderlineBlockSafe = combinePhishingDecisions(
  {
    decision: 'block',
    phishingProbability: 0.88729,
    risk_score: 89,
    blockThreshold: 0.87609,
    modelVersion: 'V2',
    modelDisplayName: 'Calibrated Random Forest',
    reasons: [
      'Stage-1 URL characteristics were suspicious.'
    ]
  },
  {
    verdict: 'safe',
    confidence: 0.7,
    feedMatch: false,
    exactUrlMatch: false,
    exactHostnameMatch: false,
    reasons: [
      'Secondary verification found no strong phishing evidence.'
    ]
  }
);

assert.equal(
  borderlineBlockSafe.finalDecision,
  'allow',
  'Borderline Stage-1 block + confident safe Stage-2 must allow'
);
assert.equal(
  combine('warn', 'safe', { feedMatch: true, exactUrlMatch: true }).finalDecision,
  'block',
  'Exact phishing-feed match must block'
);
assert.ok(
  combine('warn', 'safe', { feedMatch: true, exactUrlMatch: true }).reasons[0].includes('normalized URL'),
  'Exact URL feed match reason must say normalized URL'
);
assert.ok(
  combine('warn', 'safe', { feedMatch: true, exactHostnameMatch: true }).reasons[0].includes('hostname'),
  'Exact hostname feed match reason must say hostname'
);
assert.equal(
  decidePhishingNavigation({ finalDecision: 'allow', decision: 'block', warningPageUrl: 'privabrowse://phishing-warning/?token=bad' }).action,
  'allow',
  'Browser routing must use only finalDecision'
);
assertRouting(
  { decision: 'block', url: 'https://offline-phishing.invalid/', warningPageUrl: 'privabrowse://phishing-warning/?token=block' },
  'block',
  'offline phishing URL with block decision must show block page before network load'
);
assertRouting(
  { decision: 'warn', url: 'https://offline-warning.invalid/', warningPageUrl: 'privabrowse://phishing-warning/?token=warn' },
  'warn',
  'warn decision must show warning page before network load'
);

async function runLiveChecksIfRequested() {
  if (process.env.PHISHING_RUN_LIVE_CHECKS !== '1') {
    return;
  }

  const urls = [
    'https://google.com/',
    'https://github.com/login',
    'https://accounts.google.com/',
    'https://login.microsoftonline.com/',
    'https://www.amazon.in/'
  ];
  const service = createPhishingService({ projectRoot, enabled: true });

  for (const url of urls) {
    const result = await service.checkUrl(url);
    const route = decidePhishingNavigation(result);
    assert.equal(
      route.action,
      'allow',
      `Expected final navigation routing to allow ${url}; got ${route.action}`
    );
    assert.equal(
      result.unavailable,
      false,
      `Expected live detector to be available for ${url}; got ${result.reason}`
    );
    assert.equal(
      result.finalDecision,
      'allow',
      `Expected final decision allow for ${url}; got ${result.finalDecision}`
    );
    assert.equal(result.modelVersion, 'V2', `Expected model version V2 for ${url}`);
    assert.equal(
      result.modelDisplayName,
      'Calibrated Random Forest',
      `Expected readable model name for ${url}`
    );
  }
}

runLiveChecksIfRequested()
  .then(() => {
    console.log('Phishing V2 integration and navigation routing self-test passed.');
  })
  .catch((error) => {
    console.error(error);
    process.exit(1);
  });
