const path = require('path');
const crypto = require('crypto');
const fs = require('fs');
const { spawn } = require('child_process');

const {
  isInternalUrl,
  isSafeHttpUrl
} = require('../../utils/urlUtils');
const {
  combinePhishingDecisions
} = require('./decisionCombiner');
const DETECTOR_TIMEOUT_MS = 30000;
const VERIFIER_TIMEOUT_MS = 18000;
const PACKAGED_WARMUP_TIMEOUT_MS = 180000;
const PACKAGED_WARMUP_URL = 'https://example.com/';
const SAFE_VERIFICATION_CACHE_MS = 5 * 60 * 1000;
const MAX_WARNING_STATES = 100;
const DETECTOR_SCRIPT = path.join(
  'ml',
  'runtime',
  'phishing_detector_v2.py'
);

const STAGE1_SCRIPT = path.join(
  'ml',
  'runtime',
  'phishing_stage1_gate_v1.py'
);

const VERIFIER_SCRIPT = path.join(
  'ml',
  'runtime',
  'secondary_phishing_verifier.py'
);
const PHISHING_ROUTE_ENV = 'SECURESPHERE_PHISHING_ROUTE';
const PHISHING_SOCKS_HOST_ENV = 'SECURESPHERE_PHISHING_SOCKS_HOST';
const PHISHING_SOCKS_PORT_ENV = 'SECURESPHERE_PHISHING_SOCKS_PORT';
const PACKAGED_RUNTIME = path.join(
  'phishing',
  'SecureSpherePhishingRuntime',
  'SecureSpherePhishingRuntime.exe'
);
const DEBUG_URL_LIMIT = 220;
const GENERIC_SUSPICIOUS_COMBINATION_REASON = 'The trained model detected a suspicious combination of URL characteristics.';
const DEMO_WARNING_TARGET = 'https://demo.invalid/login/verify';
const DEMO_WARNING_REASON = 'Demo mode: the destination contains suspicious URL patterns and could not be verified safely.';

function truncateForLog(value) {
  const text = String(value || '');
  return text.length > DEBUG_URL_LIMIT ? `${text.slice(0, DEBUG_URL_LIMIT)}...` : text;
}

function redactUrlForLog(value) {
  const text = truncateForLog(value);

  try {
    const parsed = new URL(text);
    if (parsed.search) {
      parsed.search = '?[query]';
    }
    return parsed.toString();
  } catch {
    return text.replace(/https?:\/\/[^\s"']+/gi, (match) => {
      try {
        const parsed = new URL(match);
        if (parsed.search) {
          parsed.search = '?[query]';
        }
        return parsed.toString();
      } catch {
        return match;
      }
    });
  }
}

function readableModelName(value) {
  const key = String(value || '').toLowerCase();
  if (key.includes('randomforest') || key.includes('random_forest')) {
    return 'Calibrated Random Forest';
  }
  if (key.includes('gradientboosting') || key.includes('gradient_boosting')) {
    return 'Calibrated Gradient Boosting';
  }
  if (key.includes('histgradient')) {
    return 'Calibrated HistGradientBoosting';
  }
  if (key.includes('logistic')) {
    return 'Calibrated Logistic Regression';
  }
  if (key.includes('svc') || key.includes('support_vector')) {
    return 'Calibrated Support Vector Machine';
  }
  return value ? String(value) : 'unknown';
}

function resolvePythonExecutable(projectRoot) {
  const configured = process.env.PHISHING_PYTHON;

  if (configured && configured.trim()) {
    return configured.trim();
  }

  const candidates = [
    path.join(projectRoot, '.venv', 'Scripts', 'python.exe'),
    path.join(projectRoot, 'venv', 'Scripts', 'python.exe')
  ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }

  return process.platform === 'win32' ? 'python' : 'python3';
}

function resolvePackagedRuntimeExecutable() {
  if (process.platform !== 'win32' || !process.resourcesPath) {
    return '';
  }

  const candidate = path.join(process.resourcesPath, PACKAGED_RUNTIME);

  return fs.existsSync(candidate) ? candidate : '';
}
function extractJsonPayload(rawOutput) {
  const trimmed = String(rawOutput || '').trim();

  if (!trimmed) {
    throw new Error('Detector output was empty');
  }

  try {
    return JSON.parse(trimmed);
  } catch (error) {
    throw new Error(`Detector stdout was not a single JSON object: ${error.message}`);
  }
}

function normalizeDecision(value) {
  const decision = String(value || '').toLowerCase();

  if (decision === 'block' || decision === 'warn' || decision === 'allow') {
    return decision;
  }

  return 'allow';
}

function buildDetectorErrorResult(url, reason) {
  return {
    url,
    prediction: 'unknown',
    risk_score: 0,
    phishingProbability: null,
    decision: 'allow',
    reason,
    model_used: 'v2-unavailable',
    modelVersion: 'V2',
    modelDisplayName: 'Unavailable',
    modelAlgorithm: 'unknown',
    detectorError: true,
    unavailable: true
  };
}

function buildVerifierErrorResult(url, reason) {
  return {
    valid: false,
    verdict: 'uncertain',
    confidence: 0,
    originalUrl: url,
    finalUrl: null,
    finalHostname: '',
    finalRegisteredDomain: '',
    redirectCount: 0,
    statusCode: null,
    contentType: '',
    feedMatch: false,
    signals: [],
    reasons: [GENERIC_SUSPICIOUS_COMBINATION_REASON],
    error: reason
  };
}

function normalizeResult(url, payload) {
  const result = payload && typeof payload === 'object' ? payload : {};

  return {
    url: result.normalizedUrl || result.url || url,
    prediction: normalizePrediction(result.prediction),
    risk_score: Number.isFinite(Number(result.riskScore ?? result.risk_score))
      ? Number(result.riskScore ?? result.risk_score)
      : 0,
    phishingProbability: Number.isFinite(Number(result.phishingProbability))
      ? Number(result.phishingProbability)
      : null,
    decision: normalizeDecision(result.decision),
    reason: formatReason(result),
    model_used: typeof result.modelVersion === 'string'
      ? result.modelVersion
      : (typeof result.model_used === 'string' ? result.model_used : 'unknown'),
    modelVersion: typeof result.modelVersion === 'string'
      ? String(result.modelVersion).toUpperCase()
      : 'V2',
    modelAlgorithm: typeof result.modelAlgorithm === 'string' ? result.modelAlgorithm : 'unknown',
    modelDisplayName: typeof result.modelDisplayName === 'string'
      ? result.modelDisplayName
      : readableModelName(result.modelAlgorithm || result.model_used),
    warnThreshold: Number.isFinite(Number(result.warnThreshold)) ? Number(result.warnThreshold) : null,
    blockThreshold: Number.isFinite(Number(result.blockThreshold)) ? Number(result.blockThreshold) : null,
    valid: result.valid !== false,
    detectorError: Boolean(result.detectorError || result.error),
    unavailable: Boolean(result.unavailable)
  };
}

function normalizeStage1Result(url, payload) {
  const result =
    payload && typeof payload === 'object'
      ? payload
      : {};

  const fusion =
    result.fusion &&
    typeof result.fusion === 'object'
      ? result.fusion
      : result;

  const randomForest =
    fusion.randomForest &&
    typeof fusion.randomForest === 'object'
      ? fusion.randomForest
      : {};

  const bilstm =
    fusion.bilstm &&
    typeof fusion.bilstm === 'object'
      ? fusion.bilstm
      : {};

  const rawFusionAction = String(
    result.fusionAction ||
    fusion.fusionAction ||
    ''
  )
    .trim()
    .toLowerCase();

  const fusionAction = [
    'allow',
    'stage2',
    'block'
  ].includes(rawFusionAction)
    ? rawFusionAction
    : 'stage2';

  const requiresStage2 =
    typeof result.requiresStage2 === 'boolean'
      ? result.requiresStage2
      : fusionAction === 'stage2';

  const rawRfDecision = String(
    randomForest.decision || ''
  )
    .trim()
    .toLowerCase();

  let decision;

  if (fusionAction === 'allow') {
    decision = 'allow';
  } else if (fusionAction === 'block') {
    decision = 'block';
  } else if (
    ['allow', 'warn', 'block'].includes(
      rawRfDecision
    )
  ) {
    /*
     * Preserve the RF decision while Fusion requests
     * Stage 2.
     *
     * This is important for the existing stabilized
     * Stage-2 combiner policy.
     */
    decision = rawRfDecision;
  } else {
    /*
     * Missing Stage-1 data must never turn into an
     * automatic allow.
     */
    decision = 'warn';
  }

  const rfProbability = Number.isFinite(
    Number(
      randomForest.phishingProbability
    )
  )
    ? Number(
        randomForest.phishingProbability
      )
    : null;

  const rfRiskScore = Number.isFinite(
    Number(
      randomForest.riskScore ??
      randomForest.risk_score
    )
  )
    ? Number(
        randomForest.riskScore ??
        randomForest.risk_score
      )
    : 0;

  const thresholds =
    result.thresholds &&
    typeof result.thresholds === 'object'
      ? result.thresholds
      : (
          fusion.thresholds &&
          typeof fusion.thresholds === 'object'
            ? fusion.thresholds
            : {}
        );

  const policyReason =
    typeof result.policyReason === 'string' &&
    result.policyReason.trim()
      ? result.policyReason.trim()
      : (
          typeof fusion.policyReason === 'string'
            ? fusion.policyReason.trim()
            : ''
        );

  const feedSignals =
    Array.isArray(
      result.feedPrecheck?.signals
    )
      ? result.feedPrecheck.signals
      : [];

  const rfReasons =
    Array.isArray(
      randomForest.reasons
    )
      ? randomForest.reasons
      : [];

  const reasons = [];

  if (policyReason) {
    reasons.push(policyReason);
  }

  for (const reason of rfReasons) {
    if (
      reason &&
      !reasons.includes(reason)
    ) {
      reasons.push(reason);
    }
  }

  for (const signal of feedSignals) {
    const reason =
      typeof signal?.reason === 'string'
        ? signal.reason.trim()
        : '';

    if (
      reason &&
      !reasons.includes(reason)
    ) {
      reasons.push(reason);
    }
  }

  const feedMatch = Boolean(
    result.feedMatch
  );

  const detectorError = Boolean(
    result.detectorError ||
    result.error ||
    result.valid === false
  );

  return {
    url:
      result.normalizedUrl ||
      result.feedPrecheck?.normalizedUrl ||
      url,

    prediction:
      (
        fusionAction === 'block' ||
        feedMatch
      )
        ? 'phishing'
        : normalizePrediction(
            randomForest.prediction
          ),

    risk_score:
      rfRiskScore,

    riskScore:
      rfRiskScore,

    phishingProbability:
      rfProbability,

    decision,

    reason:
      reasons.join(' ') ||
      GENERIC_SUSPICIOUS_COMBINATION_REASON,

    reasons,

    model_used:
      'fusion-v1',

    modelVersion:
      'FUSION-V1',

    modelAlgorithm:
      'HybridFusionV1',

    modelDisplayName:
      result.modelDisplayName ||
      fusion.modelDisplayName ||
      'Random Forest V2 + BiLSTM V1',

    warnThreshold:
      Number.isFinite(
        Number(thresholds.rfWarn)
      )
        ? Number(thresholds.rfWarn)
        : null,

    blockThreshold:
      Number.isFinite(
        Number(thresholds.rfBlock)
      )
        ? Number(thresholds.rfBlock)
        : null,

    valid:
      result.valid !== false,

    detectorError,

    unavailable:
      Boolean(result.unavailable),

    fusionAction,

    requiresStage2,

    policyReason,

    feedMatch,

    exactUrlMatch:
      Boolean(
        result.exactUrlMatch
      ),

    exactHostnameMatch:
      Boolean(
        result.exactHostnameMatch
      ),

    feedPrecheck:
      result.feedPrecheck || null,

    randomForest,

    bilstm,

    bilstmProbability:
      Number.isFinite(
        Number(
          bilstm.phishingProbability
        )
      )
        ? Number(
            bilstm.phishingProbability
          )
        : null,

    bilstmRiskScore:
      Number.isFinite(
        Number(
          bilstm.riskScore
        )
      )
        ? Number(
            bilstm.riskScore
          )
        : null,

    bilstmRiskRegion:
      typeof bilstm.riskRegion === 'string'
        ? bilstm.riskRegion
        : '',

    stage1GateVersion:
      result.stage1GateVersion ||
      (
        result.version === 'stage1-gate-v1'
          ? result.version
          : 'stage1-gate-v1'
      )
  };
}

function normalizeVerifierResult(url, payload) {
  const result = payload && typeof payload === 'object' ? payload : {};
  const verdict = String(result.verdict || '').toLowerCase().trim();

  return {
    valid: result.valid !== false,
    verdict: ['safe', 'unsafe', 'uncertain'].includes(verdict) ? verdict : 'uncertain',
    confidence: Number.isFinite(Number(result.confidence)) ? Number(result.confidence) : 0,
    originalUrl: result.originalUrl || url,
    finalUrl: result.finalUrl || null,
    finalHostname: typeof result.finalHostname === 'string' ? result.finalHostname : '',
    finalRegisteredDomain: typeof result.finalRegisteredDomain === 'string' ? result.finalRegisteredDomain : '',
    redirectCount: Number.isFinite(Number(result.redirectCount)) ? Number(result.redirectCount) : 0,
    statusCode: Number.isFinite(Number(result.statusCode)) ? Number(result.statusCode) : null,
    contentType: typeof result.contentType === 'string' ? result.contentType : '',
    feedMatch: Boolean(result.feedMatch),
    exactUrlMatch: Boolean(result.exactUrlMatch),
    exactHostnameMatch: Boolean(result.exactHostnameMatch),
    signals: Array.isArray(result.signals) ? result.signals : [],
    reasons: Array.isArray(result.reasons) ? result.reasons.filter(Boolean) : [],
    error: typeof result.error === 'string' ? result.error : null
  };
}

function normalizePrediction(value) {
  if (value === 1 || value === '1' || value === 'phishing') {
    return 'phishing';
  }

  if (value === 0 || value === '0' || value === 'legitimate') {
    return 'legitimate';
  }

  return 'unknown';
}

function formatReason(result) {
  if (typeof result.reason === 'string' && result.reason.trim()) {
    return result.reason.trim();
  }

  if (Array.isArray(result.reasons) && result.reasons.length > 0) {
    return result.reasons.join(' ');
  }

  if (typeof result.error === 'string' && result.error) {
    return result.error;
  }

  return GENERIC_SUSPICIOUS_COMBINATION_REASON;
}

function resolveDuckDuckGoUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);

    if (!/(\.|^)duckduckgo\.com$/i.test(parsed.hostname)) {
      return {
        originalUrl: rawUrl,
        checkedUrl: rawUrl,
        loadUrl: rawUrl,
        wrappedBySearchEngine: false
      };
    }

    const wrappedValue = parsed.searchParams.get('uddg');

    if (!wrappedValue) {
      return {
        originalUrl: rawUrl,
        checkedUrl: rawUrl,
        loadUrl: rawUrl,
        wrappedBySearchEngine: false
      };
    }

    const decodedUrl = decodeURIComponent(wrappedValue);

    return {
      originalUrl: rawUrl,
      checkedUrl: decodedUrl,
      loadUrl: decodedUrl,
      wrappedBySearchEngine: true
    };
  } catch {
    return {
      originalUrl: rawUrl,
      checkedUrl: rawUrl,
      loadUrl: rawUrl,
      wrappedBySearchEngine: false
    };
  }
}

function normalizeVerifierRoute(route = {}) {
  const mode = String(route?.mode || 'direct')
    .trim()
    .toLowerCase();

  if (mode === 'direct') {
    return {
      mode: 'direct',
      host: '',
      port: null,
      key: 'direct'
    };
  }

  if (mode === 'unavailable') {
    return {
      mode: 'unavailable',
      host: '',
      port: null,
      key: 'unavailable',
      reason:
        route?.reason ||
        'Protected Stage-2 verification route is unavailable.'
    };
  }

  if (mode !== 'socks5') {
    return {
      mode: 'unavailable',
      host: '',
      port: null,
      key: 'unavailable',
      reason: `Unsupported Stage-2 verification route: ${mode}`
    };
  }

  const host = String(route?.host || '').trim();
  const port = Number(route?.port);

  if (
    !['127.0.0.1', 'localhost', '::1'].includes(host) ||
    !Number.isInteger(port) ||
    port < 1 ||
    port > 65535
  ) {
    return {
      mode: 'unavailable',
      host: '',
      port: null,
      key: 'unavailable',
      reason: 'Stage-2 SOCKS5 routing configuration is invalid.'
    };
  }

  return {
    mode: 'socks5',
    host,
    port,
    key: `socks5:${host}:${port}`
  };
}

function verifierEnvironment(route) {
  if (route.mode === 'direct') {
    return {
      [PHISHING_ROUTE_ENV]: 'direct',
      [PHISHING_SOCKS_HOST_ENV]: '',
      [PHISHING_SOCKS_PORT_ENV]: ''
    };
  }

  return {
    [PHISHING_ROUTE_ENV]: 'socks5',
    [PHISHING_SOCKS_HOST_ENV]: route.host,
    [PHISHING_SOCKS_PORT_ENV]: String(route.port)
  };
}

function createPhishingService({
  projectRoot,
  enabled = true,
  resolveVerificationRoute = null
}) {
    let isEnabled = Boolean(enabled);
  let lastResult = null;
  let lastError = '';
  const bypassedUrls = new Set();
  const warningStates = new Map();
  const safeVerificationCache = new Map();
  const verifierInflight = new Map();
 const packagedRuntimePath = resolvePackagedRuntimeExecutable();
const usePackagedRuntime = Boolean(packagedRuntimePath);
let runtimeReady = !usePackagedRuntime;
let warmupPromise = null;

const pythonPath = usePackagedRuntime
  ? ''
  : resolvePythonExecutable(projectRoot);

const detectorScriptPath = path.join(
  projectRoot,
  DETECTOR_SCRIPT
);

const stage1ScriptPath = path.join(
  projectRoot,
  STAGE1_SCRIPT
);

const verifierScriptPath = path.join(
  projectRoot,
  VERIFIER_SCRIPT
);

  function logStep(message, payload) {
    if (process.env.PHISHING_DEBUG !== '1') {
      return;
    }

    if (typeof payload === 'undefined') {
      console.error(`[phishing] ${message}`);
      return;
    }

    console.error(`[phishing] ${message}`, payload);
  }

  function pruneWarningStates() {
    while (warningStates.size > MAX_WARNING_STATES) {
      const oldestKey = warningStates.keys().next().value;
      warningStates.delete(oldestKey);
    }
  }

  function createWarningPageUrl(result) {
    const token = crypto.randomUUID();
    const reason = `finalDecision=${result.finalDecision}`;

    warningStates.set(token, {
      url: result.url,
      loadUrl: result.load_url || result.url,
      result,
      createdAt: Date.now()
    });
    pruneWarningStates();
    logStep('warning token created', {
      token,
      reason,
      decision: result.finalDecision,
      originalUrl: redactUrlForLog(result.original_url),
      checkedUrl: redactUrlForLog(result.url),
      loadUrl: redactUrlForLog(result.load_url || result.url),
      probability: result.phishingProbability,
      riskScore: result.risk_score,
      modelVersion: result.modelVersion,
      modelAlgorithm: result.modelAlgorithm,
      modelDisplayName: result.modelDisplayName
    });

    return `privabrowse://phishing-warning/?token=${encodeURIComponent(token)}`;
  }

  function createDemoWarningPageUrl() {
    const result = {
      valid: true,
      url: DEMO_WARNING_TARGET,
      original_url: 'privabrowse://demo-phishing-warning/',
      load_url: DEMO_WARNING_TARGET,
      finalUrl: DEMO_WARNING_TARGET,
      prediction: 'unknown',
      risk_score: 78,
      riskScore: 78,
      stage1RiskScore: 78,
      phishingProbability: null,
      decision: 'warn',
      finalDecision: 'warn',
      stage1Decision: 'warn',
      stage1Probability: null,
      stage2Verdict: 'uncertain',
      stage2Confidence: 0,
      verificationUsed: false,
      redirectCount: 0,
      model_used: 'V2',
      modelVersion: 'V2',
      modelAlgorithm: 'RandomForestClassifier',
      modelDisplayName: 'Calibrated Random Forest',
      reason: DEMO_WARNING_REASON,
      reasons: [DEMO_WARNING_REASON],
      combinedReasons: [DEMO_WARNING_REASON],
      policyReason: DEMO_WARNING_REASON,
      secondaryVerification: null,
      demoMode: true
    };

    const warningPageUrl = createWarningPageUrl(result);
    result.warningPageUrl = warningPageUrl;
    lastResult = result;
    lastError = '';
    return warningPageUrl;
  }

function runRuntimeJson(
  command,
  scriptPath,
  url,
  timeoutMs,
  errorBuilder,
  runtimeEnv = null
) {
    return new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    let settled = false;
    let child;

    const executable = usePackagedRuntime
      ? packagedRuntimePath
      : pythonPath;

    const args = usePackagedRuntime
      ? [command, url]
      : [scriptPath, url];

    const workingDirectory = usePackagedRuntime
      ? path.dirname(packagedRuntimePath)
      : projectRoot;

    logStep('phishing runtime starting', {
      finalUrlBeingChecked: redactUrlForLog(url),
      runtimeMode: usePackagedRuntime ? 'packaged' : 'python',
      executable,
      command,
      scriptPath: usePackagedRuntime ? '' : scriptPath
    });

    try {
      child = spawn(executable, args, {
  cwd: workingDirectory,
  shell: false,
  windowsHide: true,
  stdio: ['ignore', 'pipe', 'pipe'],
  env: runtimeEnv
    ? {
        ...process.env,
        ...runtimeEnv
      }
    : process.env
});
    } catch (error) {
      resolve(errorBuilder(url, `Failed to start process: ${error.message}`));
      return;
    }

    const timer = setTimeout(() => {
      if (settled) {
        return;
      }

      settled = true;
      child.kill();
      resolve(errorBuilder(url, `Process timed out after ${timeoutMs}ms.`));
    }, timeoutMs);

    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString();
    });

    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString();
    });

    child.on('error', (error) => {
      if (settled) {
        return;
      }

      settled = true;
      clearTimeout(timer);
      resolve(errorBuilder(url, `Process error: ${error.message}`));
    });

    child.on('close', (code) => {
      if (settled) {
        return;
      }

      settled = true;
      clearTimeout(timer);

      logStep('raw phishing runtime output', {
        stdout: redactUrlForLog(stdout.trim()),
        stderr: stderr.trim(),
        exitCode: code,
        runtimeMode: usePackagedRuntime ? 'packaged' : 'python'
      });

      if (code !== 0) {
        resolve(
          errorBuilder(
            url,
            stderr.trim() || `Process exited with code ${code}.`
          )
        );
        return;
      }

      try {
        const parsed = extractJsonPayload(stdout);
        resolve(parsed);
      } catch (error) {
        resolve(errorBuilder(url, `Invalid JSON: ${error.message}`));
      }
    });
  });
}

function warmUpPackagedRuntime() {
  if (!usePackagedRuntime) {
    runtimeReady = true;

    return Promise.resolve({
      ready: true,
      skipped: true
    });
  }

  if (runtimeReady) {
    return Promise.resolve({
      ready: true,
      skipped: false
    });
  }

  if (warmupPromise) {
    return warmupPromise;
  }

  logStep('packaged phishing runtime warm-up starting', {
    executable: packagedRuntimePath
  });

  warmupPromise = runRuntimeJson(
  'stage1',
  stage1ScriptPath,
  PACKAGED_WARMUP_URL,
  PACKAGED_WARMUP_TIMEOUT_MS,
  buildDetectorErrorResult
)
  .then(
    (payload) =>
      normalizeStage1Result(
        PACKAGED_WARMUP_URL,
        payload
      )
  )
    .then((payload) => normalizeResult(PACKAGED_WARMUP_URL, payload))
    .then((result) => {
      runtimeReady =
        !result.detectorError &&
        !result.unavailable;

      logStep('packaged phishing runtime warm-up finished', {
        ready: runtimeReady,
        detectorError: result.detectorError,
        unavailable: result.unavailable
      });

      return {
        ready: runtimeReady,
        skipped: false
      };
    })
    .catch((error) => {
      runtimeReady = false;

      logStep('packaged phishing runtime warm-up failed', {
        error: error.message
      });

      return {
        ready: false,
        skipped: false,
        error: error.message
      };
    }
  )
    .finally(() => {
    warmupPromise = null;
  });

  return warmupPromise;
}
  function runDetector(url) {
  return runRuntimeJson(
    'detect',
    detectorScriptPath,
    stage1ScriptPath,
    url,
    DETECTOR_TIMEOUT_MS,
    buildDetectorErrorResult
  ).then((payload) => normalizeResult(url, payload));
}
  async function runStage1(url) {
    if (usePackagedRuntime && !runtimeReady) {
      const warmupResult = await warmUpPackagedRuntime();

      if (!warmupResult?.ready) {
        return normalizeStage1Result(
          url,
          buildDetectorErrorResult(
            url,
            warmupResult?.error ||
              'Packaged phishing runtime warm-up could not complete.'
          )
        );
      }
    }

    return runRuntimeJson(
      'stage1',
      stage1ScriptPath,
      url,
      DETECTOR_TIMEOUT_MS,
      buildDetectorErrorResult
    ).then(
      (payload) =>
        normalizeStage1Result(
          url,
          payload
        )
    );
  }

  function getCachedSafeVerification(url) {
    const cached = safeVerificationCache.get(url);
    if (!cached) {
      return null;
    }

    if (Date.now() > cached.expiresAt) {
      safeVerificationCache.delete(url);
      return null;
    }

    return cached.result;
  }

 async function runVerifier(url, requestedRoute = { mode: 'direct' }) {
  const route = normalizeVerifierRoute(requestedRoute);

  if (route.mode === 'unavailable') {
    return normalizeVerifierResult(
      url,
      buildVerifierErrorResult(
        url,
        route.reason ||
          'Protected Stage-2 verification route is unavailable.'
      )
    );
  }

  // The route is part of the key intentionally.
  //
  // A URL verified through Direct must never satisfy a later
  // Standard Privacy or Tor verification request.
  const cacheKey = `${route.key}|${url}`;

  const cached = getCachedSafeVerification(cacheKey);

  if (cached) {
    return {
      ...cached,
      cached: true
    };
  }

  if (verifierInflight.has(cacheKey)) {
    return verifierInflight.get(cacheKey);
  }

  const promise = runRuntimeJson(
    'verify',
    verifierScriptPath,
    url,
    VERIFIER_TIMEOUT_MS,
    buildVerifierErrorResult,
    verifierEnvironment(route)
  )
    .then((payload) => normalizeVerifierResult(url, payload))
    .then((result) => {
      if (result.verdict === 'safe') {
        safeVerificationCache.set(cacheKey, {
          result,
          expiresAt: Date.now() + SAFE_VERIFICATION_CACHE_MS
        });
      }

      return result;
    })
    .finally(() => {
      verifierInflight.delete(cacheKey);
    });

  verifierInflight.set(cacheKey, promise);

  return promise;
}

  function attachCombinedDecision(result, stage2Result = null) {
    const combined = combinePhishingDecisions(result, stage2Result);
    result.stage1Decision = combined.stage1Decision;
    result.stage1Probability = combined.stage1Probability;
    result.stage1RiskScore = combined.stage1RiskScore;
    result.stage2Verdict = combined.stage2Verdict;
    result.stage2Confidence = combined.stage2Confidence;
    result.finalDecision = combined.finalDecision;
    result.verificationUsed = combined.verificationUsed;
    result.feedMatch = combined.feedMatch;
    result.combinedReasons = combined.reasons;
    result.reasons = combined.reasons;
    result.reason = combined.reasons.join(' ') || GENERIC_SUSPICIOUS_COMBINATION_REASON;
    result.policyReason = combined.policyReason;
    result.decision = combined.finalDecision;
    result.secondaryVerification = stage2Result;
    result.finalUrl = stage2Result?.finalUrl || result.url;
    result.redirectCount = stage2Result?.redirectCount || 0;
    result.statusCode = stage2Result?.statusCode ?? null;
    result.contentType = stage2Result?.contentType || '';
    return result;
  }

  return {
  warmUp: warmUpPackagedRuntime,

  setEnabled(value) {
      isEnabled = Boolean(value);
    },
    allowUrlOnce(url) {
      if (typeof url === 'string' && url) {
        bypassedUrls.add(url);
      }
    },
    createDemoWarningPageUrl,
    async checkUrl(url, options = {}) {
        const navigationTarget = resolveDuckDuckGoUrl(url);

      logStep('URL checked', {
        originalUrl: redactUrlForLog(navigationTarget.originalUrl),
        checkedUrl: redactUrlForLog(navigationTarget.checkedUrl),
        loadUrl: redactUrlForLog(navigationTarget.loadUrl),
        wrappedBySearchEngine: navigationTarget.wrappedBySearchEngine
      });

      if (!isEnabled || isInternalUrl(navigationTarget.checkedUrl)) {
        const result = normalizeResult(navigationTarget.checkedUrl, {
          url: navigationTarget.checkedUrl,
          prediction: 'legitimate',
          risk_score: 0,
          decision: 'allow',
          reason: 'Phishing protection disabled or internal page requested.',
          model_used: 'bypassed',
          valid: true
        });
        result.original_url = navigationTarget.originalUrl;
        result.load_url = navigationTarget.loadUrl;
        attachCombinedDecision(result, null);

        lastResult = result;
        lastError = '';
        logStep('final browser decision', { decision: result.decision, action: 'allow' });
        return result;
      }

      if (!isSafeHttpUrl(navigationTarget.checkedUrl)) {
        const result = normalizeResult(navigationTarget.checkedUrl, {
          url: navigationTarget.checkedUrl,
          prediction: 'unknown',
          risk_score: 0,
          decision: 'allow',
          reason: 'Navigation was allowed because the URL is not HTTP or HTTPS.',
          model_used: 'not-applicable',
          valid: true
        });
        result.original_url = navigationTarget.originalUrl;
        result.load_url = navigationTarget.loadUrl;
        attachCombinedDecision(result, null);

        lastResult = result;
        lastError = '';
        logStep('final browser decision', { decision: result.decision, action: 'allow' });
        return result;
      }

      if (bypassedUrls.has(navigationTarget.loadUrl)) {
        bypassedUrls.delete(navigationTarget.loadUrl);
        const result = normalizeResult(navigationTarget.checkedUrl, {
          url: navigationTarget.checkedUrl,
          prediction: 'unknown',
          risk_score: 0,
          decision: 'allow',
          reason: 'User chose Proceed Anyway for this URL once.',
          model_used: 'user-bypass',
          valid: true
        });
        result.original_url = navigationTarget.originalUrl;
        result.load_url = navigationTarget.loadUrl;
        attachCombinedDecision(result, null);

        lastResult = result;
        lastError = '';
        logStep('final browser decision', { decision: result.decision, action: 'allow' });
        return result;
      }

      const result = await runStage1(
        navigationTarget.checkedUrl
      );
      result.original_url = navigationTarget.originalUrl;
      result.load_url = navigationTarget.loadUrl;

      if (result.detectorError || result.unavailable) {
  attachCombinedDecision(result, null);

  const unavailableReason =
    'Phishing protection is unavailable, so SecureSphere blocked this navigation for safety.';

  result.stage1Decision = 'unavailable';
  result.stage2Verdict = 'skipped';
  result.stage2Confidence = 0;
  result.finalDecision = 'block';
  result.decision = 'block';
  result.verificationUsed = false;
  result.policyReason = unavailableReason;

  result.reasons = [
    unavailableReason,
    ...(Array.isArray(result.reasons) ? result.reasons : [])
  ];

  result.combinedReasons = [...result.reasons];

  result.reason = [
    unavailableReason,
    result.reason
  ]
    .filter(Boolean)
    .join(' ');
} else if (result.requiresStage2) {
    let verificationRoute = options.verificationRoute || null;

  if (
    !verificationRoute &&
    typeof resolveVerificationRoute === 'function'
  ) {
    try {
      verificationRoute = await resolveVerificationRoute({
        anonymous: Boolean(options.anonymous)
      });
    } catch (error) {
      verificationRoute = {
        mode: 'unavailable',
        reason:
          `Protected Stage-2 verification route could not be prepared: ${error.message}`
      };
    }
  }

  if (!verificationRoute) {
    verificationRoute = {
      mode: 'direct'
    };
  }

  const verifierResult = await runVerifier(
    navigationTarget.checkedUrl,
    verificationRoute
  );

  attachCombinedDecision(result, verifierResult);
}else {
  attachCombinedDecision(result, null);
}

      logStep('parsed JSON', result);
      logStep('parsed detector decision', {
        decision: result.finalDecision,
        stage1Decision: result.stage1Decision,
        stage2Verdict: result.stage2Verdict,
        prediction: result.prediction,
        probability: result.phishingProbability,
        riskScore: result.risk_score,
        modelVersion: result.modelVersion,
        modelAlgorithm: result.modelAlgorithm,
        modelDisplayName: result.modelDisplayName,
        unavailable: result.unavailable,
        detectorError: result.detectorError
      });

      if (result.finalDecision === 'warn' || result.finalDecision === 'block') {
        result.warningPageUrl = createWarningPageUrl(result);
      }

      lastResult = result;
      lastError = result.detectorError ? result.reason : '';
      logStep('final browser decision', {
        decision: result.finalDecision,
        action: result.finalDecision === 'warn' || result.finalDecision === 'block' ? result.finalDecision : 'allow',
        warningPageUrl: result.warningPageUrl ? truncateForLog(result.warningPageUrl) : ''
      });
      return result;
    },
    getWarningPageState(token) {
      if (typeof token !== 'string' || !warningStates.has(token)) {
        return null;
      }

      return warningStates.get(token);
    },
    proceedWarning(token) {
      const state = this.getWarningPageState(token);

      if (!state) {
        throw new Error('Unknown warning token');
      }

      if (state.result?.demoMode) {
        return 'privabrowse://welcome/';
      }

      this.allowUrlOnce(state.loadUrl);
      return state.loadUrl;
    },
    getStatus() {
  return {
    enabled: isEnabled,
    lastResult,
    lastError,
    runtimeMode: usePackagedRuntime ? 'packaged' : 'python',
    packagedRuntimePath,
    runtimeReady,
    warmingUp: Boolean(warmupPromise && !runtimeReady),
    pythonPath,
    detectorScriptPath,
    verifierScriptPath,
        verifierCacheSize: safeVerificationCache.size,
        verifierInflightSize: verifierInflight.size
      };
    }
  };
}

module.exports = {
  createPhishingService,
  resolvePythonExecutable,
  DETECTOR_SCRIPT,
  STAGE1_SCRIPT,
  VERIFIER_SCRIPT
};
