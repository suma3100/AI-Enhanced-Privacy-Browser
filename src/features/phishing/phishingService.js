const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');

const {
  isInternalUrl,
  isSafeHttpUrl
} = require('../../utils/urlUtils');
const PYTHON_PATH = 'C:\\Users\\sumab\\anaconda3\\python.exe';
const DETECTOR_TIMEOUT_MS = 8000;
const MAX_WARNING_STATES = 100;

function extractJsonPayload(rawOutput) {
  const trimmed = String(rawOutput || '').trim();

  if (!trimmed) {
    throw new Error('Detector output was empty');
  }

  try {
    return JSON.parse(trimmed);
  } catch {
    const jsonStart = trimmed.indexOf('{');
    const jsonEnd = trimmed.lastIndexOf('}');

    if (jsonStart === -1 || jsonEnd === -1 || jsonEnd < jsonStart) {
      throw new Error('Detector output did not contain a complete JSON object');
    }

    return JSON.parse(trimmed.slice(jsonStart, jsonEnd + 1));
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
    decision: 'allow',
    reason,
    model_used: 'unknown',
    detectorError: true
  };
}

function normalizeResult(url, payload) {
  const result = payload && typeof payload === 'object' ? payload : {};

  return {
    url: result.url || url,
    prediction: typeof result.prediction === 'string' ? result.prediction : 'unknown',
    risk_score: Number.isFinite(Number(result.risk_score)) ? Number(result.risk_score) : 0,
    decision: normalizeDecision(result.decision),
    reason: typeof result.reason === 'string' ? result.reason : 'No reason provided by detector.',
    model_used: typeof result.model_used === 'string' ? result.model_used : 'unknown',
    detectorError: Boolean(result.detectorError)
  };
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

function createPhishingService({ projectRoot, enabled = true }) {
  let isEnabled = Boolean(enabled);
  let lastResult = null;
  let lastError = '';
  const bypassedUrls = new Set();
  const warningStates = new Map();
const detectorScriptPath = path.join(
  projectRoot,
  'ml',
  'runtime',
  'phishing_detector.py'
);

  function logStep(message, payload) {
    if (typeof payload === 'undefined') {
      console.log(`[phishing] ${message}`);
      return;
    }

    console.log(`[phishing] ${message}`, payload);
  }

  function pruneWarningStates() {
    while (warningStates.size > MAX_WARNING_STATES) {
      const oldestKey = warningStates.keys().next().value;
      warningStates.delete(oldestKey);
    }
  }

  function createWarningPageUrl(result) {
    const token = crypto.randomUUID();

    warningStates.set(token, {
      url: result.url,
      loadUrl: result.load_url || result.url,
      result,
      createdAt: Date.now()
    });
    pruneWarningStates();

    return `privabrowse://phishing-warning/?token=${encodeURIComponent(token)}`;
  }

  function runDetector(url) {
    return new Promise((resolve) => {
      let stdout = '';
      let stderr = '';
      let settled = false;
      let child;

      logStep('URL checked', { url, pythonPath: PYTHON_PATH, scriptPath: detectorScriptPath });

      try {
        child = spawn(PYTHON_PATH, [detectorScriptPath, url], {
          cwd: projectRoot,
          shell: false,
          windowsHide: true,
          stdio: ['ignore', 'pipe', 'pipe']
        });
      } catch (error) {
        resolve(buildDetectorErrorResult(url, `Failed to start detector: ${error.message}`));
        return;
      }

      const timer = setTimeout(() => {
        if (settled) {
          return;
        }

        settled = true;
        child.kill();
        resolve(buildDetectorErrorResult(url, `Detector timed out after ${DETECTOR_TIMEOUT_MS}ms.`));
      }, DETECTOR_TIMEOUT_MS);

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
        resolve(buildDetectorErrorResult(url, `Detector process error: ${error.message}`));
      });

      child.on('close', (code) => {
        if (settled) {
          return;
        }

        settled = true;
        clearTimeout(timer);

        logStep('raw Python output', {
          stdout: stdout.trim(),
          stderr: stderr.trim(),
          exitCode: code
        });

        if (code !== 0) {
          resolve(buildDetectorErrorResult(url, stderr.trim() || `Detector exited with code ${code}.`));
          return;
        }

        try {
          const parsed = extractJsonPayload(stdout);
          resolve(normalizeResult(url, parsed));
        } catch (error) {
          resolve(buildDetectorErrorResult(url, `Invalid detector JSON: ${error.message}`));
        }
      });
    });
  }

  return {
    setEnabled(value) {
      isEnabled = Boolean(value);
    },
    allowUrlOnce(url) {
      if (typeof url === 'string' && url) {
        bypassedUrls.add(url);
      }
    },
    async checkUrl(url) {
      const navigationTarget = resolveDuckDuckGoUrl(url);

      logStep('URL checked', {
        originalUrl: navigationTarget.originalUrl,
        checkedUrl: navigationTarget.checkedUrl,
        wrappedBySearchEngine: navigationTarget.wrappedBySearchEngine
      });

      if (!isEnabled || isInternalUrl(navigationTarget.checkedUrl)) {
        const result = normalizeResult(navigationTarget.checkedUrl, {
          url: navigationTarget.checkedUrl,
          prediction: 'legitimate',
          risk_score: 0,
          decision: 'allow',
          reason: 'Phishing protection disabled or internal page requested.',
          model_used: 'bypassed'
        });
        result.original_url = navigationTarget.originalUrl;
        result.load_url = navigationTarget.loadUrl;

        lastResult = result;
        lastError = '';
        logStep('final browser decision', result.decision);
        return result;
      }

      if (!isSafeHttpUrl(navigationTarget.checkedUrl)) {
        const result = normalizeResult(navigationTarget.checkedUrl, {
          url: navigationTarget.checkedUrl,
          prediction: 'unknown',
          risk_score: 0,
          decision: 'allow',
          reason: 'Navigation was allowed because the URL is not HTTP or HTTPS.',
          model_used: 'not-applicable'
        });
        result.original_url = navigationTarget.originalUrl;
        result.load_url = navigationTarget.loadUrl;

        lastResult = result;
        lastError = '';
        logStep('final browser decision', result.decision);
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
          model_used: 'user-bypass'
        });
        result.original_url = navigationTarget.originalUrl;
        result.load_url = navigationTarget.loadUrl;

        lastResult = result;
        lastError = '';
        logStep('final browser decision', result.decision);
        return result;
      }

      const result = normalizeResult(
        navigationTarget.checkedUrl,
        await runDetector(navigationTarget.checkedUrl)
      );
      result.original_url = navigationTarget.originalUrl;
      result.load_url = navigationTarget.loadUrl;

      logStep('parsed JSON', result);
      logStep('risk score', result.risk_score);

      if (result.decision === 'warn' || result.decision === 'block') {
        result.warningPageUrl = createWarningPageUrl(result);
      }

      lastResult = result;
      lastError = result.detectorError ? result.reason : '';
      logStep('final browser decision', result.decision);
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

      this.allowUrlOnce(state.loadUrl);
      return state.loadUrl;
    },
    getStatus() {
      return {
        enabled: isEnabled,
        lastResult,
        lastError,
        pythonPath: PYTHON_PATH,
        detectorScriptPath
      };
    }
  };
}

module.exports = {
  createPhishingService,
  PYTHON_PATH
};
