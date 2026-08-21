function getWarningToken() {
  const params = new URLSearchParams(window.location.search);
  return params.get('token') || '';
}

function updateText(id, value) {
  const element = document.getElementById(id);

  if (element) {
    element.textContent = value;
  }
}

const GENERIC_CAUTION_REASON = 'Multiple URL and destination signals require additional caution.';

function formatVerdict(value) {
  const verdict = String(value || '').toLowerCase();
  if (verdict === 'safe') {
    return 'Safe';
  }
  if (verdict === 'unsafe') {
    return 'Unsafe';
  }
  if (verdict === 'skipped') {
    return 'Not required';
  }
  return 'Inconclusive';
}

function combinedReasonText(result) {
  const reasons = Array.isArray(result.combinedReasons)
    ? result.combinedReasons
    : (Array.isArray(result.reasons) ? result.reasons : [result.reason]);
  const text = reasons.filter(Boolean).join(' ');
  return text || GENERIC_CAUTION_REASON;
}

async function initializeWarningPage() {
  const token = getWarningToken();
  const title = document.getElementById('warningTitle');
  const goBackButton = document.getElementById('goBackButton');
  const proceedButton = document.getElementById('proceedButton');
  const demoModeBadge = document.getElementById('demoModeBadge');
  const state = await window.phishingWarningPage.getState(token);

if (!state || !state.result) {
  document.title = 'Security Warning';
  title.textContent = 'Security Warning';

  updateText(
    'warningSummary',
    'This warning has expired. You can go back safely.'
  );
  updateText('blockedUrl', 'Unavailable');
  updateText('riskScore', 'Unavailable');
  updateText('finalDecision', 'unknown');
  updateText('secondaryVerification', 'Inconclusive');
  updateText('redirectCount', '0');
  updateText(
    'reason',
    'No detector result was found for this warning token.'
  );
  updateText('modelUsed', 'unknown');

  proceedButton.disabled = true;
} else {
  const result = state.result;

  const detectorUnavailable = Boolean(
    result.unavailable ||
    result.detectorError ||
    result.stage1Decision === 'unavailable'
  );

  const isWarn = result.finalDecision === 'warn';
  const isDemo = Boolean(result.demoMode);

  if (detectorUnavailable) {
    document.title = 'Phishing Protection Unavailable';
    title.textContent = 'Phishing Protection Unavailable';

    updateText(
      'warningSummary',
      'The phishing protection engine is currently unavailable. SecureSphere blocked this navigation for safety.'
    );
  } else {
    document.title = isWarn
      ? 'Suspicious Website Warning'
      : 'Phishing Website Blocked';

    title.textContent = isWarn
      ? 'Suspicious Website Warning'
      : 'Phishing Website Blocked';

    updateText(
      'warningSummary',
      isWarn
        ? 'The detector recommends caution. Proceed only if you trust this destination.'
        : 'This website was blocked before rendering because the detector classified it as high risk.'
    );
  }

  if (demoModeBadge) {
    demoModeBadge.hidden = !isDemo;
  }

  updateText(
    'blockedUrl',
    result.finalUrl || state.url
  );

  updateText(
    'finalDecision',
    detectorUnavailable
      ? 'blocked — protection unavailable'
      : result.finalDecision || 'warn'
  );

  updateText(
    'riskScore',
    detectorUnavailable
      ? 'Unavailable'
      : String(
          result.stage1RiskScore ??
          result.risk_score ??
          'Unavailable'
        )
  );

  updateText(
    'secondaryVerification',
    detectorUnavailable
      ? 'Not performed'
      : formatVerdict(result.stage2Verdict)
  );

  updateText(
    'redirectCount',
    String(result.redirectCount ?? 0)
  );

  updateText(
    'reason',
    detectorUnavailable
      ? 'SecureSphere could not complete the phishing safety check. Navigation was blocked to prevent an unchecked website from loading.'
      : combinedReasonText(result)
  );

  updateText(
    'modelUsed',
    detectorUnavailable
      ? 'Unavailable'
      : result.modelDisplayName ||
        result.modelAlgorithm ||
        'unknown'
  );

  if (isDemo) {
    proceedButton.disabled = true;
    proceedButton.title = 'Disabled in demo mode';
  }

  if (detectorUnavailable) {
    proceedButton.disabled = true;
    proceedButton.title =
      'Navigation is disabled while phishing protection is unavailable';
  }
}

  goBackButton.addEventListener('click', async () => {
    await window.phishingWarningPage.goBack();
  });

  proceedButton.addEventListener('click', async () => {
    if (!state) {
      return;
    }

    const url = await window.phishingWarningPage.proceed(token);
    window.location.replace(url);
  });
}

window.addEventListener('DOMContentLoaded', () => {
  initializeWarningPage().catch((error) => {
    document.title = 'Security Warning';
    updateText('warningSummary', `Failed to load warning details: ${error.message}`);
  });
});
