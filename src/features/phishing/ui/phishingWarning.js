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

async function initializeWarningPage() {
  const token = getWarningToken();
  const title = document.getElementById('warningTitle');
  const goBackButton = document.getElementById('goBackButton');
  const proceedButton = document.getElementById('proceedButton');
  const state = await window.phishingWarningPage.getState(token);

  if (!state) {
    document.title = 'Security Warning';
    title.textContent = 'Security Warning';
    updateText('warningSummary', 'This warning has expired. You can go back safely.');
    updateText('blockedUrl', 'Unavailable');
    updateText('riskScore', 'Unavailable');
    updateText('prediction', 'unknown');
    updateText('reason', 'No detector result was found for this warning token.');
    updateText('modelUsed', 'unknown');
    proceedButton.disabled = true;
  } else {
    const isWarn = state.result.decision === 'warn';

    document.title = isWarn ? 'Suspicious Website Warning' : 'Phishing Website Blocked';
    title.textContent = isWarn ? 'Suspicious Website Warning' : 'Phishing Website Blocked';
    updateText(
      'warningSummary',
      isWarn
        ? 'The detector recommends caution. Proceed only if you trust this destination.'
        : 'This website was blocked before rendering because the detector classified it as high risk.'
    );
    updateText('blockedUrl', state.url);
    updateText('riskScore', String(state.result.risk_score));
    updateText('prediction', state.result.prediction || 'unknown');
    updateText('reason', state.result.reason || 'No reason provided.');
    updateText('modelUsed', state.result.model_used || 'unknown');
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
