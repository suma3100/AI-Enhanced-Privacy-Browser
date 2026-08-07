const tabsEl = document.querySelector('#tabs');
const webviewStack = document.querySelector('#webviewStack');
const addressForm = document.querySelector('#addressForm');
const addressInput = document.querySelector('#addressInput');
const backButton = document.querySelector('#backButton');
const forwardButton = document.querySelector('#forwardButton');
const reloadButton = document.querySelector('#reloadButton');
const homeButton = document.querySelector('#homeButton');
const newTabButton = document.querySelector('#newTabButton');
const privacyPanelButton = document.querySelector('#privacyPanelButton');
const closePrivacyPanelButton = document.querySelector('#closePrivacyPanelButton');
const privacyPanel = document.querySelector('#privacyPanel');
const loadingBar = document.querySelector('#loadingBar');
const trackerToggle = document.querySelector('#trackerToggle');
const torToggle = document.querySelector('#torToggle');
const fingerprintToggle = document.querySelector('#fingerprintToggle');
const phishingToggle = document.querySelector('#phishingToggle');
const trackerStatus = document.querySelector('#trackerStatus');
const torStatus = document.querySelector('#torStatus');
const fingerprintStatus = document.querySelector('#fingerprintStatus');
const phishingStatus = document.querySelector('#phishingStatus');
const blockedCount = document.querySelector('#blockedCount');
const lastBlocked = document.querySelector('#lastBlocked');
const torTestButton = document.querySelector('#torTestButton');
const retryTorButton = document.querySelector('#retryTorButton');
const trackerTestButton = document.querySelector('#trackerTestButton');
const refreshFiltersButton = document.querySelector('#refreshFiltersButton');
const clearDataButton = document.querySelector('#clearDataButton');
const demoTestStatus = document.querySelector('#demoTestStatus');

const HOME_URL = 'privabrowse://welcome/';
const tabManager = window.createTabManager();

function activeTab() {
  return tabManager.active();
}

function setAddress(value) {
  addressInput.value = value || '';
}

function updateNavButtons() {
  const tab = activeTab();

  if (!tab) {
    return;
  }

  backButton.disabled = !tab.webview.canGoBack();
  forwardButton.disabled = !tab.webview.canGoForward();
}

function titleFromUrl(url) {
  if (url === HOME_URL) {
    return 'Welcome to SecureSphere';
  }

  if (url.startsWith('privabrowse://phishing-warning')) {
    return 'Phishing Warning';
  }

  try {
    return new URL(url).hostname.replace(/^www\./, '');
  } catch {
    return 'New tab';
  }
}

function renderTabs() {
  tabsEl.innerHTML = '';

  for (const tab of tabManager.list()) {
    const tabButton = document.createElement('button');
    tabButton.className = `tab ${tab.id === tabManager.activeId ? 'active' : ''}`;
    tabButton.type = 'button';
    tabButton.title = tab.url;
    tabButton.innerHTML = `<span>${tab.title}</span><b>x</b>`;
    tabButton.addEventListener('click', (event) => {
      if (event.target.tagName.toLowerCase() === 'b') {
        closeTab(tab.id);
        return;
      }

      activateTab(tab.id);
    });
    tabsEl.appendChild(tabButton);
  }
}

function activateTab(id) {
  tabManager.activate(id);

  for (const tab of tabManager.list()) {
    tab.webview.classList.toggle('active', tab.id === id);
  }

  const tab = activeTab();
  setAddress(tab.url);
  updateNavButtons();
  renderTabs();
}

function closeTab(id) {
  const tab = tabManager.activeId === id ? activeTab() : tabManager.list().find((item) => item.id === id);

  if (!tab || tabManager.size === 1) {
    return;
  }

  tab.webview.remove();
  tabManager.close(id);
  activateTab(tabManager.activeId);
}

function wireWebview(tab) {
  tab.webview.addEventListener('will-navigate', (event) => {
    if (event.url === tab.allowedUrl || event.url.startsWith('privabrowse://')) {
      tab.allowedUrl = '';
      return;
    }

    event.preventDefault();
    navigateTo(event.url, { tab });
  });

  tab.webview.addEventListener('did-start-loading', () => {
    tab.title = 'Loading...';
    loadingBar.classList.add('active');
    renderTabs();
  });

  tab.webview.addEventListener('did-stop-loading', () => {
    loadingBar.classList.remove('active');
    updateNavButtons();
  });

  tab.webview.addEventListener('did-navigate', (event) => {
    tab.url = event.url;
    setAddress(event.url);
    updateNavButtons();
  });

  tab.webview.addEventListener('did-navigate-in-page', (event) => {
    tab.url = event.url;
    setAddress(event.url);
  });

  tab.webview.addEventListener('page-title-updated', (event) => {
    tab.title = event.title || titleFromUrl(tab.url);
    renderTabs();
  });

  tab.webview.addEventListener('did-fail-load', (event) => {
    if (event.errorCode === -3) {
      return;
    }

    loadingBar.classList.remove('active');
    tab.title = 'Load failed';
    renderTabs();
  });
}

function createTab(url = HOME_URL, isPrivate = false) {
  const webview = document.createElement('webview');
  webview.className = 'browser-view';
  webview.src = url;
  if (isPrivate) {
    webview.setAttribute('partition', `temporary:private-${Date.now()}`);
  }
  webview.setAttribute('allowpopups', 'false');

  const tab = {
    url,
    title: isPrivate ? 'Private tab' : titleFromUrl(url),
    webview,
    allowedUrl: url
  };

  const managedTab = tabManager.create(tab);
  webviewStack.appendChild(webview);
  wireWebview(managedTab);
  activateTab(managedTab.id);
}

function loadAllowedUrl(tab, url) {
  tab.allowedUrl = url;
  tab.url = url;
  setAddress(url);
  tab.webview.loadURL(url);
}

function showPhishingWarningPage(tab, result) {
  if (result.warningPageUrl) {
    loadAllowedUrl(tab, result.warningPageUrl);
  }
}

async function navigateTo(input, options = {}) {
  const tab = options.tab || activeTab();

  if (!tab) {
    return;
  }

  const url = await window.secureBrowser.normalizeUrl(input);

  if (!url.startsWith('privabrowse://')) {
    const result = await window.secureBrowser.checkPhishingUrl(url);

    if (result.decision === 'warn' || result.decision === 'block') {
      showPhishingWarningPage(tab, result);
      return;
    }

    if (result.load_url && result.load_url !== url) {
      loadAllowedUrl(tab, result.load_url);
      return;
    }
  }

  loadAllowedUrl(tab, url);
}

function renderPrivacyState(state) {
  trackerToggle.checked = state.settings.trackerBlocking;
  torToggle.checked = state.settings.torMode;
  fingerprintToggle.checked = state.settings.fingerprintProtection;
  phishingToggle.checked = state.settings.phishingProtection;

  trackerStatus.textContent = state.settings.trackerBlocking ? 'Enabled' : 'Disabled';
  torStatus.textContent = state.tor.message;
  fingerprintStatus.textContent = state.settings.fingerprintProtection ? 'Enabled' : 'Disabled';
  phishingStatus.textContent = state.settings.phishingProtection ? 'Enabled' : 'Disabled';
  blockedCount.textContent = String(state.tracker.blockedCount);

  lastBlocked.textContent = state.tracker.lastBlockedUrl
    ? `Last blocked: ${state.tracker.lastBlockedUrl}`
    : 'No tracker blocked yet.';
}

async function toggleSetting(key, checked) {
  const state = await window.secureBrowser.updateSetting(key, checked);
  renderPrivacyState(state);

  if (key === 'torMode') {
    const tab = activeTab();
    if (tab) {
      tab.webview.reload();
    }
  }
}

addressForm.addEventListener('submit', (event) => {
  event.preventDefault();
  navigateTo(addressInput.value);
});

backButton.addEventListener('click', () => activeTab()?.webview.goBack());
forwardButton.addEventListener('click', () => activeTab()?.webview.goForward());
reloadButton.addEventListener('click', () => activeTab()?.webview.reload());
homeButton.addEventListener('click', () => {
  const tab = activeTab();

  if (tab) {
    loadAllowedUrl(tab, HOME_URL);
  }
});
newTabButton.addEventListener('click', () => createTab(HOME_URL));
privacyPanelButton.addEventListener('click', () => privacyPanel.classList.toggle('open'));
closePrivacyPanelButton.addEventListener('click', () => privacyPanel.classList.remove('open'));

trackerToggle.addEventListener('change', () => toggleSetting('trackerBlocking', trackerToggle.checked));
torToggle.addEventListener('change', () => toggleSetting('torMode', torToggle.checked));
fingerprintToggle.addEventListener('change', () =>
  toggleSetting('fingerprintProtection', fingerprintToggle.checked)
);
phishingToggle.addEventListener('change', () => toggleSetting('phishingProtection', phishingToggle.checked));

refreshFiltersButton.addEventListener('click', async () => {
  refreshFiltersButton.disabled = true;
  refreshFiltersButton.textContent = 'Refreshing...';
  renderPrivacyState(await window.secureBrowser.refreshFilters());
  refreshFiltersButton.disabled = false;
  refreshFiltersButton.textContent = 'Refresh Filter Lists';
});

torTestButton.addEventListener('click', async () => {
  torTestButton.disabled = true;
  torTestButton.textContent = 'Verifying...';
  const result = await window.secureBrowser.verifyTorRouting();
  demoTestStatus.textContent = result.message;

  if (result.active) {
    navigateTo('https://check.torproject.org/');
  }

  torTestButton.disabled = false;
  torTestButton.textContent = 'Tor IP Check';
});

retryTorButton.addEventListener('click', async () => {
  retryTorButton.disabled = true;
  retryTorButton.textContent = 'Retrying...';
  const state = await window.secureBrowser.retryTorDetection();
  renderPrivacyState(state);
  demoTestStatus.textContent = state.tor.message;
  retryTorButton.disabled = false;
  retryTorButton.textContent = 'Retry Tor Detection';
});

trackerTestButton.addEventListener('click', async () => {
  trackerTestButton.disabled = true;
  trackerTestButton.textContent = 'Testing...';
  const result = await window.secureBrowser.testTrackerBlocking();
  demoTestStatus.textContent = result.passed
    ? `Tracker test passed: blocked ${result.decision.requestHost}`
    : `Tracker test failed: ${result.decision.reason}`;
  trackerTestButton.disabled = false;
  trackerTestButton.textContent = 'Run Tracker Blocking Test';
});

clearDataButton.addEventListener('click', async () => {
  renderPrivacyState(await window.secureBrowser.clearBrowsingData());
});

for (const button of document.querySelectorAll('[data-test-url]')) {
  button.addEventListener('click', () => navigateTo(button.dataset.testUrl));
}

window.secureBrowser.onPrivacyStateChanged(renderPrivacyState);
window.secureBrowser.getPrivacyState().then(renderPrivacyState);
createTab(HOME_URL);
