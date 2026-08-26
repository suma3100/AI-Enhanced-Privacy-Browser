const tabsEl = document.querySelector('#tabs');
const webviewStack = document.querySelector('#webviewStack');
const addressForm = document.querySelector('#addressForm');
const addressInput = document.querySelector('#addressInput');
const backButton = document.querySelector('#backButton');
const forwardButton = document.querySelector('#forwardButton');
const reloadButton = document.querySelector('#reloadButton');
const homeButton = document.querySelector('#homeButton');
const newTabButton = document.querySelector('#newTabButton');
const newAnonymousTabButton = document.querySelector('#newAnonymousTabButton');
const privacyPanelButton = document.querySelector('#privacyPanelButton');
const closePrivacyPanelButton = document.querySelector('#closePrivacyPanelButton');
const privacyPanel = document.querySelector('#privacyPanel');
const loadingBar = document.querySelector('#loadingBar');
const trackerToggle = document.querySelector('#trackerToggle');
const ipPrivacyModeSelect = document.querySelector('#ipPrivacyModeSelect');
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
const useDirectButton = document.querySelector('#useDirectButton');
const trackerTestButton = document.querySelector('#trackerTestButton');
const refreshFiltersButton = document.querySelector('#refreshFiltersButton');
const clearDataButton = document.querySelector('#clearDataButton');
const demoTestStatus = document.querySelector('#demoTestStatus');
const auditRefreshButton = document.querySelector('#auditRefreshButton');
const auditEventList = document.querySelector('#auditEventList');
const auditEmptyState = document.querySelector('#auditEmptyState');
const auditEventDetails = document.querySelector('#auditEventDetails');
const auditDetailType = document.querySelector('#auditDetailType');
const auditDetailId = document.querySelector('#auditDetailId');
const auditDetailTime = document.querySelector('#auditDetailTime');
const auditDetailAnchor = document.querySelector('#auditDetailAnchor');
const auditDetailTransaction = document.querySelector('#auditDetailTransaction');
const auditVerifyButton = document.querySelector('#auditVerifyButton');
const auditVerificationResult = document.querySelector('#auditVerificationResult');

const HOME_URL = 'privabrowse://welcome/';
const DEMO_PHISHING_WARNING_URL = 'privabrowse://demo-phishing-warning/';
const ANONYMOUS_STATUS_URL = 'privabrowse://anonymous-status/';
const ANONYMOUS_RETRY_URL = 'privabrowse://anonymous-retry/';
const ANONYMOUS_CLOSE_URL = 'privabrowse://anonymous-close/';
const ANONYMOUS_PARTITION = 'securesphere-anonymous';
const tabManager = window.createTabManager();
const phishingRouting = window.phishingNavigationRouting || {
  decidePhishingNavigation(result) {
    const decision = String(result?.finalDecision || result?.decision || '').toLowerCase().trim();
    if (decision === 'warn' || decision === 'block') {
      return {
        action: decision,
        decision,
        warningPageUrl: result?.warningPageUrl || '',
        reason: `python_runtime_decision_${decision}`
      };
    }

    return {
      action: 'allow',
      decision: 'allow',
      loadUrl: result?.load_url || result?.url || '',
      reason: result?.unavailable ? 'detector_unavailable_fail_open' : 'python_runtime_decision_allow'
    };
  }
};
const DEBUG_URL_LIMIT = 220;
let securityAuditEvents = [];
let selectedAuditEventId = '';

function isInternalUrl(url) {
  return String(url || '').startsWith('privabrowse://');
}

function isExternalUrl(url) {
  return /^https?:\/\//i.test(String(url || ''));
}

function truncateUrl(value) {
  const text = String(value || '');
  return text.length > DEBUG_URL_LIMIT ? `${text.slice(0, DEBUG_URL_LIMIT)}...` : text;
}

function redactUrl(value) {
  const text = truncateUrl(value);

  try {
    const parsed = new URL(text);
    if (parsed.search) {
      parsed.search = '?[query]';
    }
    return parsed.toString();
  } catch {
    return text;
  }
}

function readableAuditEventType(eventType) {
  return String(eventType || '')
    .toLowerCase()
    .split('_')
    .filter(Boolean)
    .map((part) => `${part.charAt(0).toUpperCase()}${part.slice(1)}`)
    .join(' ');
}

function shortId(value) {
  const text = String(value || '');
  return text.length > 12 ? `${text.slice(0, 8)}...${text.slice(-4)}` : text;
}

function shortHash(value) {
  const text = String(value || '');
  return text.length > 18 ? `${text.slice(0, 10)}...${text.slice(-8)}` : (text || '-');
}

function formatAuditTime(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return 'Unknown';
  }
  return date.toLocaleString();
}

function readableAnchorStatus(value) {
  const status = String(value || '').toLowerCase();
  if (status === 'anchored') {
    return 'Anchored';
  }
  if (status === 'pending' || status === 'not_anchored') {
    return 'Pending';
  }
  if (status === 'failed') {
    return 'Failed';
  }
  return 'Unknown';
}

function readableVerificationStatus(status) {
  switch (status) {
    case 'VERIFIED':
      return {
        title: 'Verified',
        message: 'Current database record matches the blockchain proof.',
        tone: 'verified'
      };
    case 'TAMPERED':
      return {
        title: 'Tampering Detected',
        message: 'Current SQLite security evidence does not match the blockchain proof.',
        tone: 'tampered'
      };
    case 'NOT_ANCHORED':
      return {
        title: 'Not Yet Anchored',
        message: 'The security event exists locally but has not yet been anchored.',
        tone: 'pending'
      };
    case 'ANCHOR_NOT_FOUND':
      return {
        title: 'Blockchain Proof Not Found',
        message: 'Local metadata indicates an expected anchor, but no blockchain proof was found.',
        tone: 'warning'
      };
    case 'CHAIN_UNAVAILABLE':
      return {
        title: 'Blockchain Unavailable',
        message: 'The security record remains stored locally, but blockchain verification is currently unavailable.',
        tone: 'pending'
      };
    case 'DATABASE_RECORD_NOT_FOUND':
      return {
        title: 'Audit Record Not Found',
        message: 'SecureSphere could not find the selected audit record.',
        tone: 'warning'
      };
    case 'UNSUPPORTED_SCHEMA':
      return {
        title: 'Unsupported Audit Schema',
        message: 'This audit record uses a schema version this verifier does not support.',
        tone: 'warning'
      };
    default:
      return {
        title: 'Verification Error',
        message: 'SecureSphere could not complete integrity verification.',
        tone: 'warning'
      };
  }
}

function urlsEquivalent(left, right) {
  if (left === right) {
    return true;
  }

  try {
    return new URL(left).href === new URL(right).href;
  } catch {
    return false;
  }
}

function registeredDomainFor(url) {
  try {
    const hostname = new URL(url).hostname.toLowerCase().replace(/\.$/, '');
    const parts = hostname.split('.').filter(Boolean);
    if (parts.length <= 2) {
      return hostname;
    }
    const suffix = parts.slice(-2).join('.');
    const twoPartSuffixes = new Set([
      'ac.uk',
      'co.in',
      'co.jp',
      'co.uk',
      'com.au',
      'com.br',
      'com.cn',
      'com.mx',
      'com.tr',
      'gov.uk',
      'net.au',
      'org.au',
      'org.uk'
    ]);

    if (twoPartSuffixes.has(suffix) && parts.length >= 3) {
      return parts.slice(-3).join('.');
    }

    return suffix;
  } catch {
    return '';
  }
}

function isSameOriginNavigation(currentUrl, targetUrl) {
  try {
    const current = new URL(currentUrl);
    const target = new URL(targetUrl);

    if (
      !['http:', 'https:'].includes(current.protocol) ||
      !['http:', 'https:'].includes(target.protocol)
    ) {
      return false;
    }

    return current.origin === target.origin;
  } catch {
    return false;
  }
}

function isAuthorizedRedirect(tab, url) {
  const authorization = tab.redirectAuthorization;

  if (!authorization || Date.now() > authorization.expiresAt) {
    tab.redirectAuthorization = null;
    return false;
  }

  const targetDomain = registeredDomainFor(url);
  return Boolean(targetDomain && targetDomain === authorization.registeredDomain);
}

function logPhishingNavigation(message, payload = {}) {
  if (window.localStorage?.getItem('phishingDebug') === '1') {
    console.log(`[phishing:navigation] ${message}`, payload);
  }
}

function logAnonymousView(tab, eventName) {
  if (!tab?.isAnonymous || !tab.webview) {
    return;
  }

  const styles = window.getComputedStyle(tab.webview);
  console.log(
    `[anonymous-view] ${eventName} active=${tab.webview.classList.contains('active')} ` +
    `size=${tab.webview.clientWidth}x${tab.webview.clientHeight} ` +
    `display=${styles.display} visibility=${styles.visibility} opacity=${styles.opacity}`
  );
}

function activeTab() {
  return tabManager.active();
}

function setAddress(value) {
  addressInput.value = value || '';
}

function canWebviewGoBack(webview) {
  try {
    return typeof webview?.canGoBack === 'function'
      ? webview.canGoBack()
      : false;
  } catch {
    return false;
  }
}

function canWebviewGoForward(webview) {
  try {
    return typeof webview?.canGoForward === 'function'
      ? webview.canGoForward()
      : false;
  } catch {
    return false;
  }
}

function updateNavButtons() {
  const tab = activeTab();

  if (!tab || !tab.webview) {
    backBtn.disabled = true;
    forwardBtn.disabled = true;
    return;
  }

  backBtn.disabled = !canWebviewGoBack(tab.webview);
  forwardBtn.disabled = !canWebviewGoForward(tab.webview);
}

function canWebviewGoBack(webview) {
  try {
    return typeof webview?.canGoBack === 'function'
      ? webview.canGoBack()
      : false;
  } catch {
    return false;
  }
}

function canWebviewGoForward(webview) {
  try {
    return typeof webview?.canGoForward === 'function'
      ? webview.canGoForward()
      : false;
  } catch {
    return false;
  }
}

function updateNavButtons() {
  const tab = activeTab();

  if (!tab || !tab.webview) {
    backButton.disabled = true;
    forwardButton.disabled = true;
    return;
  }

  backButton.disabled = !canWebviewGoBack(tab.webview);
  forwardButton.disabled = !canWebviewGoForward(tab.webview);
}

function titleFromUrl(url) {
  if (url === HOME_URL) {
    return 'Welcome to SecureSphere';
  }

  if (url.startsWith('privabrowse://phishing-warning')) {
    return 'Phishing Warning';
  }

  if (url === ANONYMOUS_STATUS_URL) {
    return 'Strong Anonymity';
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
    tabButton.className = [
      'tab',
      tab.id === tabManager.activeId ? 'active' : '',
      tab.isAnonymous ? 'anonymous' : ''
    ].filter(Boolean).join(' ');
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
    logAnonymousView(tab, 'activate');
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

  tab.closed = true;
  tab.pendingNavigationId = (tab.pendingNavigationId || 0) + 1;
  tab.webview.remove();
  tabManager.close(id);
if (tab.isAnonymous) {
  const anonymousTabsRemaining = tabManager
    .list()
    .some((item) => item.isAnonymous);

  if (!anonymousTabsRemaining) {
    demoTestStatus.textContent = [
      'Strong Anonymity - NOT ACTIVE',
      'Tor runtime: Stopping...',
      'Anonymous tabs: 0'
    ].join('\n');
  }

  window.secureBrowser.releaseAnonymousTab()
    .then(() => {
      if (!anonymousTabsRemaining) {
        demoTestStatus.textContent = [
          'Strong Anonymity - NOT ACTIVE',
          'Tor runtime: Stopped',
          'Anonymous tabs: 0'
        ].join('\n');
      }
    })
    .catch((error) => {
      demoTestStatus.textContent =
        `Could not clean up anonymous session: ${error.message}`;
    });
}

  activateTab(tabManager.activeId);
}

async function retryAnonymousRouting(tab) {
  if (!tab || !tab.isAnonymous) {
    return;
  }

  demoTestStatus.textContent = 'Preparing Strong Anonymity...';
  tab.title = 'Preparing Strong Anonymity...';
  renderTabs();

  try {
    const result = await window.secureBrowser.ensureAnonymousRouting();
    demoTestStatus.textContent = result.message;
    loadAllowedUrl(tab, ANONYMOUS_STATUS_URL);
  } catch (error) {
    demoTestStatus.textContent =
      `Strong Anonymity retry failed: ${error.message}`;
    loadAllowedUrl(tab, ANONYMOUS_STATUS_URL);
  }
}

function wireWebview(tab) {
  tab.webview.addEventListener('dom-ready', () => {
    logAnonymousView(tab, 'dom-ready');
    updateNavButtons();
  });

  tab.webview.addEventListener('will-navigate', (event) => {
    logPhishingNavigation('will-navigate', {
      eventUrl: redactUrl(event.url),
      allowedUrl: redactUrl(tab.allowedUrl)
    });

    if (tab.isAnonymous && urlsEquivalent(event.url, ANONYMOUS_RETRY_URL)) {
      event.preventDefault();
      retryAnonymousRouting(tab);
      return;
    }

    if (tab.isAnonymous && urlsEquivalent(event.url, ANONYMOUS_CLOSE_URL)) {
      event.preventDefault();
      closeTab(tab.id);
      return;
    }

    if (
      urlsEquivalent(event.url, tab.allowedUrl) ||
      event.url.startsWith('privabrowse://')
    ) {
      tab.allowedUrl = '';

      logPhishingNavigation(
        'will-navigate allowed without second check',
        {
          eventUrl: redactUrl(event.url)
        }
      );

      return;
    }
    const currentPageUrl =
  tab.webview.getURL?.() ||
  tab.url ||
  '';

if (
  currentPageUrl &&
  isSameOriginNavigation(currentPageUrl, event.url)
) {
  logPhishingNavigation(
    'same-origin navigation allowed without duplicate phishing check',
    {
      currentUrl: redactUrl(currentPageUrl),
      eventUrl: redactUrl(event.url)
    }
  );

  return;
}

    if (isAuthorizedRedirect(tab, event.url)) {
      tab.allowedUrl = event.url;

      logPhishingNavigation(
        'same-site redirect allowed without second check',
        {
          eventUrl: redactUrl(event.url),
          registeredDomain: registeredDomainFor(event.url)
        }
      );

      return;
    }

    event.preventDefault();

    logPhishingNavigation(
      'will-navigate intercepted for phishing check',
      {
        eventUrl: redactUrl(event.url)
      }
    );

    navigateTo(event.url, { tab });
  });

  tab.webview.addEventListener('did-start-loading', () => {
    logAnonymousView(tab, 'did-start-loading');
    tab.title = 'Loading...';
    loadingBar.classList.add('active');
    renderTabs();
  });

  tab.webview.addEventListener('did-stop-loading', () => {
    logAnonymousView(tab, 'did-stop-loading');
    loadingBar.classList.remove('active');

    let currentTitle = '';

    try {
      if (typeof tab.webview.getTitle === 'function') {
        currentTitle = tab.webview.getTitle();
      }
    } catch {
      currentTitle = '';
    }

    tab.title =
      currentTitle ||
      titleFromUrl(tab.url);

    renderTabs();
    updateNavButtons();
  });

  tab.webview.addEventListener('did-navigate', (event) => {
    logAnonymousView(tab, 'did-navigate');
    tab.url = event.url;

    if (tab.id === tabManager.activeId) {
      setAddress(event.url);
    }

    updateNavButtons();
  });

  tab.webview.addEventListener('did-navigate-in-page', (event) => {
    logAnonymousView(tab, 'did-navigate-in-page');
    tab.url = event.url;

    if (tab.id === tabManager.activeId) {
      setAddress(event.url);
    }

    updateNavButtons();
  });

  tab.webview.addEventListener(
    'did-finish-load',
    () => {
      logAnonymousView(tab, 'did-finish-load');
    }
  );

  tab.webview.addEventListener(
    'page-title-updated',
    (event) => {
      logAnonymousView(tab, 'page-title-updated');
      tab.title =
        event.title ||
        titleFromUrl(tab.url);

      renderTabs();
    }
  );

  tab.webview.addEventListener(
    'did-fail-load',
    (event) => {
      logAnonymousView(tab, 'did-fail-load');
      // -3 means ERR_ABORTED. This often happens during
      // redirects/navigation and is not a real page failure.
      if (event.errorCode === -3) {
        return;
      }

      loadingBar.classList.remove('active');
      tab.title = 'Load failed';

      renderTabs();
      updateNavButtons();

      console.error(
        '[webview] Page failed to load',
        {
          errorCode: event.errorCode,
          errorDescription: event.errorDescription,
          validatedURL: redactUrl(event.validatedURL)
        }
      );
    }
  );
}

function formatAuditTimestamp(timestamp) {
  if (!timestamp) {
    return 'Unknown';
  }

  const date = new Date(timestamp);

  if (Number.isNaN(date.getTime())) {
    return 'Unknown';
  }

  // Convert UTC to IST manually.
  // IST = UTC + 5 hours 30 minutes.
  const istDate = new Date(
    date.getTime() + (5 * 60 + 30) * 60 * 1000
  );

  const day = String(istDate.getUTCDate()).padStart(2, '0');
  const month = String(istDate.getUTCMonth() + 1).padStart(2, '0');
  const year = istDate.getUTCFullYear();

  let hour = istDate.getUTCHours();
  const minute = String(istDate.getUTCMinutes()).padStart(2, '0');
  const second = String(istDate.getUTCSeconds()).padStart(2, '0');

  const period = hour >= 12 ? 'pm' : 'am';

  hour = hour % 12;
  hour = hour || 12;

  const formattedHour = String(hour).padStart(2, '0');

  return `${day}/${month}/${year}, ${formattedHour}:${minute}:${second} ${period}`;
}

function createTab(url = HOME_URL, isPrivate = false) {
  const webview = document.createElement('webview');
  webview.className = 'browser-view';
  if (isPrivate) {
    webview.setAttribute('partition', ANONYMOUS_PARTITION);
    webview.classList.add('anonymous-view');
  }
  webview.src = url;

  const tab = {
    url,
    title: isPrivate ? 'Anonymous tab' : titleFromUrl(url),
    webview,
    isAnonymous: isPrivate,
    allowedUrl: url,
    pendingNavigationId: 0,
    closed: false
  };

  const managedTab = tabManager.create(tab);
  webviewStack.appendChild(webview);
  wireWebview(managedTab);
  activateTab(managedTab.id);
  return managedTab;
}

async function createAnonymousTab() {
  newAnonymousTabButton.disabled = true;
  demoTestStatus.textContent = 'Preparing Strong Anonymity...';
  const tab = createTab(ANONYMOUS_STATUS_URL, true);

  try {
    const result = await window.secureBrowser.prepareAnonymousTab();
    demoTestStatus.textContent = result.message;
    if (tab && !tab.closed) {
      loadAllowedUrl(tab, ANONYMOUS_STATUS_URL);
    }
  } catch (error) {
    demoTestStatus.textContent =
      `Strong Anonymity unavailable: ${error.message}`;
    if (tab && !tab.closed) {
      loadAllowedUrl(tab, ANONYMOUS_STATUS_URL);
    }
  } finally {
    newAnonymousTabButton.disabled = false;
  }
}

function loadAllowedUrl(tab, url) {
  tab.allowedUrl = url;
  tab.url = url;
  tab.redirectAuthorization = {
    registeredDomain: registeredDomainFor(url),
    expiresAt: Date.now() + 15000
  };
  setAddress(url);
  logPhishingNavigation('loadURL', {
    url: redactUrl(url)
  });
  tab.webview.loadURL(url);
}

function showPhishingWarningPage(tab, result) {
  if (result.warningPageUrl) {
    loadAllowedUrl(tab, result.warningPageUrl);
  }
}

async function ensurePrivacyRouteReady(tab) {
  if (tab.isAnonymous) {
    const result = await window.secureBrowser.ensureAnonymousRouting();

    if (!result.ready) {
      demoTestStatus.textContent = result.message;
      tab.title = 'Strong Anonymity unavailable';
      loadAllowedUrl(tab, ANONYMOUS_STATUS_URL);
      renderTabs();
      return false;
    }

    return true;
  }

  const state = await window.secureBrowser.retryIpPrivacy();
  const ipPrivacy = state.ipPrivacy || {};

  renderPrivacyState(state);

  if (ipPrivacy.mode === 'relay' && !ipPrivacy.active) {
    demoTestStatus.textContent =
      ipPrivacy.message ||
      'Standard Privacy unavailable. Protected navigation is blocked.';
    tab.title = 'IP Privacy unavailable';
    renderTabs();
    return false;
  }

  return true;
}

async function navigateTo(input, options = {}) {
  const tab = options.tab || activeTab();

  if (!tab) {
    return;
  }

  const navigationId = (tab.pendingNavigationId || 0) + 1;
  tab.pendingNavigationId = navigationId;

  const url = await window.secureBrowser.normalizeUrl(input);
  logPhishingNavigation('address/navigation normalized', {
    originalUrl: redactUrl(input),
    finalUrlBeingChecked: redactUrl(url)
  });

  if (!url.startsWith('privabrowse://')) {
    tab.title = 'Verifying website safety...';
    renderTabs();
const result = await window.secureBrowser.checkPhishingUrl(
  url,
  {
    anonymous: Boolean(tab.isAnonymous)
  }
);
    if (tab.closed || tab.pendingNavigationId !== navigationId) {
      return;
    }

    const routing = phishingRouting.decidePhishingNavigation(result);

    logPhishingNavigation('IPC phishing result', {
      originalUrl: redactUrl(result.original_url || url),
      checkedUrl: redactUrl(result.url || url),
      loadUrl: redactUrl(result.load_url || result.url || url),
      decision: result.finalDecision,
      stage1Decision: result.stage1Decision,
      stage2Verdict: result.stage2Verdict,
      normalizedDecision: routing.decision,
      action: routing.action,
      probability: result.phishingProbability,
      riskScore: result.risk_score,
      modelVersion: result.model_used,
      modelAlgorithm: result.modelAlgorithm,
      modelDisplayName: result.modelDisplayName,
      unavailable: Boolean(result.unavailable),
      detectorError: Boolean(result.detectorError)
    });

    if (routing.action === 'warn' || routing.action === 'block') {
      logPhishingNavigation('warning route selected', {
        action: routing.action,
        reason: routing.reason,
        warningPageUrl: redactUrl(routing.warningPageUrl)
      });
      showPhishingWarningPage(tab, result);
      return;
    }

    if (routing.loadUrl && !urlsEquivalent(routing.loadUrl, url)) {
      logPhishingNavigation('allow route selected with alternate load URL', {
        reason: routing.reason,
        loadUrl: redactUrl(routing.loadUrl)
      });
      if (await ensurePrivacyRouteReady(tab)) {
        loadAllowedUrl(tab, routing.loadUrl);
      }
      return;
    }

    logPhishingNavigation('allow route selected', {
      reason: routing.reason,
      url: redactUrl(url)
    });
  }

  if (url === DEMO_PHISHING_WARNING_URL) {
    const warningPageUrl = await window.secureBrowser.openDemoPhishingWarning();

    if (tab.closed || tab.pendingNavigationId !== navigationId) {
      return;
    }

    showPhishingWarningPage(tab, { warningPageUrl });
    return;
  }

  if (isInternalUrl(url) || await ensurePrivacyRouteReady(tab)) {
    loadAllowedUrl(tab, url);
  }
}

function anonymousStatusSignature(state) {
  const anonymous = state?.anonymous || {};
  return [
    anonymous.ready ? 'ready' : 'not-ready',
    anonymous.state || '',
    anonymous.source || '',
    anonymous.host || '',
    anonymous.port || '',
    anonymous.message || ''
  ].join('|');
}

function refreshAnonymousStatusPages(state) {
  const signature = anonymousStatusSignature(state);

  for (const tab of tabManager.list()) {
    if (
      tab.isAnonymous &&
      urlsEquivalent(tab.url, ANONYMOUS_STATUS_URL) &&
      tab.anonymousStatusSignature !== signature
    ) {
      tab.anonymousStatusSignature = signature;
      loadAllowedUrl(tab, ANONYMOUS_STATUS_URL);
    }
  }
}

function handlePrivacyStateChanged(state) {
  renderPrivacyState(state);
  refreshAnonymousStatusPages(state);
}

function formatIpPrivacyCheckResult(result) {
  if (result.mode === 'anonymous-tor' || result.backend === 'tor') {
    const status = result.status || {};
    const source = status.sourceLabel || 'Tor unavailable';
    const endpoint = status.host && status.port
      ? `${status.host}:${status.port}`
      : 'Unavailable';

    if (result.verified) {
      return [
        'Strong Anonymity - VERIFIED',
        'Route: Tor',
        `Source: ${source}`,
        `SOCKS5 endpoint: ${endpoint}`,
        result.publicIp
          ? `Tor exit/public IP: ${result.publicIp}`
          : 'Tor exit/public IP check not run.'
      ].join('\n');
    }

    return [
      'Strong Anonymity - NOT VERIFIED',
      `Source: ${source}`,
      `SOCKS5 endpoint: ${endpoint}`,
      result.message || 'Anonymous external navigation remains blocked.'
    ].join('\n');
  }

  if (result.mode === 'direct') {
    return [
      'IP Privacy OFF',
      'No IP masking is active.',
      result.publicIp
        ? `Public IP visible to websites: ${result.publicIp}`
        : 'Public IP check unavailable.'
    ].join('\n');
  }

  if (result.mode === 'relay' && result.verified && result.proxyActive) {
    return [
      'Standard Privacy - VERIFIED',
      'Route: SecureSphere Relay',
      result.publicIp
        ? `Public IP visible to websites: ${result.publicIp}`
        : 'Public IP check completed.'
    ].join('\n');
  }

  if (result.mode === 'relay') {
    return [
      'Standard Privacy - NOT VERIFIED',
      result.message || 'Relay unavailable.',
      'Protected navigation remains blocked.',
      'SecureSphere did not silently switch to Direct.'
    ].join('\n');
  }

  return result.message || 'IP Privacy Check completed.';
}

function renderPrivacyState(state) {
  trackerToggle.checked = state.settings.trackerBlocking;
  const ipPrivacy = state.ipPrivacy || {
    mode: 'direct',
    message: state.tor?.message || 'IP Privacy status unavailable'
  };

  ipPrivacyModeSelect.value =
    ipPrivacy.mode === 'relay' ? 'relay' : 'direct';
  fingerprintToggle.checked = state.settings.fingerprintProtection;
  phishingToggle.checked = state.settings.phishingProtection;

  trackerStatus.textContent = state.settings.trackerBlocking ? 'Enabled' : 'Disabled';
  torStatus.textContent = ipPrivacy.message || state.tor.message;
  fingerprintStatus.textContent = state.settings.fingerprintProtection
    ? `${state.fingerprinting.version} enabled - ${state.fingerprinting.activeProtections.length} surfaces`
    : 'Disabled';
  phishingStatus.textContent = state.settings.phishingProtection ? 'Enabled' : 'Disabled';
  blockedCount.textContent = String(state.tracker.blockedCount);

  lastBlocked.textContent = state.tracker.lastBlockedUrl
    ? `Last blocked: ${state.tracker.lastBlockedUrl}`
    : 'No tracker blocked yet.';
}

function renderSecurityAuditList() {
  auditEventList.innerHTML = '';
  auditEmptyState.textContent = 'No security audit events recorded yet.';
  auditEmptyState.hidden = securityAuditEvents.length > 0;

  for (const event of securityAuditEvents) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = [
      'audit-event-button',
      event.eventId === selectedAuditEventId ? 'active' : ''
    ].filter(Boolean).join(' ');

    const label = document.createElement('span');
    label.textContent = readableAuditEventType(event.eventType);

    const meta = document.createElement('small');
    meta.textContent = `${readableAnchorStatus(event.anchorStatus)} - ${formatAuditTimestamp(event.occurredAtUtc)}`;

    const id = document.createElement('code');
    id.textContent = shortId(event.eventId);

    button.append(label, meta, id);
    button.addEventListener('click', () => selectSecurityAuditEvent(event.eventId));
    auditEventList.appendChild(button);
  }
}

function renderSelectedSecurityAuditEvent() {
  const event = securityAuditEvents.find((item) => item.eventId === selectedAuditEventId);
  if (!event) {
    auditEventDetails.hidden = true;
    auditVerificationResult.innerHTML = '';
    return;
  }

  auditEventDetails.hidden = false;
  auditDetailType.textContent = readableAuditEventType(event.eventType);
  auditDetailId.textContent = event.eventId;
  auditDetailTime.textContent = formatAuditTimestamp(event.occurredAtUtc);
  auditDetailAnchor.textContent = readableAnchorStatus(event.anchorStatus);
  auditDetailTransaction.textContent = event.transactionHash
    ? `${shortHash(event.transactionHash)}${event.blockNumber ? ` / block ${event.blockNumber}` : ''}`
    : '-';
}

function selectSecurityAuditEvent(eventId) {
  selectedAuditEventId = eventId;
  auditVerificationResult.innerHTML = '';
  renderSecurityAuditList();
  renderSelectedSecurityAuditEvent();
}

async function refreshSecurityAuditEvents() {
  auditRefreshButton.disabled = true;
  auditRefreshButton.textContent = 'Loading';

  try {
    securityAuditEvents = await window.secureBrowser.getSecurityAuditEvents(20);
    if (
      selectedAuditEventId &&
      !securityAuditEvents.some((event) => event.eventId === selectedAuditEventId)
    ) {
      selectedAuditEventId = '';
    }
    if (!selectedAuditEventId && securityAuditEvents.length > 0) {
      selectedAuditEventId = securityAuditEvents[0].eventId;
    }
    renderSecurityAuditList();
    renderSelectedSecurityAuditEvent();
  } catch (error) {
    auditEmptyState.hidden = false;
    auditEmptyState.textContent = `Could not load audit events: ${error.message}`;
  } finally {
    auditRefreshButton.disabled = false;
    auditRefreshButton.textContent = 'Refresh';
  }
}

function renderVerificationResult(result) {
  const view = readableVerificationStatus(result?.status);
  auditVerificationResult.className = `audit-verification-result ${view.tone}`;
  auditVerificationResult.innerHTML = '';

  const title = document.createElement('strong');
  title.textContent = view.title;

  const message = document.createElement('p');
  message.textContent = view.message;

  auditVerificationResult.append(title, message);

  const rows = [
    ['Current Database Hash', result?.currentDatabaseHash],
    ['Blockchain Hash', result?.blockchainHash],
    ['Transaction', result?.transactionHash],
    ['Block', result?.blockNumber ? String(result.blockNumber) : '']
  ].filter((row) => row[1]);

  for (const [labelText, value] of rows) {
    const row = document.createElement('div');
    row.className = 'audit-hash-row';
    const label = document.createElement('span');
    label.textContent = labelText;
    const code = document.createElement('code');
    code.textContent = value;
    row.append(label, code);
    auditVerificationResult.appendChild(row);
  }
}

async function verifySelectedSecurityAuditEvent() {
  if (!selectedAuditEventId) {
    return;
  }

  auditVerifyButton.disabled = true;
  auditVerifyButton.textContent = 'Verifying...';

  try {
    const result = await window.secureBrowser.verifySecurityAuditEvent(selectedAuditEventId);
    renderVerificationResult(result);
  } catch (error) {
    renderVerificationResult({
      status: 'VERIFICATION_ERROR',
      message: error.message
    });
  } finally {
    auditVerifyButton.disabled = false;
    auditVerifyButton.textContent = 'Verify Integrity';
  }
}

async function toggleSetting(key, checked) {
  const state = await window.secureBrowser.updateSetting(key, checked);
  renderPrivacyState(state);

  if (key === 'torMode' || key === 'ipPrivacyMode') {
    const tab = activeTab();
    if (tab) {
      tab.webview.reload();
    }
  }

  if (key === 'fingerprintProtection') {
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

backButton.addEventListener('click', () => {
  const tab = activeTab();

  if (
    tab &&
    canWebviewGoBack(tab.webview) &&
    typeof tab.webview.goBack === 'function'
  ) {
    tab.webview.goBack();
  }
});

forwardButton.addEventListener('click', () => {
  const tab = activeTab();

  if (
    tab &&
    canWebviewGoForward(tab.webview) &&
    typeof tab.webview.goForward === 'function'
  ) {
    tab.webview.goForward();
  }
});

reloadButton.addEventListener('click', () => {
  const tab = activeTab();

  if (
    tab &&
    typeof tab.webview.reload === 'function'
  ) {
    tab.webview.reload();
  }
});
homeButton.addEventListener('click', () => {
  const tab = activeTab();

  if (tab) {
    loadAllowedUrl(tab, HOME_URL);
  }
});
newTabButton.addEventListener('click', () => createTab(HOME_URL));
newAnonymousTabButton.addEventListener('click', createAnonymousTab);
privacyPanelButton.addEventListener('click', () => privacyPanel.classList.toggle('open'));
closePrivacyPanelButton.addEventListener('click', () => privacyPanel.classList.remove('open'));

trackerToggle.addEventListener('change', () => toggleSetting('trackerBlocking', trackerToggle.checked));
ipPrivacyModeSelect.addEventListener('change', async () => {
  const state = await window.secureBrowser.setIpPrivacyMode(
    ipPrivacyModeSelect.value
  );

  renderPrivacyState(state);

  const tab = activeTab();

  if (tab) {
    tab.webview.reload();
  }
});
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

  try {
    const tab = activeTab();
    const result = tab?.isAnonymous
      ? await window.secureBrowser.verifyTorRouting()
      : await window.secureBrowser.verifyIpPrivacy();
    demoTestStatus.textContent = formatIpPrivacyCheckResult(result);
  } catch (error) {
    demoTestStatus.textContent =
      `IP Privacy Check failed: ${error.message}`;
  } finally {
    torTestButton.disabled = false;
    torTestButton.textContent = 'IP Privacy Check';
  }
});

retryTorButton.addEventListener('click', async () => {
  retryTorButton.disabled = true;
  retryTorButton.textContent = 'Retrying...';

  try {
    const state = await window.secureBrowser.retryIpPrivacy();
    renderPrivacyState(state);
    demoTestStatus.textContent = state.ipPrivacy.message;
  } catch (error) {
    demoTestStatus.textContent = `Retry failed: ${error.message}`;
  } finally {
    retryTorButton.disabled = false;
    retryTorButton.textContent = 'Retry IP Privacy';
  }
});

useDirectButton.addEventListener('click', async () => {
  useDirectButton.disabled = true;

  try {
    const state = await window.secureBrowser.setIpPrivacyMode('direct');
    renderPrivacyState(state);
    demoTestStatus.textContent =
      'Direct connection selected. Public IP is visible to websites.';

    const tab = activeTab();
    if (tab && !tab.isAnonymous && isExternalUrl(tab.url)) {
      tab.webview.reload();
    }
  } catch (error) {
    demoTestStatus.textContent = `Direct mode failed: ${error.message}`;
  } finally {
    useDirectButton.disabled = false;
  }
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

auditRefreshButton.addEventListener('click', refreshSecurityAuditEvents);
auditVerifyButton.addEventListener('click', verifySelectedSecurityAuditEvent);

for (const button of document.querySelectorAll('[data-test-url]')) {
  button.addEventListener('click', () => navigateTo(button.dataset.testUrl));
}

window.secureBrowser.onPrivacyStateChanged(handlePrivacyStateChanged);
window.secureBrowser.getPrivacyState().then(handlePrivacyStateChanged);
refreshSecurityAuditEvents();
createTab(HOME_URL);
