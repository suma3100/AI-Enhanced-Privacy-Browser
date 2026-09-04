const tabsEl = document.querySelector('#tabs');
const webviewStack = document.querySelector('#webviewStack');
const addressForm = document.querySelector('#addressForm');
const addressInput = document.querySelector('#addressInput');
const omniboxSuggestions = document.querySelector('#omniboxSuggestions');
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
const auditSummaryStatus = document.querySelector('#auditSummaryStatus');
const auditRecentCount = document.querySelector('#auditRecentCount');
const viewSecurityAuditButton = document.querySelector('#viewSecurityAuditButton');
const bookmarkTabButton = document.querySelector('#bookmarkTabButton');
const profileButton = document.querySelector('#profileButton');
const mainMenuButton = document.querySelector('#mainMenuButton');
const mainMenu = document.querySelector('#mainMenu');
const zoomOutButton = document.querySelector('#zoomOutButton');
const zoomInButton = document.querySelector('#zoomInButton');
const zoomPercentLabel = document.querySelector('#zoomPercentLabel');
const findBar = document.querySelector('#findBar');
const findInput = document.querySelector('#findInput');
const findResultLabel = document.querySelector('#findResultLabel');
const findPreviousButton = document.querySelector('#findPreviousButton');
const findNextButton = document.querySelector('#findNextButton');
const closeFindButton = document.querySelector('#closeFindButton');
const tabGroupPanel = document.querySelector('#tabGroupPanel');
const closeTabGroupPanelButton = document.querySelector('#closeTabGroupPanelButton');
const tabGroupNameInput = document.querySelector('#tabGroupNameInput');
const createTabGroupButton = document.querySelector('#createTabGroupButton');
const assignTabGroupButton = document.querySelector('#assignTabGroupButton');
const removeTabGroupButton = document.querySelector('#removeTabGroupButton');
const tabGroupList = document.querySelector('#tabGroupList');

const HOME_URL = 'privabrowse://welcome/';
const DEMO_PHISHING_WARNING_URL = 'privabrowse://demo-phishing-warning/';
const ANONYMOUS_STATUS_URL = 'privabrowse://anonymous-status/';
const ANONYMOUS_RETRY_URL = 'privabrowse://anonymous-retry/';
const ANONYMOUS_CLOSE_URL = 'privabrowse://anonymous-close/';
const SECURITY_AUDIT_URL = 'privabrowse://security-audit/';
const SETTINGS_URL = 'privabrowse://settings/';
const ACCOUNT_URL = 'privabrowse://account/';
const HISTORY_URL = 'privabrowse://history/';
const DOWNLOADS_URL = 'privabrowse://downloads/';
const BOOKMARKS_URL = 'privabrowse://bookmarks/';
const PASSWORDS_URL = 'privabrowse://passwords/';
const CLEAR_DATA_URL = 'privabrowse://clear-data/';
const HELP_URL = 'privabrowse://help/';
const ANONYMOUS_PARTITION = 'securesphere-anonymous';
const tabManager = window.createTabManager();
window.secureBrowser.onManagedTabRequested((payload = {}) => {
  const url = String(payload.url || '').trim();

  if (!url) {
    return;
  }

  if (payload.anonymous) {
    createAnonymousTab(url).catch((error) => {
      console.error(
        '[window-open] Could not create Anonymous popup tab:',
        error
      );
    });

    return;
  }

  const tab = createTab(HOME_URL, false);

  navigateTo(url, { tab }).catch((error) => {
    console.error(
      '[window-open] Could not open managed popup tab:',
      error
    );
  });
});
const localTimeReady = window.secureBrowser.getLocalTimeContext()
  .then((context) => {
    window.SecureSphereTime.setLocalTimeZone(context?.timeZone, context?.offsetMinutes);
  })
  .catch(() => {});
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
const ZOOM_FACTORS = [
  0.25,
  0.33,
  0.5,
  0.67,
  0.75,
  0.8,
  0.9,
  1,
  1.1,
  1.25,
  1.5,
  1.75,
  2,
  2.5,
  3,
  4,
  5
];
const FALLBACK_DEFAULT_ZOOM_FACTOR = 1;
const DEFAULT_ZOOM_FACTOR = 1;
let defaultZoomFactor = FALLBACK_DEFAULT_ZOOM_FACTOR;
let findRequestId = 0;
let findMatches = 0;
let findActiveMatch = 0;
let findRetryTimer = null;
let lastFillTargetTabId = '';
let omniboxController = null;
const tabGroups = new Map();

function needsDedicatedInternalPreload(url) {
  try {
    const parsed = new URL(String(url || ''));
    return parsed.protocol === 'privabrowse:' && [
      'account',
      'history',
      'downloads',
      'bookmarks',
      'passwords',
      'clear-data',
      'settings',
      'help',
      'about',
      'security-audit'
    ].includes(parsed.hostname);
  } catch {
    return false;
  }
}

function isInternalUrl(url) {
  return String(url || '').startsWith('privabrowse://');
}

function isExternalUrl(url) {
  return /^https?:\/\//i.test(String(url || ''));
}

function isPlainSearchInput(input) {
  const value = String(input || '').trim();
  return Boolean(value) &&
    !/^([a-z][a-z0-9+.-]*:)?\/\//i.test(value) &&
    !/^privabrowse:/i.test(value) &&
    (value.includes(' ') || !value.includes('.') || /^[?#!]/.test(value));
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
  return window.SecureSphereTime.formatLocalDateTime(value, 'Unknown');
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

function syncAddressFromNavigation(value) {
  if (document.activeElement === addressInput) {
    return;
  }

  setAddress(value);
}

function logicalUrlEquals(left, right) {
  return urlsEquivalent(left, right);
}

function createNavigationState(url, entries) {
  const initialEntries = Array.isArray(entries) && entries.length
    ? entries
    : [url || HOME_URL];

  return {
    entries: initialEntries.map((entry) => String(entry || HOME_URL)),
    index: initialEntries.length - 1,
    mode: ''
  };
}

function ensureNavigationState(tab) {
  if (!tab.navigation) {
    tab.navigation = createNavigationState(tab.url || HOME_URL);
  }

  return tab.navigation;
}

function canLogicalGoBack(tab) {
  const navigation = ensureNavigationState(tab);
  return navigation.index > 0;
}

function canLogicalGoForward(tab) {
  const navigation = ensureNavigationState(tab);
  return navigation.index < navigation.entries.length - 1;
}

function recordLogicalNavigation(tab, url) {
  if (!tab || tab.navigation?.mode) {
    return;
  }

  const navigation = ensureNavigationState(tab);
  const current = navigation.entries[navigation.index];
  const target = String(url || HOME_URL);

  if (logicalUrlEquals(current, target)) {
    return;
  }

  navigation.entries = navigation.entries.slice(0, navigation.index + 1);
  navigation.entries.push(target);
  navigation.index = navigation.entries.length - 1;
}

function loadLogicalNavigation(tab, url, direction) {
  const navigation = ensureNavigationState(tab);
  navigation.mode = direction;

  try {
    loadUrlWithCompatiblePreload(tab, url);
  } finally {
    queueMicrotask(() => {
      navigation.mode = '';
      updateNavButtons();
    });
  }
}

function loadUrlWithCompatiblePreload(tab, url) {
  if (needsDedicatedInternalPreload(tab.url) !== needsDedicatedInternalPreload(url)) {
    replaceTabWebview(tab, url);
    return;
  }

  loadAllowedUrl(tab, url);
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

  backButton.disabled = !canWebviewGoBack(tab.webview) && !canLogicalGoBack(tab);
  forwardButton.disabled = !canWebviewGoForward(tab.webview) && !canLogicalGoForward(tab);
}

function percentFromZoomFactor(factor) {
  return `${Math.round((Number(factor) || DEFAULT_ZOOM_FACTOR) * 100)}%`;
}

function nearestZoomIndex(factor) {
  const value = Number(factor) || DEFAULT_ZOOM_FACTOR;
  let nearest = 0;
  let nearestDistance = Infinity;

  ZOOM_FACTORS.forEach((candidate, index) => {
    const distance = Math.abs(candidate - value);
    if (distance < nearestDistance) {
      nearest = index;
      nearestDistance = distance;
    }
  });

  return nearest;
}

function updateZoomUi() {
  const tab = activeTab();
  const factor = tab?.zoomFactor || DEFAULT_ZOOM_FACTOR;
  const index = nearestZoomIndex(factor);

  zoomPercentLabel.textContent = percentFromZoomFactor(factor);
  zoomOutButton.disabled = index <= 0;
  zoomInButton.disabled = index >= ZOOM_FACTORS.length - 1;
}

function applyTabZoom(tab) {
  if (!tab?.webview || typeof tab.webview.setZoomFactor !== 'function') {
    updateZoomUi();
    return;
  }

  try {
    tab.webview.setZoomFactor(tab.zoomFactor || DEFAULT_ZOOM_FACTOR);
  } catch (error) {
    console.error('[zoom] Could not apply zoom:', error);
  }

  updateZoomUi();
}

function setActiveTabZoom(factor) {
  const tab = activeTab();
  if (!tab) {
    return;
  }

  const clamped = Math.min(
    ZOOM_FACTORS[ZOOM_FACTORS.length - 1],
    Math.max(ZOOM_FACTORS[0], factor)
  );
  tab.zoomFactor = clamped;
  applyTabZoom(tab);
}

function changeActiveTabZoom(direction) {
  const tab = activeTab();
  const current = tab?.zoomFactor || DEFAULT_ZOOM_FACTOR;
  const index = nearestZoomIndex(current);
  const nextIndex = Math.min(
    ZOOM_FACTORS.length - 1,
    Math.max(0, index + direction)
  );

  setActiveTabZoom(ZOOM_FACTORS[nextIndex]);
}

function closeMainMenu() {
  mainMenu.hidden = true;
  mainMenuButton.setAttribute('aria-expanded', 'false');
}

function closePrivacyPanel() {
  privacyPanel.classList.remove('open');
}

function closeTransientBrowserUi(options = {}) {
  if (options.menu !== false) {
    closeMainMenu();
  }

  if (options.shield !== false) {
    closePrivacyPanel();
  }

  if (options.omnibox !== false) {
    omniboxController?.close();
  }
}

function toggleMainMenu() {
  const shouldOpen = mainMenu.hidden;
  closeTransientBrowserUi({ menu: false });
  mainMenu.hidden = !shouldOpen;
  mainMenuButton.setAttribute('aria-expanded', shouldOpen ? 'true' : 'false');

  if (shouldOpen) {
    updateZoomUi();
  }
}

function originFromUrl(value) {
  try {
    const parsed = new URL(String(value || ''));
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.origin;
    }
  } catch {
    return '';
  }
  return '';
}

function updateBookmarkButton() {
  const tab = activeTab();
  const url = tab?.url || '';
  if (!isExternalUrl(url)) {
    bookmarkTabButton.disabled = true;
    bookmarkTabButton.classList.remove('active');
    bookmarkTabButton.textContent = '☆';
    return;
  }

  bookmarkTabButton.disabled = false;
  window.secureBrowser.getBookmarkByUrl(url)
    .then((bookmark) => {
      bookmarkTabButton.classList.toggle('active', Boolean(bookmark));
      bookmarkTabButton.textContent = bookmark ? '★' : '☆';
    })
    .catch(() => {
      bookmarkTabButton.classList.remove('active');
      bookmarkTabButton.textContent = '☆';
    });
}

async function bookmarkActiveTab() {
  const tab = activeTab();
  if (!tab || !isExternalUrl(tab.url)) {
    demoTestStatus.textContent = 'Only normal webpages can be bookmarked.';
    return;
  }

  const bookmark = await window.secureBrowser.addCurrentBookmark({
    url: tab.url,
    title: tab.title || tab.url
  });
  demoTestStatus.textContent = `Bookmarked ${bookmark.title}`;
  bookmarkTabButton.classList.add('active');
  bookmarkTabButton.textContent = '★';
  updateBookmarkButton();
}

function renderTabGroups() {
  tabGroupList.innerHTML = '';

  if (tabGroups.size === 0) {
    const empty = document.createElement('p');
    empty.className = 'panel-note';
    empty.textContent = 'No tab groups yet.';
    tabGroupList.appendChild(empty);
    return;
  }

  for (const group of tabGroups.values()) {
    const row = document.createElement('button');
    row.type = 'button';
    row.dataset.groupId = group.id;
    row.textContent = `${group.name} (${group.tabIds.size})`;
    row.addEventListener('click', () => {
      tabGroupNameInput.value = group.name;
      tabGroupPanel.dataset.selectedGroupId = group.id;
    });
    tabGroupList.appendChild(row);
  }
}

function createTabGroup() {
  const name = tabGroupNameInput.value.trim() || 'New Group';
  const id = window.crypto.randomUUID();
  tabGroups.set(id, {
    id,
    name,
    tabIds: new Set()
  });
  tabGroupPanel.dataset.selectedGroupId = id;
  renderTabGroups();
}

function selectedTabGroup() {
  const id = tabGroupPanel.dataset.selectedGroupId;
  return tabGroups.get(id) || Array.from(tabGroups.values())[0] || null;
}

function assignActiveTabToGroup() {
  const tab = activeTab();
  const group = selectedTabGroup();
  if (!tab || tab.isAnonymous || !group) {
    return;
  }

  for (const other of tabGroups.values()) {
    other.tabIds.delete(tab.id);
  }

  group.tabIds.add(tab.id);
  tab.groupId = group.id;
  renderTabs();
  renderTabGroups();
}

function removeActiveTabFromGroup() {
  const tab = activeTab();
  if (!tab) {
    return;
  }

  for (const group of tabGroups.values()) {
    group.tabIds.delete(tab.id);
  }

  tab.groupId = '';
  renderTabs();
  renderTabGroups();
}

function toggleTabGroupPanel() {
  tabGroupPanel.hidden = !tabGroupPanel.hidden;
  if (!tabGroupPanel.hidden) {
    closeTransientBrowserUi();
    renderTabGroups();
    tabGroupNameInput.focus();
  }
}

function sameInternalPage(left, right) {
  try {
    const leftUrl = new URL(String(left || ''));
    const rightUrl = new URL(String(right || ''));
    return leftUrl.protocol === 'privabrowse:' &&
      rightUrl.protocol === 'privabrowse:' &&
      leftUrl.hostname === rightUrl.hostname;
  } catch {
    return false;
  }
}

function openOrActivateManagementTab(url) {
  const existing = tabManager
    .list()
    .find((tab) => !tab.closed && sameInternalPage(tab.url, url));

  if (existing) {
    activateTab(existing.id);
    return existing;
  }

  return createTab(url, false, {
    navigationEntries: [HOME_URL, url]
  });
}

function resetFindState() {
  if (findRetryTimer) {
    clearTimeout(findRetryTimer);
    findRetryTimer = null;
  }

  findRequestId = 0;
  findMatches = 0;
  findActiveMatch = 0;
  findResultLabel.textContent = '0/0';
}

function stopFind() {
  const tab = activeTab();
  try {
    tab?.webview?.stopFindInPage?.('clearSelection');
  } catch (error) {
    console.error('[find] Could not stop find:', error);
  }
}

function closeFindBar() {
  findBar.hidden = true;
  stopFind();
  resetFindState();
}

function updateFindResultLabel() {
  if (!findInput.value) {
    findResultLabel.textContent = '0/0';
    return;
  }

  findResultLabel.textContent = findMatches > 0
    ? `${findActiveMatch}/${findMatches}`
    : '0/0';
}

function runFind(options = {}) {
  const tab = activeTab();
  const query = findInput.value;

  if (!tab?.webview || !query || typeof tab.webview.findInPage !== 'function') {
    stopFind();
    resetFindState();
    return;
  }

  try {
    findRequestId = tab.webview.findInPage(query, {
      forward: options.forward !== false,
      findNext: Boolean(options.findNext)
    });
  } catch (error) {
    console.error('[find] Could not search page:', error);
    findResultLabel.textContent = 'Error';
  }
}

function scheduleFindRefresh() {
  if (findRetryTimer) {
    clearTimeout(findRetryTimer);
  }

  findRetryTimer = setTimeout(() => {
    findRetryTimer = null;
    if (!findBar.hidden && findInput.value && findMatches === 0) {
      runFind({ findNext: true });
    }
  }, 120);
}

function openFindBar() {
  closeTransientBrowserUi();
  findBar.hidden = false;
  findInput.focus();
  findInput.select();

  if (findInput.value) {
    runFind();
  }
}

function printActiveTab() {
  const tab = activeTab();
  if (!tab?.webview || typeof tab.webview.print !== 'function') {
    console.error('[print] No printable active webview');
    return;
  }

  try {
    Promise.resolve(tab.webview.print({}))
      .catch((error) => {
        console.error('[print] Unable to open print dialog:', error);
      });
  } catch (error) {
    console.error('[print] Unable to open print dialog:', error);
  }
}

async function fillCredentialIntoTargetTab(credentialId) {
  const targetTab = tabManager.list().find((tab) => tab.id === lastFillTargetTabId);
  if (!targetTab || targetTab.isAnonymous || !isExternalUrl(targetTab.url)) {
    demoTestStatus.textContent = 'Open the matching website in a normal tab before filling.';
    return;
  }

  const secret = await window.secureBrowser.getPasswordFillSecret({
    id: credentialId,
    targetUrl: targetTab.url
  });

  const script = `
    (() => {
      const username = ${JSON.stringify(secret.username)};
      const password = ${JSON.stringify(secret.password)};
      const inputs = Array.from(document.querySelectorAll('input'));
      const passwordInput = inputs.find((input) =>
        String(input.type || '').toLowerCase() === 'password' &&
        !input.disabled &&
        !input.readOnly
      );
      const usernameInput = inputs.find((input) => {
        const type = String(input.type || 'text').toLowerCase();
        const name = String(input.name || input.id || input.autocomplete || '').toLowerCase();
        return !input.disabled &&
          !input.readOnly &&
          input !== passwordInput &&
          ['text', 'email', 'search', 'tel', 'url'].includes(type) &&
          (name.includes('user') || name.includes('email') || name.includes('login') || type === 'email');
      });
      const setValue = (input, value) => {
        if (!input) return false;
        input.focus();
        input.value = value;
        input.dispatchEvent(new Event('input', { bubbles: true }));
        input.dispatchEvent(new Event('change', { bubbles: true }));
        return true;
      };
      return {
        usernameFilled: setValue(usernameInput, username),
        passwordFilled: setValue(passwordInput, password)
      };
    })();
  `;

  const result = await targetTab.webview.executeJavaScript(script);
  demoTestStatus.textContent = result?.passwordFilled
    ? `Filled saved credential for ${secret.origin}.`
    : 'No fillable password field was found on the matching page.';
  activateTab(targetTab.id);
}

function runMenuAction(action) {
  switch (action) {
    case 'new-tab':
      createTab(HOME_URL);
      break;
    case 'new-window':
      window.secureBrowser.createNewWindow();
      break;
    case 'new-anonymous-tab':
      createAnonymousTab();
      break;
    case 'account':
      openOrActivateManagementTab(ACCOUNT_URL);
      break;
    case 'passwords':
      openOrActivateManagementTab(PASSWORDS_URL);
      break;
    case 'history':
      openOrActivateManagementTab(HISTORY_URL);
      break;
    case 'downloads':
      openOrActivateManagementTab(DOWNLOADS_URL);
      break;
    case 'bookmark-tab':
      bookmarkActiveTab();
      break;
    case 'bookmarks':
      openOrActivateManagementTab(BOOKMARKS_URL);
      break;
    case 'tab-groups':
      toggleTabGroupPanel();
      return;
    case 'clear-data':
      openOrActivateManagementTab(CLEAR_DATA_URL);
      break;
    case 'print':
      printActiveTab();
      break;
    case 'find':
      openFindBar();
      return;
    case 'settings':
      openOrActivateManagementTab(SETTINGS_URL);
      break;
    case 'security-audit':
      openOrActivateManagementTab(SECURITY_AUDIT_URL);
      break;
    case 'help':
      openOrActivateManagementTab(HELP_URL);
      break;
    case 'exit':
      window.secureBrowser.exitApp();
      break;
    default:
      return;
  }

  closeMainMenu();
}

function handleShortcut(event) {
  if (!event.ctrlKey || event.altKey) {
    return;
  }

  const key = event.key.toLowerCase();

  if (event.shiftKey && key === 'n') {
    event.preventDefault();
    closeMainMenu();
    createAnonymousTab();
    return;
  }

  if (event.shiftKey && (event.key === 'Delete' || event.code === 'Delete')) {
    event.preventDefault();
    closeMainMenu();
    openOrActivateManagementTab(CLEAR_DATA_URL);
    return;
  }

  if (event.shiftKey && key !== '+' && key !== '=') {
    return;
  }

  if (key === 't') {
    event.preventDefault();
    closeMainMenu();
    createTab(HOME_URL);
    return;
  }

  if (key === 'n') {
    event.preventDefault();
    closeMainMenu();
    window.secureBrowser.createNewWindow();
    return;
  }

  if (key === 'h') {
    event.preventDefault();
    closeMainMenu();
    openOrActivateManagementTab(HISTORY_URL);
    return;
  }

  if (key === 'j') {
    event.preventDefault();
    closeMainMenu();
    openOrActivateManagementTab(DOWNLOADS_URL);
    return;
  }

  if (key === '+' || key === '=') {
    event.preventDefault();
    changeActiveTabZoom(1);
    return;
  }

  if (key === '-') {
    event.preventDefault();
    changeActiveTabZoom(-1);
    return;
  }

  if (key === '0') {
    event.preventDefault();
    setActiveTabZoom(DEFAULT_ZOOM_FACTOR);
    return;
  }

  if (key === 'p') {
    event.preventDefault();
    closeMainMenu();
    printActiveTab();
    return;
  }

  if (key === 'f') {
    event.preventDefault();
    openFindBar();
  }
}

function titleFromUrl(url) {
  if (url === HOME_URL) {
    return 'Welcome to SecureSphere';
  }

  if (url === SECURITY_AUDIT_URL) {
    return 'Security Audit';
  }

  if (url === SETTINGS_URL) {
    return 'Settings';
  }

  if (url === ACCOUNT_URL) return 'Account';
  if (url === HISTORY_URL) return 'History';
  if (url === DOWNLOADS_URL) return 'Downloads';
  if (url === BOOKMARKS_URL) return 'Bookmarks';
  if (url === PASSWORDS_URL) return 'Passwords';
  if (url === CLEAR_DATA_URL) return 'Clear Browsing Data';
  if (url === HELP_URL) return 'About SecureSphere';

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
      tab.isAnonymous ? 'anonymous' : '',
      tab.groupId ? 'grouped' : ''
    ].filter(Boolean).join(' ');
    tabButton.type = 'button';
    tabButton.title = tab.url;
    tabButton.innerHTML = `${tab.groupId ? '<i class="group-dot"></i>' : ''}<span>${tab.title}</span><b>x</b>`;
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
  if (!findBar.hidden) {
    stopFind();
  }
  closeTransientBrowserUi();

  tabManager.activate(id);

  for (const tab of tabManager.list()) {
    tab.webview.classList.toggle('active', tab.id === id);
    logAnonymousView(tab, 'activate');
  }

  const tab = activeTab();
  setAddress(tab.url);
  if (!tab.isAnonymous && isExternalUrl(tab.url)) {
    lastFillTargetTabId = tab.id;
  }
  updateNavButtons();
  applyTabZoom(tab);
  resetFindState();
  updateBookmarkButton();
  renderTabs();
}

function closeTab(id) {
  const tab = tabManager.activeId === id ? activeTab() : tabManager.list().find((item) => item.id === id);

  if (!tab || tabManager.size === 1) {
    return;
  }

  tab.closed = true;
  for (const group of tabGroups.values()) {
    group.tabIds.delete(tab.id);
  }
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
    applyTabZoom(tab);

    try {
      tab.webview.setVisualZoomLevelLimits?.(1, 5);
    } catch (error) {
      console.error('[zoom] Could not set visual zoom limits:', error);
    }

    updateNavButtons();
  });

  tab.webview.addEventListener('found-in-page', (event) => {
    const result = event.result || {};
    if (
      findRequestId &&
      result.requestId &&
      result.requestId !== findRequestId
    ) {
      return;
    }

    findMatches = Number(result.matches) || 0;
    findActiveMatch = Number(result.activeMatchOrdinal) || 0;
    updateFindResultLabel();
  });

  tab.webview.addEventListener('zoom-changed', () => {
    try {
      if (typeof tab.webview.getZoomFactor === 'function') {
        tab.zoomFactor = tab.webview.getZoomFactor();
        updateZoomUi();
      }
    } catch (error) {
      console.error('[zoom] Could not read changed zoom:', error);
    }
  });

  tab.webview.addEventListener('ipc-message', (event) => {
    if (event.channel === 'guest:surface-click') {
      if (tab.id === tabManager.activeId) {
        closeTransientBrowserUi();
      }
      return;
    }

    if (event.channel === 'guest:pinch-zoom') {
      if (tab.id === tabManager.activeId) {
        changeActiveTabZoom(Number(event.args?.[0]?.direction) || 0);
      }
      return;
    }

    if (event.channel === 'internal:navigate') {
      const url = event.args?.[0]?.url;
      if (url) {
        navigateTo(url);
      }
      return;
    }

    if (event.channel === 'passwords:fill-request') {
      const credentialId = event.args?.[0]?.id;
      if (credentialId) {
        fillCredentialIntoTargetTab(credentialId)
          .catch((error) => {
            demoTestStatus.textContent = `Autofill blocked: ${error.message}`;
          });
      }
    }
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
    updateBookmarkButton();

    if (!tab.isAnonymous && isExternalUrl(tab.url)) {
      lastFillTargetTabId = tab.id;
      window.secureBrowser.recordHistoryVisit({
        url: tab.url,
        title: tab.title,
        anonymous: false
      }).catch(() => {});
    }
  });

  tab.webview.addEventListener('did-navigate', (event) => {
    logAnonymousView(tab, 'did-navigate');
    tab.url = event.url;

    if (tab.id === tabManager.activeId) {
      syncAddressFromNavigation(event.url);
    }

    if (!tab.isAnonymous && isExternalUrl(event.url)) {
      lastFillTargetTabId = tab.id;
    }

    updateNavButtons();
    updateBookmarkButton();
  });

  tab.webview.addEventListener('did-navigate-in-page', (event) => {
    logAnonymousView(tab, 'did-navigate-in-page');
    tab.url = event.url;

    if (tab.id === tabManager.activeId) {
      syncAddressFromNavigation(event.url);
    }

    if (!tab.isAnonymous && isExternalUrl(event.url)) {
      lastFillTargetTabId = tab.id;
    }

    updateNavButtons();
    updateBookmarkButton();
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
  return window.SecureSphereTime.formatLocalDateTime(timestamp, 'Unknown');
}

function createTab(url = HOME_URL, isPrivate = false, options = {}) {
  const webview = document.createElement('webview');
  webview.className = 'browser-view';

  // Allow website popup requests to reach SecureSphere's
  // main-process window-open security handler.
  // The handler still denies unmanaged Electron windows.
  webview.setAttribute('allowpopups', '');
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
    closed: false,
    zoomFactor: isPrivate ? DEFAULT_ZOOM_FACTOR : defaultZoomFactor,
    navigation: createNavigationState(url, options.navigationEntries)
  };

  const managedTab = tabManager.create(tab);
  webviewStack.appendChild(webview);
  wireWebview(managedTab);
  activateTab(managedTab.id);
  return managedTab;
}

function replaceTabWebview(tab, url) {
  const oldWebview = tab.webview;
  const webview = document.createElement('webview');
  webview.className = 'browser-view';

  // Keep popup handling consistent for replacement webviews.
  webview.setAttribute('allowpopups', '');

  if (tab.isAnonymous) {
    webview.setAttribute('partition', ANONYMOUS_PARTITION);
    webview.classList.add('anonymous-view');
  }

  webview.src = url;
  tab.webview = webview;
  tab.url = url;
  tab.allowedUrl = url;
  tab.redirectAuthorization = {
    registeredDomain: registeredDomainFor(url),
    expiresAt: Date.now() + 15000
  };
  tab.title = titleFromUrl(url);
  tab.zoomFactor = tab.zoomFactor || DEFAULT_ZOOM_FACTOR;
  updateNavButtons();

  webviewStack.appendChild(webview);
  wireWebview(tab);

  if (oldWebview) {
    oldWebview.remove();
  }

  activateTab(tab.id);
}

async function createAnonymousTab(
  initialUrl = ANONYMOUS_STATUS_URL
) {
  newAnonymousTabButton.disabled = true;
  demoTestStatus.textContent = 'Preparing Strong Anonymity...';

  // Always create Anonymous tabs on the safe internal status page first.
  // Never load an external popup URL before Tor is ready.
  const tab = createTab(ANONYMOUS_STATUS_URL, true);

  try {
    const result = await window.secureBrowser.prepareAnonymousTab();
    demoTestStatus.textContent = result.message;

    if (tab && !tab.closed) {
      if (
        initialUrl &&
        !urlsEquivalent(initialUrl, ANONYMOUS_STATUS_URL)
      ) {
        await navigateTo(initialUrl, { tab });
      } else {
        loadAllowedUrl(tab, ANONYMOUS_STATUS_URL);
      }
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
  updateNavButtons();
  logPhishingNavigation('loadURL', {
    url: redactUrl(url)
  });
  tab.webview.loadURL(url);
}

function showPhishingWarningPage(tab, result) {
  if (result.warningPageUrl) {
    loadUrlWithCompatiblePreload(tab, result.warningPageUrl);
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

  const originalInput = String(input || '').trim();
  const shouldRecordSearch =
    !tab.isAnonymous &&
    isPlainSearchInput(originalInput);
  const url = await window.secureBrowser.normalizeUrl(input);
  if (shouldRecordSearch) {
    window.secureBrowser.recordSearchQuery({
      query: originalInput,
      searchEngine: 'duckduckgo',
      anonymous: false
    }).catch(() => {});
  }
  logPhishingNavigation('address/navigation normalized', {
    originalUrl: redactUrl(input),
    finalUrlBeingChecked: redactUrl(url)
  });

  if (isInternalUrl(url)) {
    recordLogicalNavigation(tab, url);
  }

  if (needsDedicatedInternalPreload(url)) {
    loadUrlWithCompatiblePreload(tab, url);
    return;
  }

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
        loadUrlWithCompatiblePreload(tab, routing.loadUrl);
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
    loadUrlWithCompatiblePreload(tab, url);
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

function renderSecurityAuditSummary() {
  auditSummaryStatus.textContent = 'Available';
  auditRecentCount.textContent = 'Open audit page';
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
  omniboxController?.close();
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
    return;
  }

  if (tab && canLogicalGoBack(tab)) {
    const navigation = ensureNavigationState(tab);
    navigation.index -= 1;
    loadLogicalNavigation(tab, navigation.entries[navigation.index], 'back');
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
    return;
  }

  if (tab && canLogicalGoForward(tab)) {
    const navigation = ensureNavigationState(tab);
    navigation.index += 1;
    loadLogicalNavigation(tab, navigation.entries[navigation.index], 'forward');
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
    recordLogicalNavigation(tab, HOME_URL);
    loadUrlWithCompatiblePreload(tab, HOME_URL);
  }
});
newTabButton.addEventListener('click', () => createTab(HOME_URL));
newAnonymousTabButton.addEventListener('click', function () { createAnonymousTab(); });
bookmarkTabButton.addEventListener('click', bookmarkActiveTab);
profileButton.addEventListener('click', () => openOrActivateManagementTab(ACCOUNT_URL));
addressForm.addEventListener('pointerdown', () => {
  closeTransientBrowserUi({ omnibox: false });
});
addressInput.addEventListener('focus', () => closeTransientBrowserUi({ omnibox: false }));
privacyPanelButton.addEventListener('click', (event) => {
  event.stopPropagation();
  const shouldOpen = !privacyPanel.classList.contains('open');
  closeTransientBrowserUi({ shield: false });
  privacyPanel.classList.toggle('open', shouldOpen);
});
privacyPanel.addEventListener('click', (event) => {
  event.stopPropagation();
});
closePrivacyPanelButton.addEventListener('click', closePrivacyPanel);
mainMenuButton.addEventListener('click', (event) => {
  event.stopPropagation();
  toggleMainMenu();
});

mainMenu.addEventListener('click', (event) => {
  event.stopPropagation();
  const actionButton = event.target.closest('[data-menu-action]');
  if (actionButton) {
    runMenuAction(actionButton.dataset.menuAction);
  }
});

zoomOutButton.addEventListener('click', (event) => {
  event.stopPropagation();
  changeActiveTabZoom(-1);
});

zoomInButton.addEventListener('click', (event) => {
  event.stopPropagation();
  changeActiveTabZoom(1);
});

document.addEventListener('click', (event) => {
  if (
    mainMenu.contains(event.target) ||
    privacyPanel.contains(event.target) ||
    addressForm.contains(event.target)
  ) {
    return;
  }

  closeTransientBrowserUi();
});

document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape') {
    if (!findBar.hidden) {
      event.preventDefault();
      closeFindBar();
      return;
    }

    if (!mainMenu.hidden || privacyPanel.classList.contains('open')) {
      event.preventDefault();
      closeTransientBrowserUi();
      return;
    }

    if (!tabGroupPanel.hidden) {
      event.preventDefault();
      tabGroupPanel.hidden = true;
      return;
    }
  }

  handleShortcut(event);
});

omniboxController = window.createOmniboxController({
  input: addressInput,
  panel: omniboxSuggestions,
  canOpen() {
    return findBar.hidden &&
      mainMenu.hidden &&
      tabGroupPanel.hidden &&
      !privacyPanel.classList.contains('open');
  },
  fetchSuggestions(query) {
    return window.secureBrowser.getOmniboxSuggestions({
      query,
      limit: 8
    });
  },
  navigate(value) {
    navigateTo(value);
  }
});

findInput.addEventListener('input', () => {
  findMatches = 0;
  findActiveMatch = 0;
  updateFindResultLabel();
  runFind({ findNext: true });
  scheduleFindRefresh();
});

findInput.addEventListener('keydown', (event) => {
  if (event.key === 'Enter') {
    event.preventDefault();
    runFind({
      forward: !event.shiftKey,
      findNext: true
    });
  }
});

findPreviousButton.addEventListener('click', () => {
  runFind({
    forward: false,
    findNext: true
  });
});

findNextButton.addEventListener('click', () => {
  runFind({
    forward: true,
    findNext: true
  });
});

closeFindButton.addEventListener('click', closeFindBar);
closeTabGroupPanelButton.addEventListener('click', () => {
  tabGroupPanel.hidden = true;
});
createTabGroupButton.addEventListener('click', createTabGroup);
assignTabGroupButton.addEventListener('click', assignActiveTabToGroup);
removeTabGroupButton.addEventListener('click', removeActiveTabFromGroup);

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

clearDataButton.addEventListener('click', () => openOrActivateManagementTab(CLEAR_DATA_URL));

viewSecurityAuditButton.addEventListener('click', () => openOrActivateManagementTab(SECURITY_AUDIT_URL));

for (const button of document.querySelectorAll('[data-test-url]')) {
  button.addEventListener('click', () => navigateTo(button.dataset.testUrl));
}

window.secureBrowser.onPrivacyStateChanged(handlePrivacyStateChanged);
window.secureBrowser.getPrivacyState().then(handlePrivacyStateChanged);
renderSecurityAuditSummary();
window.secureBrowser.getDefaultZoom()
  .then((factor) => {
    defaultZoomFactor = Number(factor) || FALLBACK_DEFAULT_ZOOM_FACTOR;
  })
  .finally(() => {
    createTab(HOME_URL);
  });
