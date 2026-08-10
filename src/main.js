const path = require('path');
const { app, BrowserWindow, ipcMain, net, protocol, shell, session } = require('electron');

const {
  createFilterEngine
} = require('./features/tracker-blocking/filterEngine');
const {
  createTorService
} = require('./features/ip-anonymity/torService');
const {
  createSettingsStore
} = require('./core/settings/settingsStore');
const {
  createFingerprintProtection
} = require('./features/fingerprinting/fingerprintProtection');
const {
  createFingerprintGuard
} = require('./features/fingerprinting/guard/fingerprintGuard');
const { createPhishingService } = require('./features/phishing/phishingService')
const { isInternalUrl, isSafeHttpUrl, normalizeAddressInput } = require('./utils/urlUtils');

let mainWindow;
let settingsStore;
let filterEngine;
let torService;
let fingerprintProtection;
let fingerprintGuard;
let phishingService;
const USE_FINGERPRINT_GUARD_V2 =
  process.env.SECURESPHERE_FINGERPRINT_V2 === '1';
const configuredSessions = new Set();
const ALLOWED_SETTING_KEYS = new Set([
  'trackerBlocking',
  'torMode',
  'fingerprintProtection',
  'phishingProtection'
]);
const DEBUG_URL_LIMIT = 220;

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
    return text;
  }
}

function debugPhishing(message, payload) {
  if (process.env.PHISHING_DEBUG === '1') {
    console.log(message, payload);
  }
}

app.commandLine.appendSwitch('disable-background-networking');
app.commandLine.appendSwitch('disable-sync');
app.commandLine.appendSwitch('disable-component-update');
app.commandLine.appendSwitch('disable-hyperlink-auditing');
app.commandLine.appendSwitch('no-pings');
app.commandLine.appendSwitch('force-webrtc-ip-handling-policy', 'disable_non_proxied_udp');
app.commandLine.appendSwitch('disable-features', 'InterestFeedContentSuggestions,AutofillServerCommunication,OptimizationHints');

protocol.registerSchemesAsPrivileged([
  {
    scheme: 'privabrowse',
    privileges: {
      standard: true,
      secure: true,
      supportFetchAPI: true,
      corsEnabled: false
    }
  }
]);

function broadcast(channel, payload) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send(channel, payload);
  }
}

function getBrowserSession() {
  return session.defaultSession;
}

function getPublicState() {
  return {
    settings: settingsStore.getAll(),
    tracker: filterEngine.getStats(),
    tor: torService.getStatus(),
    fingerprinting: USE_FINGERPRINT_GUARD_V2
  ? fingerprintGuard.getStatus()
  : fingerprintProtection.getStatus(),    phishing: phishingService.getStatus()
  };
}

function emitState() {
  broadcast('privacy:state-changed', getPublicState());
}

function configurePermissions(targetSession) {
  targetSession.setPermissionRequestHandler((webContents, permission, callback) => {
    console.log(`[permission] Denied ${permission}`);
    callback(false);
  });

  targetSession.setPermissionCheckHandler(() => false);

  if (typeof targetSession.setDevicePermissionHandler === 'function') {
    targetSession.setDevicePermissionHandler(() => false);
  }
}

function configureHeaders(targetSession) {
  targetSession.webRequest.onBeforeSendHeaders((details, callback) => {
    const requestHeaders = {
      ...details.requestHeaders,
      DNT: '1',
      'Sec-GPC': '1'
    };

    if (
  settingsStore.get('fingerprintProtection') &&
  !USE_FINGERPRINT_GUARD_V2
) {
  requestHeaders['User-Agent'] =
    fingerprintProtection.getGenericUserAgent();

  requestHeaders['Accept-Language'] =
    'en-US,en;q=0.9';
}

    delete requestHeaders.Referer;
    delete requestHeaders.referer;
    delete requestHeaders['X-Client-Data'];

    callback({ requestHeaders });
  });
}

function configureBrowserSession(targetSession) {
  if (configuredSessions.has(targetSession)) {
    return;
  }

  configuredSessions.add(targetSession);
  configurePermissions(targetSession);
  configureHeaders(targetSession);

  if (filterEngine) {
    filterEngine.attach(targetSession);
  }

  if (torService) {
    torService.applyToSession(targetSession).catch((error) => {
      console.warn('Could not apply Tor settings to session:', error.message);
    });
  }
}

async function applyTorToConfiguredSessions() {
  for (const configuredSession of configuredSessions) {
    await torService.applyToSession(configuredSession);
  }
}

function hardenWebContents(contents) {
  contents.setWindowOpenHandler(({ url }) => {
    debugPhishing('[phishing:main] window-open intercepted', {
      url: redactUrlForLog(url),
      action: isSafeHttpUrl(url) ? 'open-external' : 'deny',
      reason: 'popup_or_new_window'
    });

    if (isSafeHttpUrl(url)) {
      shell.openExternal(url);
    }

    return { action: 'deny' };
  });

  contents.on('will-navigate', (event, url) => {
    const allowed = isSafeHttpUrl(url) || isInternalUrl(url) || url.startsWith('file://');
    debugPhishing('[phishing:main] top-level will-navigate hardening', {
      url: redactUrlForLog(url),
      action: allowed ? 'allow' : 'prevent',
      reason: allowed ? 'safe_or_internal_url' : 'unsafe_protocol'
    });

    if (!isSafeHttpUrl(url) && !isInternalUrl(url) && !url.startsWith('file://')) {
      event.preventDefault();
    }
  });
}

function registerInternalPages() {
  protocol.handle('privabrowse', (request) => {
    const parsed = new URL(request.url);
const rendererDir = path.join(__dirname, 'renderer');
const phishingWarningDir = path.join(
  __dirname,
  'features',
  'phishing',
  'ui'
);
    if (parsed.hostname === 'welcome') {
      return net.fetch(`file://${path.join(rendererDir, 'welcome.html')}`);    }

    if (parsed.hostname === 'phishing-warning') {
      const assetMap = new Map([
        ['/', 'phishingWarning.html'],
        ['/index.html', 'phishingWarning.html'],
        ['/phishingWarning.css', 'phishingWarning.css'],
        ['/phishingWarning.js', 'phishingWarning.js']
      ]);
      const assetName = assetMap.get(parsed.pathname);

      if (assetName) {
        return net.fetch(`file://${path.join(phishingWarningDir, assetName)}`);      }
    }

    if (parsed.hostname === 'demo-phishing-warning') {
      return new Response('Demo phishing warning route is handled by the browser UI.', { status: 404 });
    }

    return new Response('Not found', { status: 404 });
  });
}

function registerWebContentsHardening() {
  app.on('web-contents-created', (event, contents) => {
    hardenWebContents(contents);
    configureBrowserSession(contents.session);

    contents.on('will-attach-webview', (attachEvent, webPreferences, params) => {
      const legacyPreload = path.join(
  __dirname,
  'browserPreload.js'
);

const fingerprintGuardV2Preload = path.join(
  __dirname,
  'browserPreloadV2.js'
);

webPreferences.nodeIntegration = false;
webPreferences.contextIsolation = true;
webPreferences.sandbox = true;
webPreferences.webSecurity = true;
webPreferences.allowRunningInsecureContent = false;
webPreferences.spellcheck = false;

if (USE_FINGERPRINT_GUARD_V2) {
  webPreferences.preload = fingerprintGuardV2Preload;

  webPreferences.additionalArguments =
    fingerprintGuard.getPreloadArguments();
} else {
  webPreferences.preload = legacyPreload;
}

      params.allowpopups = 'false';

      if (!isSafeHttpUrl(params.src) && !isInternalUrl(params.src)) {
        attachEvent.preventDefault();
      }
    });
  });
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1360,
    height: 900,
    minWidth: 980,
    minHeight: 680,
    backgroundColor: '#101418',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      spellcheck: false,
      webviewTag: true
    }
  });

  mainWindow.loadFile(path.join(__dirname, 'renderer', 'index.html'));
  hardenWebContents(mainWindow.webContents);
}

function registerIpc() {
  ipcMain.handle('browser:normalize-url', (event, input) => normalizeAddressInput(input));

  ipcMain.handle('privacy:get-state', () => getPublicState());

  ipcMain.handle('privacy:update-setting', async (event, key, value) => {
    if (!ALLOWED_SETTING_KEYS.has(key)) {
      throw new Error('Unsupported setting key');
    }

    settingsStore.set(key, Boolean(value));

    if (key === 'torMode') {
      await torService.apply(Boolean(value));
      await applyTorToConfiguredSessions();
    }

    if (key === 'trackerBlocking') {
      filterEngine.setEnabled(Boolean(value));
    }

    if (key === 'fingerprintProtection') {
  const enabled = Boolean(value);

  if (USE_FINGERPRINT_GUARD_V2) {
    fingerprintGuard.setEnabled(enabled);
    fingerprintProtection.setEnabled(false);
  } else {
    fingerprintProtection.setEnabled(enabled);
    fingerprintGuard.setEnabled(false);
  }
}

    if (key === 'phishingProtection') {
      phishingService.setEnabled(Boolean(value));
    }

    emitState();
    return getPublicState();
  });

  ipcMain.handle('privacy:add-allowlist-host', (event, host) => {
    if (typeof host !== 'string' || host.length > 255) {
      throw new Error('Invalid allowlist host');
    }

    const updated = filterEngine.addAllowlistHost(host);
    settingsStore.set('allowlist', updated);
    emitState();
    return getPublicState();
  });

  ipcMain.handle('privacy:remove-allowlist-host', (event, host) => {
    if (typeof host !== 'string' || host.length > 255) {
      throw new Error('Invalid allowlist host');
    }

    const updated = filterEngine.removeAllowlistHost(host);
    settingsStore.set('allowlist', updated);
    emitState();
    return getPublicState();
  });

  ipcMain.handle('privacy:pause-site', (event, url) => {
    if (typeof url !== 'string' || url.length > 2048) {
      throw new Error('Invalid site URL');
    }

    const updated = filterEngine.pauseSite(url);
    settingsStore.set('disabledSites', updated);
    emitState();
    return getPublicState();
  });

  ipcMain.handle('privacy:resume-site', (event, url) => {
    if (typeof url !== 'string' || url.length > 2048) {
      throw new Error('Invalid site URL');
    }

    const updated = filterEngine.resumeSite(url);
    settingsStore.set('disabledSites', updated);
    emitState();
    return getPublicState();
  });

  ipcMain.handle('privacy:refresh-filters', async () => {
    await filterEngine.refreshLists();
    emitState();
    return getPublicState();
  });

  ipcMain.handle('privacy:test-tracker-blocking', async () => {
    const decision = filterEngine.debugDecisionForTest({
      pageUrl: 'https://www.wikipedia.org/',
      url: 'https://stats.g.doubleclick.net/r/collect?v=1',
      resourceType: 'image'
    });

    return {
      passed: Boolean(decision.block),
      decision
    };
  });

  ipcMain.handle('privacy:test-tor', async () => {
    return torService.checkAvailability();
  });

  ipcMain.handle('privacy:retry-tor', async () => {
    await torService.apply(settingsStore.get('torMode'));
    await applyTorToConfiguredSessions();
    emitState();
    return getPublicState();
  });

  ipcMain.handle('privacy:verify-tor-routing', async () => {
    return torService.verifyRouting();
  });

  ipcMain.handle('privacy:clear-data', async () => {
    await getBrowserSession().clearStorageData();
    await getBrowserSession().clearCache();
    filterEngine.resetStats();
    emitState();
    return getPublicState();
  });

  ipcMain.handle('privacy:get-fingerprint-config', () => {
  if (USE_FINGERPRINT_GUARD_V2) {
    return {
      enabled: false,
      genericUserAgent: null
    };
  }

  return {
    enabled: settingsStore.get('fingerprintProtection'),
    genericUserAgent: fingerprintProtection.getGenericUserAgent()
  };
});

  ipcMain.handle('browser:open-external', async (event, url) => {
    if (!isSafeHttpUrl(url)) {
      return false;
    }

    await shell.openExternal(url);
    return true;
  });

  ipcMain.handle('phishing:check-url', async (event, url) => {
    if (typeof url !== 'string' || url.length > 2048) {
      throw new Error('Invalid URL');
    }

    const normalized = normalizeAddressInput(url);
    debugPhishing('[phishing:ipc] request', {
      originalUrl: redactUrlForLog(url),
      normalizedUrl: redactUrlForLog(normalized)
    });
    const result = await phishingService.checkUrl(normalized);
    debugPhishing('[phishing:ipc] result', {
      originalUrl: redactUrlForLog(result.original_url || url),
      checkedUrl: redactUrlForLog(result.url || normalized),
      loadUrl: redactUrlForLog(result.load_url || result.url || normalized),
      decision: result.finalDecision,
      stage1Decision: result.stage1Decision,
      stage2Verdict: result.stage2Verdict,
      prediction: result.prediction,
      probability: result.phishingProbability,
      riskScore: result.risk_score,
      modelVersion: result.modelVersion || result.model_used,
      modelAlgorithm: result.modelAlgorithm,
      modelDisplayName: result.modelDisplayName,
      warningPageCreated: Boolean(result.warningPageUrl),
      unavailable: Boolean(result.unavailable),
      detectorError: Boolean(result.detectorError)
    });
    return result;
  });

  ipcMain.handle('phishing:demo-warning', () => {
    return phishingService.createDemoWarningPageUrl();
  });

  ipcMain.handle('phishing:get-warning-page-state', (event, token) => {
    if (typeof token !== 'string' || token.length > 255) {
      throw new Error('Invalid warning token');
    }

    return phishingService.getWarningPageState(token);
  });

  ipcMain.handle('phishing:proceed-warning', (event, token) => {
    if (typeof token !== 'string' || token.length > 255) {
      throw new Error('Invalid warning token');
    }

    return phishingService.proceedWarning(token);
  });

  ipcMain.handle('phishing:warning-go-back', (event) => {
    if (event.sender.canGoBack()) {
      event.sender.goBack();
      return true;
    }

    event.sender.loadURL('privabrowse://welcome/');
    return true;
  });
}

app.whenReady().then(async () => {
  settingsStore = createSettingsStore(app.getPath('userData'));
  filterEngine = createFilterEngine({
    cacheDir: path.join(app.getPath('userData'), 'filter-cache'),
    projectRoot: path.resolve(__dirname, '..'),
    initialAllowlist: settingsStore.get('allowlist'),
    initialDisabledSites: settingsStore.get('disabledSites'),
    enabled: settingsStore.get('trackerBlocking'),
    onBlocked: (blocked) => {
      emitState();
    }
  });
  torService = createTorService(getBrowserSession(), settingsStore);
  fingerprintProtection = createFingerprintProtection(settingsStore);
  fingerprintGuard = createFingerprintGuard();
  phishingService = createPhishingService({
    projectRoot: path.resolve(__dirname, '..'),
    enabled: settingsStore.get('phishingProtection')
  });

  registerWebContentsHardening();
  registerInternalPages();
  registerIpc();

  await filterEngine.initialize();
  await torService.apply(settingsStore.get('torMode'));
  configureBrowserSession(getBrowserSession());
  fingerprintProtection.setEnabled(settingsStore.get('fingerprintProtection'));
  fingerprintGuard.setEnabled(
  USE_FINGERPRINT_GUARD_V2 &&
  settingsStore.get('fingerprintProtection')
);

  createWindow();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createWindow();
    }
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});
