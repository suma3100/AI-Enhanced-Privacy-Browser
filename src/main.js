const path = require('path');
const fs = require('fs');
const { app, BrowserWindow, ipcMain, net, protocol, safeStorage, shell, session } = require('electron');

const {
  createFilterEngine
} = require('./features/tracker-blocking/filterEngine');
const {
  createTorService
} = require('./features/ip-anonymity/torService');
const {
  createIpPrivacyManager,
  IP_PRIVACY_MODES
} = require('./features/ip-anonymity/ipPrivacyManager');

const {
  createSocks5RelayService
} = require('./features/ip-anonymity/proxy/socks5RelayService');

const {
  createRelayCredentialStore
} = require('./features/ip-anonymity/proxy/relayCredentialStore');

const {
  resolveRelayStartupConfig
} = require('./features/ip-anonymity/proxy/relayStartupConfig');
const {
  createIpCheckService
} = require('./features/ip-anonymity/checks/ipCheckService');
const {
  createTorRuntimeManager
} = require('./features/ip-anonymity/tor/torRuntimeManager');
const {
  createSettingsStore
} = require('./core/settings/settingsStore');
const {
  createFingerprintGuard
} = require('./features/fingerprinting/guard/fingerprintGuard');
const {
  createFingerprintFramePreloadSource
} = require('./features/fingerprinting/guard/runtimeConfig');
const {
  createCdpCanvasGuardScript
} = require('./features/fingerprinting/guard/cdpCanvasGuard');
const { createPhishingService } = require('./features/phishing/phishingService')
const { isInternalUrl, isSafeHttpUrl, normalizeAddressInput } = require('./utils/urlUtils');
const {
  createSecurityAuditRuntime
} = require('./features/security-audit/runtimeAuditRecorder');
const {
  createLocalHardhatAuditRuntime
} = require('./features/security-audit/localHardhatAuditRuntime');
const {
  createAccountService
} = require('./features/account/accountService');
const {
  createBrowserDataService
} = require('./features/browser-data/browserDataService');
const {
  createPasswordVaultService
} = require('./features/password-vault/passwordVaultService');

let mainWindow;
let settingsStore;
let filterEngine;
let torService;
let relayService;
let relayCredentialStore;
let ipPrivacyManager;
let ipCheckService;
let torRuntimeManager;
let fingerprintGuard;
let phishingService;
let securityAuditRuntime;
let auditBlockchainRuntime;
let accountService;
let browserDataService;
let passwordVaultService;
const configuredSessions = new Set();
const fingerprintFramePreloads = new WeakMap();
const fingerprintDocumentStartScripts = new WeakMap();
let fingerprintFramePreloadPath = null;
const ALLOWED_SETTING_KEYS = new Set([
  'trackerBlocking',
  'torMode',
  'ipPrivacyMode',
  'fingerprintProtection',
  'phishingProtection'
]);
const DEBUG_URL_LIMIT = 220;
const ANONYMOUS_PARTITION = 'securesphere-anonymous';
const ANONYMOUS_STATUS_URL = 'privabrowse://anonymous-status/';
const SETTINGS_URL = 'privabrowse://settings/';
const INTERNAL_DATA_HOSTS = new Set([
  'account',
  'history',
  'downloads',
  'bookmarks',
  'passwords',
  'clear-data',
  'settings',
  'help',
  'about'
]);
const normalConfiguredSessions = new Set();
const internalPageProtocolSessions = new WeakSet();
let anonymousSession = null;
let anonymousTabCount = 0;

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

function recordSecurityAuditSafely(label, task) {
  if (!securityAuditRuntime) {
    return Promise.resolve(null);
  }

  return Promise.resolve()
    .then(task)
    .catch((error) => {
      console.warn(`[security-audit] ${label} failed:`, error.message);
      return null;
    });
}

function recordSecurityAuditLater(label, task) {
  recordSecurityAuditSafely(label, task);
}

function setHiddenAuditProperty(target, key, value) {
  if (!target || typeof target !== 'object') {
    return;
  }

  Object.defineProperty(target, key, {
    value,
    writable: true,
    configurable: true,
    enumerable: false
  });
}

function warningLevelFromResult(result) {
  const decision = String(result?.finalDecision || result?.decision || '').toLowerCase();
  return decision === 'warn' || decision === 'block' ? decision : '';
}

async function auditPhishingDecision(result) {
  const warningLevel = warningLevelFromResult(result);
  if (!warningLevel) {
    return null;
  }

  const auditResult = await recordSecurityAuditSafely(
    'PHISHING_DECISION',
    () => securityAuditRuntime.recordPhishingDecision(result)
  );

  if (auditResult?.eventRecorded) {
    setHiddenAuditProperty(
      result,
      'securityAuditDecisionEventId',
      auditResult.eventId
    );
  }

  return auditResult;
}

function decisionEventIdFromWarningState(state) {
  return state?.result?.securityAuditDecisionEventId || '';
}

const AUDIT_EVENT_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SECURITY_AUDIT_URL = 'privabrowse://security-audit/';

function isTrustedSecurityAuditUrl(value) {
  try {
    const parsed = new URL(String(value || ''));
    return parsed.protocol === 'privabrowse:' &&
      parsed.hostname === 'security-audit' &&
      (parsed.pathname === '/' || parsed.pathname === '/index.html');
  } catch {
    return false;
  }
}

function requireTrustedSecurityAuditSender(event) {
  const frameUrl = event?.senderFrame?.url || '';
  if (!isTrustedSecurityAuditUrl(frameUrl)) {
    console.warn('[security-audit] Rejected IPC caller:', frameUrl || 'unknown');
    throw new Error('Security Audit IPC is restricted to the internal audit page');
  }
}

function internalHostFromUrl(value) {
  try {
    const parsed = new URL(String(value || ''));
    if (parsed.protocol === 'privabrowse:') {
      return parsed.hostname;
    }
  } catch {
    return '';
  }
  return '';
}

function requireTrustedInternalSender(event, allowedHosts) {
  const frameUrl = event?.senderFrame?.url || '';
  const host = internalHostFromUrl(frameUrl);
  if (!allowedHosts.includes(host)) {
    console.warn('[internal-page] Rejected IPC caller:', frameUrl || 'unknown');
    throw new Error('This SecureSphere API is restricted to its internal page');
  }
}

function isNormalWebUrl(value) {
  try {
    const parsed = new URL(String(value || ''));
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function requireSignedInAccount() {
  const user = accountService?.getCurrentUser?.();
  if (!user) {
    throw new Error('Sign in to your SecureSphere account before using the password vault');
  }
  return user;
}

function escapeHtml(value) {
  return String(value || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

app.commandLine.appendSwitch('disable-background-networking');
app.commandLine.appendSwitch('disable-sync');
app.commandLine.appendSwitch('disable-component-update');
app.commandLine.appendSwitch('disable-hyperlink-auditing');
app.commandLine.appendSwitch('no-pings');
app.commandLine.appendSwitch('enable-pinch');
app.commandLine.appendSwitch('force-webrtc-ip-handling-policy', 'disable_non_proxied_udp');
app.commandLine.appendSwitch(
  'disable-features',
  [
    'InterestFeedContentSuggestions',
    'AutofillServerCommunication',
    'OptimizationHints',
    'WebGPU',
    'WebGPUService',
    'BatteryStatus',
    'NetworkInformation'
  ].join(',')
);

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

function getAnonymousSession() {
  if (!anonymousSession) {
    anonymousSession = session.fromPartition(ANONYMOUS_PARTITION, {
      cache: false
    });
  }

  return anonymousSession;
}

function isAnonymousSession(targetSession) {
  return targetSession === anonymousSession;
}

function getPublicState() {
  const torStatus = torService
    ? torService.getStatus()
    : {
        enabled: false,
        connected: false,
        message: 'Tor initializing'
      };

  return {
    settings: settingsStore.getAll(),
    tracker: filterEngine.getStats(),

    ipPrivacy: ipPrivacyManager
      ? ipPrivacyManager.getStatus()
      : {
          mode: IP_PRIVACY_MODES.DIRECT,
          active: false,
          backend: 'direct',
          message: 'IP Privacy initializing'
        },

    // Legacy Tor status retained for current UI compatibility.
    tor: torStatus,
    anonymous: {
      partition: ANONYMOUS_PARTITION,
      statusUrl: ANONYMOUS_STATUS_URL,
      openTabs: anonymousTabCount,
      ready: Boolean(torStatus.connected),
      state: torStatus.state || 'STOPPED',
      source: torStatus.source || 'unavailable',
      sourceLabel: torStatus.sourceLabel || 'Tor unavailable',
      host: torStatus.host || '',
      port: torStatus.port || null,
      proxyUrl: torStatus.proxyUrl || '',
      lastEnsureMs: torStatus.lastEnsureMs || 0,
      startupMs: torStatus.startupMs || 0,
      bootstrapProgress: torStatus.runtime?.bootstrapProgress || 0,
      bootstrapMessage: torStatus.runtime?.bootstrapMessage || '',
      message: anonymousTabCount > 0
        ? torStatus.message
        : 'Strong Anonymity available through New Anonymous Tab.'
    },

    fingerprinting: fingerprintGuard.getStatus(),
    phishing: phishingService.getStatus()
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

    if (settingsStore.get('fingerprintProtection')) {
      const profile = fingerprintGuard.getProfile();

      requestHeaders['User-Agent'] = profile.userAgent;
      requestHeaders['Accept-Language'] = profile.acceptLanguage;
      requestHeaders['Sec-CH-UA'] = profile.clientHints.brands
        .map((brand) => `"${brand.brand}";v="${brand.version}"`)
        .join(', ');
      requestHeaders['Sec-CH-UA-Mobile'] = '?0';
      requestHeaders['Sec-CH-UA-Platform'] =
        `"${profile.clientHints.platform}"`;
    }

    delete requestHeaders.Referer;
    delete requestHeaders.referer;
    delete requestHeaders['X-Client-Data'];

    callback({ requestHeaders });
  });
}

function configureDownloads(targetSession, options = {}) {
  if (!targetSession || targetSession.__secureSphereDownloadsConfigured) {
    return;
  }

  Object.defineProperty(targetSession, '__secureSphereDownloadsConfigured', {
    value: true
  });

  targetSession.on('will-download', (event, item) => {
    const anonymous = Boolean(options.anonymous);
    if (anonymous || !browserDataService) {
      return;
    }

    const filename = item.getFilename() || 'download';
    const savePath = path.join(app.getPath('downloads'), filename);
    item.setSavePath(savePath);

    const id = browserDataService.createDownload({
      filename,
      sourceUrl: item.getURL(),
      downloadPath: savePath,
      state: 'progressing',
      receivedBytes: item.getReceivedBytes(),
      totalBytes: item.getTotalBytes()
    });

    item.on('updated', () => {
      browserDataService.updateDownload(id, {
        state: item.isPaused() ? 'paused' : 'progressing',
        receivedBytes: item.getReceivedBytes(),
        totalBytes: item.getTotalBytes()
      });
    });

    item.once('done', (doneEvent, state) => {
      browserDataService.updateDownload(id, {
        state,
        receivedBytes: item.getReceivedBytes(),
        totalBytes: item.getTotalBytes(),
        completedAtUtc: new Date().toISOString(),
        error: state === 'completed' ? null : state
      });
    });
  });
}

function configureBrowserSession(targetSession, options = {}) {
  if (configuredSessions.has(targetSession)) {
    return;
  }

  const anonymous = Boolean(options.anonymous);
  configuredSessions.add(targetSession);
  configurePermissions(targetSession);
  configureHeaders(targetSession);
  configureDownloads(targetSession, { anonymous });

  if (filterEngine) {
    filterEngine.attach(targetSession);
  }

  if (!anonymous) {
    normalConfiguredSessions.add(targetSession);
  }

  if (ipPrivacyManager && !anonymous) {
    ipPrivacyManager.applyToSession(targetSession).catch((error) => {
      console.warn(
        'Could not apply IP privacy settings to session:',
        error.message
      );
    });
  }

  if (torService && anonymous) {
    torService.applyToSession(targetSession).catch((error) => {
      console.warn(
        'Could not apply anonymous Tor settings to session:',
        error.message
      );
    });
  }

  syncFingerprintFramePreload(targetSession);
}

function syncFingerprintFramePreload(targetSession) {
  if (
    !targetSession ||
    typeof targetSession.registerPreloadScript !== 'function'
  ) {
    return;
  }

  const existingId = fingerprintFramePreloads.get(targetSession);
  const shouldEnable =
    Boolean(settingsStore?.get('fingerprintProtection')) &&
    Boolean(fingerprintGuard?.isEnabled());

  if (shouldEnable && !existingId) {
    const filePath = ensureFingerprintFramePreloadFile();
    const id = targetSession.registerPreloadScript({
      type: 'frame',
      id: 'securesphere-fingerprint-guard-v2-frame',
      filePath
    });

    fingerprintFramePreloads.set(targetSession, id);
    return;
  }

  if (!shouldEnable && existingId) {
    targetSession.unregisterPreloadScript(existingId);
    fingerprintFramePreloads.delete(targetSession);
  }
}

function ensureFingerprintFramePreloadFile() {
  if (fingerprintFramePreloadPath) {
    return fingerprintFramePreloadPath;
  }

  const source = fs.readFileSync(
    path.join(__dirname, 'browserPreloadV2.js'),
    'utf8'
  );
  const framePreloadSource = createFingerprintFramePreloadSource(
    fingerprintGuard.getProfile(),
    source
  );
  const directory = path.join(
    app.getPath('userData'),
    'fingerprint-guard-v2'
  );

  fs.mkdirSync(directory, { recursive: true });
  fingerprintFramePreloadPath = path.join(
    directory,
    'frame-preload.generated.js'
  );
  fs.writeFileSync(fingerprintFramePreloadPath, framePreloadSource, 'utf8');

  return fingerprintFramePreloadPath;
}

function deleteFingerprintFramePreloadFile() {
  if (!fingerprintFramePreloadPath) {
    return;
  }

  try {
    fs.unlinkSync(fingerprintFramePreloadPath);
  } catch {
    // Best-effort cleanup; the file is overwritten with a fresh session
    // profile on the next SecureSphere start.
  }

  fingerprintFramePreloadPath = null;
}

function syncFingerprintFramePreloads() {
  for (const configuredSession of configuredSessions) {
    syncFingerprintFramePreload(configuredSession);
  }

  const hasRegisteredPreload = [...configuredSessions].some((configuredSession) =>
    fingerprintFramePreloads.has(configuredSession)
  );

  if (!hasRegisteredPreload) {
    deleteFingerprintFramePreloadFile();
  }
}

async function installFingerprintDocumentStartGuard(contents) {
  if (
    !contents ||
    contents.isDestroyed() ||
    !settingsStore?.get('fingerprintProtection') ||
    !fingerprintGuard?.isEnabled()
  ) {
    return;
  }

  if (fingerprintDocumentStartScripts.has(contents)) {
    return;
  }

  fingerprintDocumentStartScripts.set(contents, 'pending');

  try {
    const source = createCdpCanvasGuardScript(fingerprintGuard.getProfile());
    const fontProfile = fingerprintGuard.getProfile().fonts || {};

    async function applyLocalFontPolicy(targetSessionId) {
      if (fontProfile.localFontsEnabled !== false) {
        return;
      }

      try {
        await contents.debugger.sendCommand(
          'DOM.enable',
          {},
          targetSessionId
        );
        await contents.debugger.sendCommand(
          'CSS.enable',
          {},
          targetSessionId
        );
        await contents.debugger.sendCommand(
          'CSS.setLocalFontsEnabled',
          { enabled: false },
          targetSessionId
        );
      } catch (error) {
        console.warn(
          'Could not apply Fingerprint Guard local-font CDP policy:',
          error.message
        );
      }
    }

    if (!contents.debugger.isAttached()) {
      contents.debugger.attach('1.3');
    }

    contents.debugger.on('message', (event, method, params, sessionId) => {
      if (method !== 'Target.attachedToTarget' || !params?.sessionId) {
        return;
      }

      const targetSessionId = params.sessionId || sessionId;

      Promise.all([
        applyLocalFontPolicy(targetSessionId),
        contents.debugger.sendCommand('Page.enable', {}, targetSessionId)
          .then(() => contents.debugger.sendCommand(
            'Page.addScriptToEvaluateOnNewDocument',
            { source },
            targetSessionId
          ))
      ])
        .catch((error) => {
          console.warn(
            'Could not install Fingerprint Guard document-start script in child target:',
            error.message
          );
        })
        .finally(() => {
          contents.debugger
            .sendCommand('Runtime.runIfWaitingForDebugger', {}, targetSessionId)
            .catch(() => {});
        });
    });

    await contents.debugger.sendCommand('Target.setAutoAttach', {
      autoAttach: true,
      waitForDebuggerOnStart: true,
      flatten: true
    });
    await applyLocalFontPolicy();
    await contents.debugger.sendCommand('Page.enable');
    const result = await contents.debugger.sendCommand(
      'Page.addScriptToEvaluateOnNewDocument',
      { source }
    );

    fingerprintDocumentStartScripts.set(contents, result.identifier);

    contents.once('destroyed', () => {
      fingerprintDocumentStartScripts.delete(contents);
    });
  } catch (error) {
    fingerprintDocumentStartScripts.delete(contents);
    console.warn(
      'Could not install Fingerprint Guard document-start Canvas script:',
      error.message
    );
  }
}

async function applyIpPrivacyToConfiguredSessions() {
  for (const configuredSession of normalConfiguredSessions) {
    await ipPrivacyManager.applyToSession(configuredSession);
  }
}

async function clearAnonymousSessionData() {
  const targetSession = getAnonymousSession();

  await targetSession.clearStorageData();
  await targetSession.clearCache();
}

async function ensureAnonymousRouting() {
  const startedAt = Date.now();
  const result = typeof torService.ensure === 'function'
    ? await torService.ensure()
    : await torService.apply(true);

  if (!result.connected) {
    await torService.applyToSession(getAnonymousSession());
    console.log(`[anonymous] routing unavailable after ${Date.now() - startedAt} ms`);

    return {
      ready: false,
      status: result,
      message:
        result.message ||
        'Strong Anonymity unavailable. Anonymous navigation is blocked.'
    };
  }

  await torService.applyToSession(getAnonymousSession());
  console.log(`[anonymous] routing ready after ${Date.now() - startedAt} ms`);

  return {
    ready: true,
    status: result,
    message: result.message
  };
}

function createAnonymousStatusPage() {
  const anonymousState = getPublicState().anonymous;
  const ready = Boolean(anonymousState.ready);
  const failed = anonymousState.state === 'FAILED';
  const title = ready
    ? 'Strong Anonymity Ready'
    : failed
      ? 'Strong Anonymity unavailable'
      : 'Anonymous Tab';
  const message = ready
    ? 'Tor routing is active.'
    : failed
      ? 'Anonymous external navigation remains blocked.'
      : 'Preparing Strong Anonymity...';
  const detail = ready
    ? `Source: ${anonymousState.sourceLabel}`
    : failed
      ? 'SecureSphere did not switch this anonymous tab to Direct.'
      : anonymousState.bootstrapProgress
        ? `Bootstrapping: ${anonymousState.bootstrapProgress}%`
        : 'SecureSphere is establishing its Tor connection.';
  const endpoint = ready && anonymousState.host && anonymousState.port
    ? `SOCKS5 endpoint: ${anonymousState.host}:${anonymousState.port}`
    : '';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Strong Anonymity</title>
  <style>
    :root {
      color-scheme: dark;
      font-family: Inter, Segoe UI, system-ui, sans-serif;
      background: #111719;
      color: #eef5f2;
    }
    body {
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      background:
        linear-gradient(135deg, rgba(43, 98, 87, 0.28), transparent 42%),
        #111719;
    }
    main {
      width: min(620px, calc(100vw - 48px));
      border: 1px solid rgba(164, 220, 204, 0.22);
      border-radius: 8px;
      padding: 32px;
      background: rgba(17, 23, 25, 0.88);
      box-shadow: 0 22px 70px rgba(0, 0, 0, 0.28);
    }
    h1 {
      margin: 0 0 12px;
      font-size: 28px;
      font-weight: 720;
      letter-spacing: 0;
    }
    p {
      margin: 0 0 16px;
      line-height: 1.6;
      color: #cfe0db;
    }
    .meta {
      color: #91aaa3;
      font-size: 13px;
    }
    nav {
      display: flex;
      gap: 12px;
      flex-wrap: wrap;
      margin-top: 24px;
    }
    a {
      color: #07110f;
      background: #9be7d3;
      border-radius: 6px;
      padding: 10px 14px;
      text-decoration: none;
      font-weight: 700;
    }
    a.secondary {
      color: #dcece7;
      background: rgba(255, 255, 255, 0.08);
      border: 1px solid rgba(255, 255, 255, 0.12);
    }
  </style>
</head>
<body>
  <main>
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(message)}</p>
    <p>${escapeHtml(detail)}</p>
    ${endpoint ? `<p>${escapeHtml(endpoint)}</p>` : ''}
    <p class="meta">State: ${escapeHtml(anonymousState.state)} - Source: ${escapeHtml(anonymousState.sourceLabel)}</p>
    <nav>
      <a href="privabrowse://anonymous-retry/">Retry Strong Anonymity</a>
      <a class="secondary" href="privabrowse://anonymous-close/">Close Tab</a>
    </nav>
  </main>
</body>
</html>`;
}

async function releaseAnonymousTab() {
  anonymousTabCount = Math.max(0, anonymousTabCount - 1);

  if (anonymousTabCount === 0) {
    await clearAnonymousSessionData();
    await torService.apply(false);
  }

  emitState();

  return getPublicState();
}

function hardenWebContents(contents) {
  installFingerprintDocumentStartGuard(contents);

contents.setWindowOpenHandler(({ url }) => {
  const requestedUrl = String(url || '').trim();
  const anonymous = isAnonymousSession(contents.session);
  const isBlobUrl = requestedUrl.startsWith('blob:');

  let isTrustedGoogleDriveDownload = false;

  try {
    const requested = new URL(requestedUrl);
    const source = new URL(contents.getURL());

    const sourcePath =
      source.pathname.replace(/\/+$/, '');

    const requestedPath =
      requested.pathname.replace(/\/+$/, '');

    const validDownloadPath =
      requestedPath === '/download' ||
      requestedPath === '/uc';

    const validDriveViewer =
      source.protocol === 'https:' &&
      source.hostname.toLowerCase() === 'drive.google.com' &&
      /^\/file\/d\/[A-Za-z0-9_-]{1,200}\/view$/.test(
        sourcePath
      );

    isTrustedGoogleDriveDownload =
      requested.protocol === 'https:' &&
      requested.hostname.toLowerCase() ===
        'drive.usercontent.google.com' &&
      validDownloadPath &&
      requested.searchParams.get('export') === 'download' &&
      validDriveViewer;
  } catch {
    isTrustedGoogleDriveDownload = false;
  }

  debugPhishing('[phishing:main] window-open intercepted', {
    url: redactUrlForLog(requestedUrl),
    action:
      isBlobUrl || isTrustedGoogleDriveDownload
        ? 'download'
        : isSafeHttpUrl(requestedUrl)
          ? 'open-managed-tab'
          : 'deny',
    reason: 'popup_or_new_window',
    anonymous
  });

  if (isBlobUrl) {
    try {
      contents.downloadURL(requestedUrl);
    } catch (error) {
      console.warn(
        '[downloads] Could not start blob download:',
        error.message
      );
    }

    return { action: 'deny' };
  }

  if (isTrustedGoogleDriveDownload) {
    try {
      contents.downloadURL(requestedUrl);
    } catch (error) {
      console.warn(
        '[downloads] Could not start Google Drive download:',
        error.message
      );
    }

    return { action: 'deny' };
  }

  if (isSafeHttpUrl(requestedUrl)) {
    broadcast('browser:open-managed-tab', {
      url: requestedUrl,
      anonymous
    });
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

function handlePrivabrowseRequest(request) {
  const parsed = new URL(request.url);
const rendererDir = path.join(__dirname, 'renderer');
const phishingWarningDir = path.join(
  __dirname,
  'features',
  'phishing',
  'ui'
);
const fingerprintTestDir = path.join(
  __dirname,
  'features',
  'fingerprinting',
  'self-test'
);
const securityAuditUiDir = path.join(
  __dirname,
  'features',
  'security-audit',
  'ui'
);
const internalPagesDir = path.join(
  __dirname,
  'features',
  'internal-pages'
);
  if (parsed.hostname === 'welcome') {
    return net.fetch(`file://${path.join(rendererDir, 'welcome.html')}`);    }

  if (INTERNAL_DATA_HOSTS.has(parsed.hostname)) {
    const pageMap = new Map([
      ['account', 'account.html'],
      ['history', 'history.html'],
      ['downloads', 'downloads.html'],
      ['bookmarks', 'bookmarks.html'],
      ['passwords', 'passwords.html'],
      ['clear-data', 'clear-data.html'],
      ['settings', 'settings.html'],
      ['help', 'help.html'],
      ['about', 'help.html']
    ]);
    const assetMap = new Map([
      ['/', pageMap.get(parsed.hostname)],
      ['/index.html', pageMap.get(parsed.hostname)],
      ['/internalPage.css', 'internalPage.css'],
      ['/internalPage.js', 'internalPage.js'],
      ['/localTimeFormatter.js', path.join('..', '..', 'utils', 'localTimeFormatter.js')]
    ]);
    const assetName = assetMap.get(parsed.pathname);

    if (assetName) {
      return net.fetch(`file://${path.join(internalPagesDir, assetName)}`);
    }
  }

  if (parsed.hostname === 'anonymous-status') {
    return new Response(createAnonymousStatusPage(), {
      status: 200,
      headers: {
        'content-type': 'text/html; charset=utf-8'
      }
    });
  }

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

  if (parsed.hostname === 'fingerprint-test') {
    const assetMap = new Map([
      ['/', 'fingerprintSelfTest.html'],
      ['/index.html', 'fingerprintSelfTest.html'],
      ['/fingerprintSelfTest.css', 'fingerprintSelfTest.css'],
      ['/fingerprintSelfTest.js', 'fingerprintSelfTest.js']
    ]);
    const assetName = assetMap.get(parsed.pathname);

    if (assetName) {
      return net.fetch(`file://${path.join(fingerprintTestDir, assetName)}`);
    }
  }

  if (parsed.hostname === 'security-audit') {
    const assetMap = new Map([
      ['/', 'securityAudit.html'],
      ['/index.html', 'securityAudit.html'],
      ['/securityAudit.css', 'securityAudit.css'],
      ['/securityAudit.js', 'securityAudit.js'],
      ['/localTimeFormatter.js', path.join('..', '..', '..', 'utils', 'localTimeFormatter.js')]
    ]);
    const assetName = assetMap.get(parsed.pathname);

    if (assetName) {
      return net.fetch(`file://${path.join(securityAuditUiDir, assetName)}`);
    }
  }

  if (parsed.hostname === 'demo-phishing-warning') {
    return new Response('Demo phishing warning route is handled by the browser UI.', { status: 404 });
  }

  return new Response('Not found', { status: 404 });
}

function registerInternalPagesForSession(targetSession) {
  if (!targetSession || internalPageProtocolSessions.has(targetSession)) {
    return;
  }

  targetSession.protocol.handle('privabrowse', handlePrivabrowseRequest);
  internalPageProtocolSessions.add(targetSession);
}

function registerInternalPages() {
  registerInternalPagesForSession(getBrowserSession());
  registerInternalPagesForSession(getAnonymousSession());
}

function registerWebContentsHardening() {
  app.on('web-contents-created', (event, contents) => {
    hardenWebContents(contents);
    configureBrowserSession(contents.session, {
      anonymous: isAnonymousSession(contents.session)
    });

    contents.on('will-attach-webview', (attachEvent, webPreferences, params) => {
const fingerprintGuardV2Preload = path.join(
  __dirname,
  'browserPreloadV2.js'
);
const securityAuditPreload = path.join(
  __dirname,
  'features',
  'security-audit',
  'ui',
  'securityAuditPreload.js'
);
const internalPagePreload = path.join(
  __dirname,
  'features',
  'internal-pages',
  'internalPagePreload.js'
);

webPreferences.nodeIntegration = false;
webPreferences.contextIsolation = true;
webPreferences.sandbox = true;
webPreferences.webSecurity = true;
webPreferences.allowRunningInsecureContent = false;
webPreferences.spellcheck = false;

if (isTrustedSecurityAuditUrl(params.src)) {
  webPreferences.preload = securityAuditPreload;
  webPreferences.additionalArguments = [];
} else if (INTERNAL_DATA_HOSTS.has(internalHostFromUrl(params.src))) {
  webPreferences.preload = internalPagePreload;
  webPreferences.additionalArguments = [];
} else if (settingsStore.get('fingerprintProtection')) {
  webPreferences.preload = fingerprintGuardV2Preload;

  webPreferences.additionalArguments =
    fingerprintGuard.getPreloadArguments();
} else {
  webPreferences.preload = fingerprintGuardV2Preload;
  webPreferences.additionalArguments = [];
}

      params.allowpopups = 'false';

      if (params.partition === ANONYMOUS_PARTITION) {
        configureBrowserSession(getAnonymousSession(), {
          anonymous: true
        });
      }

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

  ipcMain.handle('browser:new-window', () => {
    createWindow();
    return true;
  });

  ipcMain.handle('browser:exit', () => {
    app.quit();
    return true;
  });

  ipcMain.handle('privacy:get-state', () => getPublicState());

  ipcMain.handle('security-audit:list', async (event, limit = 20) => {
    requireTrustedSecurityAuditSender(event);

    const safeLimit = Number.isInteger(limit)
      ? Math.min(Math.max(limit, 1), 100)
      : 20;

    if (!securityAuditRuntime) {
      return [];
    }

    return securityAuditRuntime.listRecentEventsForUi(safeLimit);
  });

  ipcMain.handle('security-audit:verify', async (event, eventId) => {
    requireTrustedSecurityAuditSender(event);

    const normalizedEventId = String(eventId || '').toLowerCase();
    if (!AUDIT_EVENT_ID_PATTERN.test(normalizedEventId)) {
      return {
        ok: false,
        status: 'VERIFICATION_ERROR',
        eventId: normalizedEventId || null,
        message: 'Invalid audit event ID'
      };
    }

    if (!securityAuditRuntime) {
      return {
        ok: false,
        status: 'VERIFICATION_ERROR',
        eventId: normalizedEventId,
        message: 'Security audit runtime is not available'
      };
    }

    return securityAuditRuntime.verifyEventForUi(normalizedEventId);
  });

  ipcMain.handle('privacy:update-setting', async (event, key, value) => {
    if (!ALLOWED_SETTING_KEYS.has(key)) {
      throw new Error('Unsupported setting key');
    }

    const oldSettingValue = settingsStore.get(key);
    const oldPrivacyMode = ipPrivacyManager.getStatus().mode;

    if (key === 'ipPrivacyMode') {
      const result = await ipPrivacyManager.applyMode(value);
      await applyIpPrivacyToConfiguredSessions();
      emitState();
      recordSecurityAuditLater(
        'PRIVACY_MODE_CHANGED',
        () => securityAuditRuntime.recordPrivacyModeChanged({
          previousMode: oldPrivacyMode,
          newMode: result.mode || value
        })
      );
      return getPublicState();
    }

    settingsStore.set(key, Boolean(value));

    if (key === 'torMode') {
      settingsStore.set('torMode', false);
      await ipPrivacyManager.applyMode(
        Boolean(value)
          ? IP_PRIVACY_MODES.RELAY
          : IP_PRIVACY_MODES.DIRECT
      );
      await applyIpPrivacyToConfiguredSessions();
      recordSecurityAuditLater(
        'PRIVACY_MODE_CHANGED',
        () => securityAuditRuntime.recordPrivacyModeChanged({
          previousMode: oldPrivacyMode,
          newMode: ipPrivacyManager.getStatus().mode,
          reasonCode: 'legacy_tor_mode_setting'
        })
      );
    }

    if (key === 'trackerBlocking') {
      filterEngine.setEnabled(Boolean(value));
    }

    if (key === 'fingerprintProtection') {
      fingerprintGuard.setEnabled(Boolean(value));
      syncFingerprintFramePreloads();
    }

    if (key === 'phishingProtection') {
      phishingService.setEnabled(Boolean(value));
    }

    emitState();
    recordSecurityAuditLater(
      'SECURITY_SETTING_CHANGED',
      () => securityAuditRuntime.recordSecuritySettingChanged({
        settingKey: key,
        oldValue: oldSettingValue,
        newValue: settingsStore.get(key)
      })
    );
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

  ipcMain.handle('privacy:get-ip-privacy-state', async () => {
    return ipPrivacyManager.getStatus();
  });

  ipcMain.handle('privacy:set-ip-privacy-mode', async (event, mode) => {
    const oldPrivacyMode = ipPrivacyManager.getStatus().mode;
    const result = await ipPrivacyManager.applyMode(mode);

    await applyIpPrivacyToConfiguredSessions();
    emitState();
    recordSecurityAuditLater(
      'PRIVACY_MODE_CHANGED',
      () => securityAuditRuntime.recordPrivacyModeChanged({
        previousMode: oldPrivacyMode,
        newMode: result.mode || mode
      })
    );

    return {
      ...getPublicState(),
      ipPrivacyResult: result
    };
  });

  ipcMain.handle('privacy:verify-ip-privacy', async () => {
    return ipPrivacyManager.verifyRouting();
  });

  ipcMain.handle('privacy:retry-ip-privacy', async () => {
    await ipPrivacyManager.retry();
    await applyIpPrivacyToConfiguredSessions();

    emitState();

    return getPublicState();
  });

  ipcMain.handle('privacy:retry-tor', async () => {
    await ensureAnonymousRouting();

    emitState();

    return getPublicState();
  });

  ipcMain.handle('privacy:verify-tor-routing', async () => {
  const result = await torService.verifyRouting();
  const status = result.status || torService.getStatus();

  if (!result.active) {
    return {
      ok: false,
      mode: 'anonymous-tor',
      backend: 'tor',
      active: false,
      verified: false,
      proxyActive: false,
      publicIp: '',
      ipCheckEndpoint: '',
      latencyMs: status.lastEnsureMs || 0,
      errors: [result.message],
      message: result.message,
      status
    };
  }

  const startedAt = Date.now();
  const endpoint = 'https://api.ipify.org?format=json';

  try {
    const response = await getAnonymousSession().fetch(endpoint);

    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }

    const payload = await response.json();
    const publicIp = String(payload.ip || '').trim();

    if (!publicIp) {
      throw new Error('Tor IP verification response did not contain an IP address.');
    }

    return {
      ok: true,
      mode: 'anonymous-tor',
      backend: 'tor',
      active: true,
      verified: true,
      proxyActive: true,
      publicIp,
      ipCheckEndpoint: endpoint,
      latencyMs: Date.now() - startedAt,
      errors: [],
      message: result.message,
      status
    };
  } catch (error) {
    return {
      ok: false,
      mode: 'anonymous-tor',
      backend: 'tor',
      active: true,
      verified: false,
      proxyActive: true,
      publicIp: '',
      ipCheckEndpoint: endpoint,
      latencyMs: Date.now() - startedAt,
      errors: [error.message],
      message:
        'Tor routing is active, but the Tor exit IP verification request failed.',
      status
    };
  }
});

  ipcMain.handle('privacy:prepare-anonymous-tab', async () => {
    anonymousTabCount += 1;
    configureBrowserSession(getAnonymousSession(), {
      anonymous: true
    });

    const currentStatus = torService.getStatus();

    ensureAnonymousRouting()
      .catch((error) => {
        console.warn('[anonymous] Could not prepare routing:', error.message);
      })
      .finally(() => {
        emitState();
      });

    emitState();

    return {
      ready: Boolean(currentStatus.connected),
      status: currentStatus,
      message: currentStatus.connected
        ? currentStatus.message
        : 'Preparing Strong Anonymity...',
      partition: ANONYMOUS_PARTITION,
      statusUrl: ANONYMOUS_STATUS_URL,
      state: getPublicState()
    };
  });

  ipcMain.handle('privacy:release-anonymous-tab', async () => {
    return releaseAnonymousTab();
  });

  ipcMain.handle('privacy:ensure-anonymous-routing', async () => {
    return ensureAnonymousRouting();
  });

  ipcMain.handle('privacy:clear-data', async () => {
    await getBrowserSession().clearStorageData();
    await getBrowserSession().clearCache();
    filterEngine.resetStats();
    emitState();
    return getPublicState();
  });

  ipcMain.handle('privacy:get-fingerprint-config', () => {
    return {
      enabled: settingsStore.get('fingerprintProtection'),
      guard: fingerprintGuard.getStatus()
    };
});

  ipcMain.handle('browser:open-external', async (event, url) => {
    if (!isSafeHttpUrl(url)) {
      return false;
    }

    await shell.openExternal(url);
    return true;
  });

  ipcMain.handle('browser:get-about-info', (event) => {
    requireTrustedInternalSender(event, ['help', 'about']);
    return {
      version: app.getVersion(),
      modules: [
        'Phishing Detection V2',
        'Tracker Blocking',
        'Fingerprint Guard V2',
        'Standard Privacy / IP Privacy',
        'Anonymous Tab / Tor',
        'Blockchain Security Audit',
        'Local Account',
        'Encrypted Password Vault'
      ]
    };
  });

  ipcMain.handle('account:get-current-user', (event) => {
    requireTrustedInternalSender(event, ['account', 'settings']);
    return accountService.getCurrentUser();
  });

  ipcMain.handle('account:create', async (event, payload) => {
    requireTrustedInternalSender(event, ['account']);
    return accountService.createAccount(payload || {});
  });

  ipcMain.handle('account:sign-in', async (event, payload) => {
    requireTrustedInternalSender(event, ['account']);
    return accountService.signIn(payload || {});
  });

  ipcMain.handle('account:sign-out', (event) => {
    requireTrustedInternalSender(event, ['account', 'settings']);
    return accountService.signOut();
  });

  ipcMain.handle('account:update-profile', (event, payload) => {
    requireTrustedInternalSender(event, ['account', 'settings']);
    return accountService.updateProfile(payload || {});
  });

  ipcMain.handle('history:record', (event, payload) => {
    return browserDataService.addHistory(payload || {});
  });

  ipcMain.handle('omnibox:record-search-query', (event, payload) => {
    return browserDataService.recordSearchQuery(payload || {});
  });

  ipcMain.handle('omnibox:suggestions', (event, payload) => {
    return browserDataService.getOmniboxSuggestions(payload || {});
  });

  ipcMain.handle('browser:get-local-time-zone', () => {
    return Intl.DateTimeFormat().resolvedOptions().timeZone;
  });

  ipcMain.handle('browser:get-local-time-context', () => {
    return {
      timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
      offsetMinutes: -new Date().getTimezoneOffset()
    };
  });

  ipcMain.handle('history:list', (event, payload) => {
    requireTrustedInternalSender(event, ['history']);
    return browserDataService.listHistory(payload || {});
  });

  ipcMain.handle('history:delete', (event, id) => {
    requireTrustedInternalSender(event, ['history']);
    return browserDataService.deleteHistory(id);
  });

  ipcMain.handle('history:clear', (event) => {
    requireTrustedInternalSender(event, ['history', 'clear-data']);
    return browserDataService.clearHistory();
  });

  ipcMain.handle('downloads:list', (event) => {
    requireTrustedInternalSender(event, ['downloads']);
    return browserDataService.listDownloads();
  });

  ipcMain.handle('downloads:clear', (event) => {
    requireTrustedInternalSender(event, ['downloads', 'clear-data']);
    return browserDataService.clearDownloads();
  });

  ipcMain.handle('downloads:open-file', async (event, id) => {
    requireTrustedInternalSender(event, ['downloads']);
    const download = browserDataService.getDownload(id);
    if (!download?.downloadPath || download.state !== 'completed' || !fs.existsSync(download.downloadPath)) {
      throw new Error('Download not found');
    }
    return shell.openPath(download.downloadPath);
  });

  ipcMain.handle('downloads:show-in-folder', (event, id) => {
    requireTrustedInternalSender(event, ['downloads']);
    const download = browserDataService.getDownload(id);
    if (!download?.downloadPath || !fs.existsSync(download.downloadPath)) {
      throw new Error('Download not found');
    }
    shell.showItemInFolder(download.downloadPath);
    return true;
  });

  ipcMain.handle('bookmarks:list', (event, payload) => {
    requireTrustedInternalSender(event, ['bookmarks']);
    return browserDataService.listBookmarks(payload || {});
  });

  ipcMain.handle('bookmarks:add', (event, payload) => {
    requireTrustedInternalSender(event, ['bookmarks']);
    return browserDataService.addBookmark(payload || {});
  });

  ipcMain.handle('bookmarks:add-current', (event, payload) => {
    return browserDataService.addBookmark(payload || {});
  });

  ipcMain.handle('bookmarks:get-by-url', (event, url) => {
    return browserDataService.getBookmarkByUrl(url);
  });

  ipcMain.handle('bookmarks:update', (event, payload) => {
    requireTrustedInternalSender(event, ['bookmarks']);
    return browserDataService.updateBookmark(payload || {});
  });

  ipcMain.handle('bookmarks:delete', (event, id) => {
    requireTrustedInternalSender(event, ['bookmarks']);
    return browserDataService.deleteBookmark(id);
  });

  ipcMain.handle('passwords:encryption-available', (event) => {
    requireTrustedInternalSender(event, ['passwords']);
    return passwordVaultService.encryptionAvailable();
  });

  ipcMain.handle('passwords:list', (event, payload) => {
    requireTrustedInternalSender(event, ['passwords']);
    requireSignedInAccount();
    return passwordVaultService.listCredentials(payload || {});
  });

  ipcMain.handle('passwords:list-for-origin', (event, origin) => {
    requireTrustedInternalSender(event, ['passwords']);
    requireSignedInAccount();
    return passwordVaultService.listCredentialsForOrigin(origin);
  });

  ipcMain.handle('passwords:save', (event, payload) => {
    requireTrustedInternalSender(event, ['passwords']);
    requireSignedInAccount();
    return passwordVaultService.saveCredential(payload || {});
  });

  ipcMain.handle('passwords:delete', (event, id) => {
    requireTrustedInternalSender(event, ['passwords']);
    requireSignedInAccount();
    return passwordVaultService.deleteCredential(id);
  });

  ipcMain.handle('passwords:get-fill-secret', (event, payload) => {
    requireSignedInAccount();
    const targetUrl = payload?.targetUrl || '';
    return passwordVaultService.getCredentialSecret({
      id: payload?.id,
      targetUrl
    });
  });

  ipcMain.handle('settings:get-browser-preferences', (event) => {
    requireTrustedInternalSender(event, ['settings']);
    return {
      defaultZoomFactor: browserDataService.getPreference('defaultZoomFactor', 1)
    };
  });

  ipcMain.handle('settings:set-default-zoom', (event, factor) => {
    requireTrustedInternalSender(event, ['settings']);
    const allowed = [0.8, 0.9, 1, 1.1, 1.25, 1.5];
    const value = allowed.includes(Number(factor)) ? Number(factor) : 1;
    return browserDataService.setPreference('defaultZoomFactor', value);
  });

  ipcMain.handle('settings:get-default-zoom', () => {
    return browserDataService.getPreference('defaultZoomFactor', 1);
  });

  ipcMain.handle('browser-data:clear', async (event, options = {}) => {
    requireTrustedInternalSender(event, ['clear-data']);
    if (options.history) {
      browserDataService.clearHistory();
    }
    if (options.downloads) {
      browserDataService.clearDownloads();
    }
    if (options.cache) {
      await getBrowserSession().clearCache();
    }
    if (options.cookies) {
      await getBrowserSession().clearStorageData({
        storages: ['cookies', 'localstorage', 'indexdb', 'cachestorage', 'serviceworkers']
      });
    }
    if (options.passwords) {
      passwordVaultService.clearCredentials();
    }
    if (options.bookmarks) {
      browserDataService.clearBookmarks();
    }

    filterEngine.resetStats();
    emitState();
    return {
      ok: true,
      message: 'Selected browser data cleared. Security Audit and account data were not modified.'
    };
  });

ipcMain.handle(
  'phishing:check-url',
  async (event, url, context = {}) => {
        if (typeof url !== 'string' || url.length > 2048) {
          throw new Error('Invalid URL');
        }

    const normalized = normalizeAddressInput(url);
    debugPhishing('[phishing:ipc] request', {
      originalUrl: redactUrlForLog(url),
      normalizedUrl: redactUrlForLog(normalized)
    });
const result = await phishingService.checkUrl(
  normalized,
  {
    anonymous: Boolean(context?.anonymous)
  }
);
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
    await auditPhishingDecision(result);
    return result;
  });

  ipcMain.handle('phishing:demo-warning', () => {
    return phishingService.createDemoWarningPageUrl();
  });

  ipcMain.handle('phishing:get-warning-page-state', (event, token) => {
    if (typeof token !== 'string' || token.length > 255) {
      throw new Error('Invalid warning token');
    }

    const state = phishingService.getWarningPageState(token);
    const decisionEventId = decisionEventIdFromWarningState(state);
    const warningLevel = warningLevelFromResult(state?.result);

    if (
      state &&
      decisionEventId &&
      warningLevel &&
      !state.securityAuditWarningShownRecorded
    ) {
      setHiddenAuditProperty(state, 'securityAuditWarningShownRecorded', true);
      recordSecurityAuditLater(
        'PHISHING_WARNING_SHOWN',
        () => securityAuditRuntime.recordPhishingWarningShown({
          decisionEventId,
          warningLevel
        })
      );
    }

    return state;
  });

  ipcMain.handle('phishing:proceed-warning', (event, token) => {
    if (typeof token !== 'string' || token.length > 255) {
      throw new Error('Invalid warning token');
    }

    const state = phishingService.getWarningPageState(token);
    const decisionEventId = decisionEventIdFromWarningState(state);
    const proceedUrl = phishingService.proceedWarning(token);

    if (decisionEventId) {
      recordSecurityAuditLater(
        'PROCEED_ANYWAY',
        () => securityAuditRuntime.recordProceedAnyway({
          decisionEventId
        })
      );
    }

    return proceedUrl;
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

async function resolvePhishingVerificationRoute({
  anonymous = false
} = {}) {
  if (anonymous) {
    const ensured = await ensureAnonymousRouting();
    const torStatus =
      ensured?.status ||
      torService?.getStatus?.() ||
      {};

    const host = String(
      torStatus.host || ''
    ).trim();

    const port = Number(
      torStatus.port
    );

    if (
      !ensured?.ready ||
      !torStatus.connected ||
      !host ||
      !Number.isInteger(port) ||
      port < 1 ||
      port > 65535
    ) {
      return {
        mode: 'unavailable',
        reason:
          torStatus.message ||
          ensured?.message ||
          'Strong Anonymity is unavailable. Stage-2 verification was blocked to prevent a Direct request.'
      };
    }

    return {
      mode: 'socks5',
      host,
      port
    };
  }

  let privacyStatus =
    ipPrivacyManager?.getStatus?.() || {};

  if (privacyStatus.mode === IP_PRIVACY_MODES.DIRECT) {
    return {
      mode: 'direct'
    };
  }

  if (privacyStatus.mode === IP_PRIVACY_MODES.RELAY) {
    // Stage 1 has already classified this URL as suspicious.
    // At this point Stage 2 requires the same protected route
    // that the eventual page navigation will use.
    if (!privacyStatus.active) {
      try {
        await ipPrivacyManager.retry();
        await applyIpPrivacyToConfiguredSessions();

        privacyStatus =
          ipPrivacyManager.getStatus();
      } catch (error) {
        return {
          mode: 'unavailable',
          reason:
            `Standard Privacy could not prepare Stage-2 routing: ${error.message}`
        };
      }
    }

    const relayStatus =
      privacyStatus.relay ||
      relayService?.getStatus?.() ||
      {};

    const host = String(
      relayStatus.localHost || ''
    ).trim();

    const port = Number(
      relayStatus.localPort
    );

    if (
      !privacyStatus.active ||
      !relayStatus.connected ||
      !host ||
      !Number.isInteger(port) ||
      port < 1 ||
      port > 65535
    ) {
      return {
        mode: 'unavailable',
        reason:
          privacyStatus.message ||
          relayStatus.message ||
          'Standard Privacy is unavailable. Stage-2 verification was blocked to prevent a Direct request.'
      };
    }

    return {
      mode: 'socks5',
      host,
      port
    };
  }

  return {
    mode: 'unavailable',
    reason:
      'SecureSphere could not determine a safe Stage-2 verification route.'
  };
}

app.whenReady().then(async () => {
  settingsStore = createSettingsStore(app.getPath('userData'));
  accountService = createAccountService({
    databasePath: path.join(app.getPath('userData'), 'account', 'accounts.db'),
    safeStorage
  });
  browserDataService = createBrowserDataService({
    databasePath: path.join(app.getPath('userData'), 'browser-data', 'browser-data.db')
  });
  passwordVaultService = createPasswordVaultService({
    databasePath: path.join(app.getPath('userData'), 'password-vault', 'vault.db'),
    safeStorage
  });
  auditBlockchainRuntime = await createLocalHardhatAuditRuntime({
  projectRoot: path.resolve(__dirname, '..'),
  appIsPackaged: app.isPackaged,
  env: process.env,
  dataDirectory: path.join(
    app.getPath('userData'),
    'security-audit-chain'
  )
});

  if (!auditBlockchainRuntime.ok) {
    console.warn(
      '[security-audit] Blockchain audit runtime unavailable:',
      auditBlockchainRuntime.error
    );
  }

  securityAuditRuntime = createSecurityAuditRuntime({
    databasePath: path.join(app.getPath('userData'), 'security-audit', 'security-audit.db'),
    blockchainAdapter: auditBlockchainRuntime.adapter
  });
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
  torRuntimeManager = createTorRuntimeManager({
    appRoot: path.resolve(__dirname, '..'),
    dataDirectory: path.join(app.getPath('userData'), 'tor-runtime')
  });

  torService = createTorService(
    getAnonymousSession(),
    settingsStore,
    torRuntimeManager,
    {
      failClosedOnUnavailable: true
    }
  );

  relayCredentialStore = createRelayCredentialStore({
    userDataPath: app.getPath('userData'),
    safeStorage
  });

  const bundledRelayCaPath = app.isPackaged
    ? path.join(
        process.resourcesPath,
        'relay',
        'securesphere-ca.crt'
      )
    : path.resolve(
        __dirname,
        '..',
        'vendor',
        'relay',
        'securesphere-ca.crt'
      );

  const relayStartupConfig =
    resolveRelayStartupConfig({
      env: process.env,
      credentialStore: relayCredentialStore,
      bundledCaPath: bundledRelayCaPath
    });

  relayService = createSocks5RelayService(
    getBrowserSession(),
    relayStartupConfig
  );

  ipPrivacyManager = createIpPrivacyManager({
    targetSession: getBrowserSession(),
    settingsStore,
    relayService
  });

  ipCheckService = createIpCheckService({
    getStatus: () => ipPrivacyManager.getStatus(),
    fetchJsonForStatus: async (status, url, timeoutMs) => {
  if (status.mode === IP_PRIVACY_MODES.RELAY) {
    if (!status.active) {
      throw new Error(
        'Standard Privacy is unavailable. IP verification was blocked to prevent a Direct request.'
      );
    }

    const result = await relayService.fetchJson(url, timeoutMs);

    if (!result || !result.payload) {
      throw new Error(
        'Standard Privacy IP verification failed through the relay.'
      );
    }

    return result;
  }

  return null;
},
    fetchImpl: (url, options) => net.fetch(url, options)
  });

  ipPrivacyManager.setIpCheckService?.(ipCheckService);

  fingerprintGuard = createFingerprintGuard();
  phishingService = createPhishingService({
  projectRoot: path.resolve(__dirname, '..'),
  enabled: settingsStore.get('phishingProtection'),
  resolveVerificationRoute:
    resolvePhishingVerificationRoute
});
  if (app.isPackaged) {
  phishingService.warmUp().catch((error) => {
    console.warn(
      '[phishing] Packaged runtime warm-up could not complete:',
      error.message
    );
  });
}
  registerWebContentsHardening();
  registerInternalPages();
  registerIpc();

  await filterEngine.initialize();

  if (auditBlockchainRuntime.ok) {
    securityAuditRuntime.retryPendingAnchors({ limit: 25 })
      .then((result) => {
        if (result.attempted > 0) {
          console.log('[security-audit] Pending anchor retry completed:', result.attempted);
        }
      })
      .catch((error) => {
        console.warn('[security-audit] Pending anchor retry failed:', error.message);
      });
  }

  const savedIpPrivacyMode =
    settingsStore.get('torMode') ||
    settingsStore.get('ipPrivacyMode') === 'tor'
      ? IP_PRIVACY_MODES.RELAY
      : settingsStore.get('ipPrivacyMode') || IP_PRIVACY_MODES.DIRECT;

  if (settingsStore.get('torMode') || settingsStore.get('ipPrivacyMode') === 'tor') {
    settingsStore.set('torMode', false);
    settingsStore.set('ipPrivacyMode', savedIpPrivacyMode);
    await torService.apply(false);
  }

  await ipPrivacyManager.applyMode(savedIpPrivacyMode);

  configureBrowserSession(getBrowserSession());
  fingerprintGuard.setEnabled(settingsStore.get('fingerprintProtection'));
  syncFingerprintFramePreloads();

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

app.on('before-quit', () => {
  deleteFingerprintFramePreloadFile();
  accountService?.close?.();
  browserDataService?.close?.();
  passwordVaultService?.close?.();
  securityAuditRuntime?.close?.();
  auditBlockchainRuntime?.stop?.().catch((error) => {
    console.warn('[security-audit] Could not stop managed blockchain runtime:', error.message);
  });
  relayService?.stopClient?.().catch(() => {});
  torRuntimeManager?.stop?.().catch(() => {});
});
