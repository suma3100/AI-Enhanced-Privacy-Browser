const { app, BrowserWindow, session } = require('electron');

const {
  createFingerprintGuard
} = require('../src/features/fingerprinting/guard/fingerprintGuard');
const {
  createCdpCanvasGuardScript
} = require('../src/features/fingerprinting/guard/cdpCanvasGuard');

const TARGET_URL = 'https://browserleaks.com/canvas';
const LOAD_TIMEOUT_MS = 60000;
const SIGNATURE_TIMEOUT_MS = 60000;
let activeHeaderProfile = null;
let headersConfigured = false;

app.commandLine.appendSwitch(
  'disable-features',
  'WebGPU,WebGPUService,BatteryStatus,NetworkInformation'
);
app.commandLine.appendSwitch(
  'force-webrtc-ip-handling-policy',
  'disable_non_proxied_udp'
);

app.on('window-all-closed', () => {
  // Keep the harness process alive between the first and second hidden
  // BrowserWindow so it can compare two V2 profiles in one command.
});

function hashString(value) {
  let hash = 2166136261;

  for (let i = 0; i < value.length; i += 1) {
    hash ^= value.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }

  return (hash >>> 0).toString(16);
}

function skip(reason) {
  console.log('BrowserLeaks Canvas external validation');
  console.log(`SKIPPED: ${reason}`);
  app.exit(0);
}

async function installDocumentStartCanvasGuard(win, guard) {
  const source = createCdpCanvasGuardScript(guard.getProfile(), {
    diagnostics: true
  });

  console.log('cdp: attach');
  if (!win.webContents.debugger.isAttached()) {
    win.webContents.debugger.attach('1.3');
  }

  win.webContents.debugger.on('message', (event, method, params, sessionId) => {
    if (method !== 'Target.attachedToTarget' || !params?.sessionId) {
      return;
    }

    const targetSessionId = params.sessionId || sessionId;

    Promise.all([
      win.webContents.debugger.sendCommand('Page.enable', {}, targetSessionId),
      win.webContents.debugger.sendCommand(
        'Page.addScriptToEvaluateOnNewDocument',
        { source },
        targetSessionId
      )
    ])
      .finally(() => {
        win.webContents.debugger
          .sendCommand('Runtime.runIfWaitingForDebugger', {}, targetSessionId)
          .catch(() => {});
      })
      .catch(() => {});
  });

  console.log('cdp: auto-attach child targets');
  await withTimeout(
    win.webContents.debugger.sendCommand('Target.setAutoAttach', {
      autoAttach: true,
      waitForDebuggerOnStart: true,
      flatten: true
    }),
    15000,
    'Timed out enabling CDP target auto-attach.'
  );

  console.log('cdp: Page.enable');
  await withTimeout(
    win.webContents.debugger.sendCommand('Page.enable'),
    15000,
    'Timed out enabling CDP Page domain.'
  );
  console.log('cdp: add script');
  await withTimeout(win.webContents.debugger.sendCommand(
    'Page.addScriptToEvaluateOnNewDocument',
    { source }
  ), 15000, 'Timed out installing CDP document-start Canvas guard.');
  console.log('cdp: ready');
}

async function withTimeout(promise, timeoutMs, message) {
  let timeout;

  try {
    return await Promise.race([
      promise,
      new Promise((resolve, reject) => {
        timeout = setTimeout(() => reject(new Error(message)), timeoutMs);
      })
    ]);
  } finally {
    clearTimeout(timeout);
  }
}

function configureHeaders(profile) {
  activeHeaderProfile = profile;

  if (headersConfigured) {
    return;
  }

  headersConfigured = true;
  session.defaultSession.webRequest.onBeforeSendHeaders((details, callback) => {
    const currentProfile = activeHeaderProfile;

    if (!currentProfile) {
      callback({});
      return;
    }

    const requestHeaders = {
      ...details.requestHeaders,
      DNT: '1',
      'Sec-GPC': '1',
      'User-Agent': currentProfile.userAgent,
      'Accept-Language': currentProfile.acceptLanguage,
      'Sec-CH-UA': currentProfile.clientHints.brands
        .map((brand) => `"${brand.brand}";v="${brand.version}"`)
        .join(', '),
      'Sec-CH-UA-Mobile': '?0',
      'Sec-CH-UA-Platform': `"${currentProfile.clientHints.platform}"`
    };

    delete requestHeaders.Referer;
    delete requestHeaders.referer;
    delete requestHeaders['X-Client-Data'];

    callback({ requestHeaders });
  });
}

async function createGuardedWindow(guard) {
  const profile = guard.getProfile();
  console.log('window: configure headers');
  configureHeaders(profile);

  console.log('window: construct');
  const win = new BrowserWindow({
    show: false,
    width: 1280,
    height: 900,
    webPreferences: {
      preload: require.resolve('../src/browserPreloadV2.js'),
      additionalArguments: guard.getPreloadArguments(),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true
    }
  });

  console.log('window: load about:blank');
  try {
    await win.loadURL('about:blank');
  } catch (error) {
    if (!String(error.message || '').includes('ERR_FAILED')) {
      throw error;
    }
  }
  console.log('window: set user agent');
  win.webContents.setUserAgent(profile.userAgent);
  console.log('window: install document-start guard');
  await installDocumentStartCanvasGuard(win, guard);
  console.log('window: ready');

  return win;
}

async function loadWithTimeout(win, url) {
  await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      cleanup();
      reject(new Error(`Timed out loading ${url}`));
    }, LOAD_TIMEOUT_MS);

    function cleanup() {
      clearTimeout(timeout);
      win.webContents.off('did-finish-load', onFinish);
      win.webContents.off('did-fail-load', onFail);
    }

    function onFinish() {
      cleanup();
      resolve();
    }

    function onFail(event, errorCode, errorDescription, validatedURL) {
      if (errorCode === -3) {
        return;
      }

      cleanup();
      reject(new Error(
        `Load failed ${errorCode} ${errorDescription} ${validatedURL}`
      ));
    }

    win.webContents.on('did-finish-load', onFinish);
    win.webContents.on('did-fail-load', onFail);
    win.loadURL(url);
  });
}

async function reloadWithTimeout(win) {
  await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      cleanup();
      reject(new Error('Timed out reloading BrowserLeaks Canvas.'));
    }, LOAD_TIMEOUT_MS);

    function cleanup() {
      clearTimeout(timeout);
      win.webContents.off('did-finish-load', onFinish);
    }

    function onFinish() {
      cleanup();
      resolve();
    }

    win.webContents.on('did-finish-load', onFinish);
    win.webContents.reload();
  });
}

async function extractBrowserLeaksSignature(win) {
  return win.webContents.executeJavaScript(`
    (() => {
      const text = document.body ? document.body.innerText : '';
      const hexMatches = [...text.matchAll(/\\b[a-f0-9]{32}\\b/gi)]
        .map((match) => match[0].toLowerCase());
      const lines = text.split(/\\r?\\n/).map((line) => line.trim()).filter(Boolean);
      const nearby = [];

      for (let index = 0; index < lines.length; index += 1) {
        if (/canvas signature|signature/i.test(lines[index])) {
          for (
            let offset = Math.max(0, index - 2);
            offset <= Math.min(lines.length - 1, index + 4);
            offset += 1
          ) {
            const matches = lines[offset].match(/\\b[a-f0-9]{32}\\b/gi) || [];
            nearby.push(...matches.map((value) => value.toLowerCase()));
          }
        }
      }

      const signature = nearby[0] || hexMatches[0] || null;
      const signatureContext = [];

      for (let index = 0; index < lines.length; index += 1) {
        if (signature && lines[index].toLowerCase().includes(signature)) {
          signatureContext.push(...lines.slice(
            Math.max(0, index - 4),
            Math.min(lines.length, index + 5)
          ));
          break;
        }
      }

      return {
        signature,
        allHashes: [...new Set(hexMatches)],
        nearbyHashes: [...new Set(nearby)],
        signatureContext,
        title: document.title,
        url: location.href,
        textHash: (${hashString.toString()})(text),
        textSample: text.slice(0, 1200)
      };
    })();
  `);
}

async function waitForSignature(win) {
  const startedAt = Date.now();
  let lastResult = null;

  while (Date.now() - startedAt < SIGNATURE_TIMEOUT_MS) {
    lastResult = await extractBrowserLeaksSignature(win);

    if (lastResult.signature) {
      return lastResult;
    }

    await new Promise((resolve) => setTimeout(resolve, 1000));
  }

  throw new Error(
    `BrowserLeaks Canvas signature did not appear. Last page sample: ${lastResult?.textSample || ''}`
  );
}

async function collectCanvasDiagnostics(win) {
  const frames = win.webContents.mainFrame?.framesInSubtree || [];
  const diagnostics = [];

  for (const frame of frames) {
    try {
      const result = await frame.executeJavaScript(`
        (() => ({
          url: location.href,
          origin: location.origin,
          isTop: window.top === window,
          installed: Boolean(window.__secureSphereCanvasDocumentStartGuardV2),
          preloadInstalled: Boolean(window.__secureSphereFingerprintGuardV2),
          toDataURLName:
            typeof HTMLCanvasElement === 'undefined'
              ? 'unavailable'
              : HTMLCanvasElement.prototype.toDataURL.name,
          diagnostics: window.__secureSphereCanvasDiagnostics || []
        }))();
      `);
      diagnostics.push(result);
    } catch (error) {
      diagnostics.push({
        url: frame.url,
        origin: frame.origin,
        error: error.message
      });
    }
  }

  return diagnostics;
}

async function runBrowserLeaksPass(label) {
  console.log(`${label}: creating guarded window`);
  const guard = createFingerprintGuard();
  guard.setEnabled(true);
  const win = await createGuardedWindow(guard);

  try {
    console.log(`${label}: loading ${TARGET_URL}`);
    await loadWithTimeout(win, TARGET_URL);
    console.log(`${label}: waiting for initial signature`);
    const initial = await waitForSignature(win);
    console.log(`${label}: collecting initial diagnostics`);
    const initialDiagnostics = await collectCanvasDiagnostics(win);

    console.log(`${label}: reloading`);
    await reloadWithTimeout(win);
    console.log(`${label}: waiting for refresh signature`);
    const refreshed = await waitForSignature(win);
    console.log(`${label}: collecting refresh diagnostics`);
    const refreshDiagnostics = await collectCanvasDiagnostics(win);

    return {
      label,
      initial,
      refreshed,
      initialDiagnostics,
      refreshDiagnostics
    };
  } finally {
    win.destroy();
  }
}

async function run() {
  await app.whenReady();

  console.log('BrowserLeaks Canvas external validation');
  setTimeout(() => {
    console.error('BrowserLeaks Canvas external validation timed out.');
    app.exit(1);
  }, 240000).unref?.();

  let first;
  let second;

  try {
    first = await runBrowserLeaksPass('session-1');
    second = await runBrowserLeaksPass('session-2');
  } catch (error) {
    const message = String(error.message || error);

    if (
      /ERR_INTERNET_DISCONNECTED|ERR_NAME_NOT_RESOLVED|ERR_CONNECTION|ERR_TIMED_OUT|Timed out loading/i
        .test(message)
    ) {
      skip(message);
      return;
    }

    throw error;
  }

  const initialSignature = first.initial.signature;
  const refreshSignature = first.refreshed.signature;
  const newSessionSignature = second.initial.signature;
  const sameSessionStable = initialSignature === refreshSignature;
  const crossSessionRandomized = initialSignature !== newSessionSignature;

  console.log(`Initial signature: ${initialSignature}`);
  console.log(`Refresh signature: ${refreshSignature}`);
  console.log(`New-session signature: ${newSessionSignature}`);
  console.log('Initial signature context:');
  console.log(JSON.stringify(first.initial.signatureContext, null, 2));
  console.log('Initial page hashes:');
  console.log(JSON.stringify(first.initial.allHashes, null, 2));
  console.log(`Same-session stable: ${sameSessionStable ? 'PASS' : 'FAIL'}`);
  console.log(`Cross-session randomized: ${crossSessionRandomized ? 'PASS' : 'FAIL'}`);

  const interestingDiagnostics = [
    ...first.initialDiagnostics,
    ...first.refreshDiagnostics,
    ...second.initialDiagnostics
  ].filter((item) =>
    item.installed ||
    item.toDataURLName === 'protectedToDataURL' ||
    (item.diagnostics && item.diagnostics.length > 0)
  );

  console.log('Canvas diagnostics:');
  console.log(JSON.stringify(interestingDiagnostics, null, 2));

  if (!sameSessionStable || !crossSessionRandomized) {
    throw new Error('BrowserLeaks Canvas external validation failed.');
  }

  console.log('Canvas external validation: PASS');
  app.quit();
}

run().catch((error) => {
  console.error(error);
  app.exit(1);
});
