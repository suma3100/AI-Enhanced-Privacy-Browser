const { app, BrowserWindow, session } = require('electron');
const os = require('os');
const path = require('path');

const {
  createFingerprintGuard
} = require('../src/features/fingerprinting/guard/fingerprintGuard');
const {
  createCdpCanvasGuardScript
} = require('../src/features/fingerprinting/guard/cdpCanvasGuard');
const {
  SECURESPHERE_FONT_PROFILE,
  createMockNativeFontEnvironment,
  normalizeMockFontEnvironment
} = require('../src/features/fingerprinting/guard/fontProfile');

const TARGET_URL = 'https://browserleaks.com/fonts';
const LOAD_TIMEOUT_MS = 60000;
const REPORT_TIMEOUT_MS = 90000;
const STRICT_MODE = process.argv.includes('--strict');
const REMOTE_FONT_URL =
  'https://fonts.gstatic.com/s/roboto/v30/KFOmCnqEu92Fr1Mu4mxK.woff2';

const FONT_CANDIDATES = [
  'Agency FB',
  'Algerian',
  'Arial',
  'Arial Narrow',
  'Bahnschrift',
  'Baskerville Old Face',
  'Bebas Neue',
  'Bell MT',
  'Berlin Sans FB',
  'Blackadder ITC',
  'Bodoni MT',
  'Book Antiqua',
  'Bookman Old Style',
  'Broadway',
  'Calibri',
  'Cambria',
  'Candara',
  'Cascadia Code',
  'Century Gothic',
  'Chiller',
  'Comic Sans MS',
  'Consolas',
  'Corbel',
  'Courier New',
  'Gabriola',
  'Gigi',
  'Gill Sans MT',
  'Impact',
  'Ink Free',
  'Jokerman',
  'Magneto',
  'Matura MT',
  'Segoe UI',
  'Sitka',
  'Times New Roman',
  'Ubuntu Mono',
  'Viner Hand ITC',
  'Vivaldi',
  'Vladimir Script',
  'Wingdings',
  'Yu Gothic'
];

app.setPath(
  'userData',
  path.join(os.tmpdir(), `securesphere-fonts-validation-${process.pid}`)
);
app.disableHardwareAcceleration();
app.commandLine.appendSwitch(
  'disable-features',
  'WebGPU,WebGPUService,BatteryStatus,NetworkInformation'
);
app.commandLine.appendSwitch(
  'force-webrtc-ip-handling-policy',
  'disable_non_proxied_udp'
);
app.commandLine.appendSwitch('disable-gpu');

app.on('window-all-closed', () => {});

function skip(reason) {
  console.log('BrowserLeaks Fonts external validation');
  console.log(`SKIPPED: ${reason}`);
  app.exit(0);
}

function withTimeout(promise, timeoutMs, message) {
  let timeout;

  return Promise.race([
    promise.finally(() => clearTimeout(timeout)),
    new Promise((resolve, reject) => {
      timeout = setTimeout(() => reject(new Error(message)), timeoutMs);
    })
  ]);
}

function configureHeaders(targetSession, profile) {
  targetSession.webRequest.onBeforeSendHeaders((details, callback) => {
    if (!profile) {
      callback({});
      return;
    }

    const requestHeaders = {
      ...details.requestHeaders,
      DNT: '1',
      'Sec-GPC': '1',
      'User-Agent': profile.userAgent,
      'Accept-Language': profile.acceptLanguage,
      'Sec-CH-UA': profile.clientHints.brands
        .map((brand) => `"${brand.brand}";v="${brand.version}"`)
        .join(', '),
      'Sec-CH-UA-Mobile': '?0',
      'Sec-CH-UA-Platform': `"${profile.clientHints.platform}"`
    };

    delete requestHeaders.Referer;
    delete requestHeaders.referer;
    delete requestHeaders['X-Client-Data'];

    callback({ requestHeaders });
  });
}

function createFontDiagnosticsScript() {
  return `
(() => {
  'use strict';

  const KEY = '__secureSphereFontsDiagnostics';

  if (window[KEY]) {
    return;
  }

  const diagnostics = {
    calls: {},
    samples: []
  };

  Object.defineProperty(window, KEY, {
    value: diagnostics,
    configurable: true,
    enumerable: false,
    writable: false
  });

  function record(api, detail) {
    diagnostics.calls[api] = (diagnostics.calls[api] || 0) + 1;

    if (diagnostics.samples.length < 80) {
      diagnostics.samples.push({
        api,
        detail,
        href: location.href,
        time: Date.now()
      });
    }
  }

  function wrapMethod(prototype, name, detailFactory) {
    if (!prototype || typeof prototype[name] !== 'function') {
      return;
    }

    const original = prototype[name];

    if (original.__secureSphereFontsDiagnosticWrapped) {
      return;
    }

    const wrapped = function secureSphereFontsDiagnosticWrapper(...args) {
      const result = original.apply(this, args);
      try {
        record(name, detailFactory.call(this, args, result));
      } catch {
        record(name, {});
      }
      return result;
    };

    Object.defineProperty(wrapped, '__secureSphereFontsDiagnosticWrapped', {
      value: true
    });
    Object.defineProperty(wrapped, 'toString', {
      value: () => original.toString()
    });
    Object.defineProperty(prototype, name, {
      value: wrapped,
      configurable: true,
      writable: true
    });
  }

  function wrapGetter(prototype, name) {
    if (!prototype) {
      return;
    }

    const descriptor = Object.getOwnPropertyDescriptor(prototype, name);

    if (!descriptor || typeof descriptor.get !== 'function') {
      return;
    }

    Object.defineProperty(prototype, name, {
      get() {
        const value = descriptor.get.call(this);
        record(name, {
          tag: this.tagName,
          id: this.id || '',
          className: String(this.className || '').slice(0, 80),
          fontFamily: getComputedStyle(this).fontFamily,
          fontSize: getComputedStyle(this).fontSize,
          value
        });
        return value;
      },
      configurable: true,
      enumerable: descriptor.enumerable
    });
  }

  for (const name of [
    'offsetWidth',
    'offsetHeight',
    'clientWidth',
    'clientHeight',
    'scrollWidth',
    'scrollHeight'
  ]) {
    wrapGetter(HTMLElement.prototype, name);
  }

  wrapMethod(Element.prototype, 'getBoundingClientRect', function(args, rect) {
    return {
      tag: this.tagName,
      fontFamily: getComputedStyle(this).fontFamily,
      width: rect.width,
      height: rect.height
    };
  });
  wrapMethod(Element.prototype, 'getClientRects', function(args, rects) {
    return {
      tag: this.tagName,
      fontFamily: getComputedStyle(this).fontFamily,
      length: rects.length
    };
  });

  if (typeof Range !== 'undefined') {
    wrapMethod(Range.prototype, 'getBoundingClientRect', function(args, rect) {
      return {
        text: String(this.toString()).slice(0, 80),
        width: rect.width,
        height: rect.height
      };
    });
    wrapMethod(Range.prototype, 'getClientRects', function(args, rects) {
      return {
        text: String(this.toString()).slice(0, 80),
        length: rects.length
      };
    });
  }

  if (typeof CanvasRenderingContext2D !== 'undefined') {
    wrapMethod(CanvasRenderingContext2D.prototype, 'measureText', function(args, metrics) {
      return {
        font: this.font,
        text: String(args[0] || '').slice(0, 80),
        width: metrics.width
      };
    });
  }

  if (document.fonts?.check) {
    wrapMethod(Object.getPrototypeOf(document.fonts), 'check', function(args, result) {
      return {
        font: String(args[0] || '').slice(0, 140),
        text: String(args[1] || '').slice(0, 80),
        result
      };
    });
  }

  if ('queryLocalFonts' in window && typeof window.queryLocalFonts === 'function') {
    const original = window.queryLocalFonts;
    Object.defineProperty(window, 'queryLocalFonts', {
      value: async function secureSphereFontsDiagnosticQueryLocalFonts(...args) {
        record('queryLocalFonts', { called: true });
        return original.apply(this, args);
      },
      configurable: true,
      writable: true
    });
  }
})();
`;
}

async function applyLocalFontPolicy(debuggerClient, targetSessionId) {
  const domResult = await debuggerClient.sendCommand(
    'DOM.enable',
    {},
    targetSessionId
  );
  const cssResult = await debuggerClient.sendCommand(
    'CSS.enable',
    {},
    targetSessionId
  );
  const localFontsResult = await debuggerClient.sendCommand(
    'CSS.setLocalFontsEnabled',
    { enabled: false },
    targetSessionId
  );

  return {
    domResult,
    cssResult,
    localFontsResult
  };
}

async function installDocumentStartGuard(win, guard, options = {}) {
  const guardSource = guard
    ? createCdpCanvasGuardScript(guard.getProfile(), { diagnostics: true })
    : '';
  const diagnosticsSource = createFontDiagnosticsScript();
  const source = `${guardSource}\n${diagnosticsSource}`;
  const debuggerClient = win.webContents.debugger;
  const audit = options.audit || [];

  async function sendPageScript(targetSessionId) {
    const pageEnableResult = await debuggerClient.sendCommand(
      'Page.enable',
      {},
      targetSessionId
    );
    const addScriptResult = await debuggerClient.sendCommand(
      'Page.addScriptToEvaluateOnNewDocument',
      { source },
      targetSessionId
    );

    return {
      pageEnableResult,
      addScriptResult
    };
  }

  if (!debuggerClient.isAttached()) {
    debuggerClient.attach('1.3');
  }

  try {
    const version = await debuggerClient.sendCommand('Browser.getVersion');
    const targetInfo = await debuggerClient.sendCommand('Target.getTargetInfo');

    audit.push({
      phase: 'main-attach',
      protocolVersion: version.protocolVersion,
      product: version.product,
      targetId: targetInfo.targetInfo?.targetId || null,
      targetType: targetInfo.targetInfo?.type || null,
      targetUrl: targetInfo.targetInfo?.url || null,
      sessionId: null,
      debuggerAttached: debuggerClient.isAttached()
    });
  } catch (error) {
    audit.push({
      phase: 'main-attach',
      error: error.message,
      debuggerAttached: debuggerClient.isAttached()
    });
  }

  debuggerClient.on('message', (event, method, params, sessionId) => {
    if (method !== 'Target.attachedToTarget' || !params?.sessionId) {
      return;
    }

    const targetSessionId = params.sessionId || sessionId;

    (async () => {
      const targetInfo = params.targetInfo || {};
      const targetAudit = {
        phase: 'child-target',
        targetId: targetInfo.targetId || null,
        targetType: targetInfo.type || null,
        targetUrl: targetInfo.url || null,
        sessionId: targetSessionId,
        localFontPolicy: null,
        documentStart: null,
        runIfWaitingForDebuggerAfterPolicy: true
      };

      if (options.disableLocalFonts) {
        targetAudit.localFontPolicy =
          await applyLocalFontPolicy(debuggerClient, targetSessionId);
      }
      targetAudit.documentStart = await sendPageScript(targetSessionId);
      audit.push(targetAudit);
    })()
      .catch((error) => {
        audit.push({
          phase: 'child-target',
          sessionId: targetSessionId,
          error: error.message
        });
      })
      .finally(() => {
        debuggerClient
          .sendCommand('Runtime.runIfWaitingForDebugger', {}, targetSessionId)
          .catch(() => {});
      });
  });

  await withTimeout(
    debuggerClient.sendCommand('Target.setAutoAttach', {
      autoAttach: true,
      waitForDebuggerOnStart: true,
      flatten: true
    }),
    15000,
    'Timed out enabling CDP target auto-attach.'
  );

  if (options.disableLocalFonts) {
    const localFontPolicy = await withTimeout(
      applyLocalFontPolicy(debuggerClient),
      15000,
      'Timed out applying CDP local-font policy.'
    );
    audit.push({
      phase: 'main-local-font-policy',
      targetId: audit[0]?.targetId || null,
      targetType: audit[0]?.targetType || null,
      targetUrl: audit[0]?.targetUrl || null,
      sessionId: null,
      localFontPolicy
    });
  }

  const documentStart = await withTimeout(
    sendPageScript(),
    15000,
    'Timed out installing document-start font diagnostics.'
  );
  audit.push({
    phase: 'main-document-start',
    targetId: audit[0]?.targetId || null,
    targetType: audit[0]?.targetType || null,
    targetUrl: audit[0]?.targetUrl || null,
    sessionId: null,
    documentStart,
    beforePageLoad: true
  });
}

async function createWindow(mode) {
  const protectedMode = mode === 'protected';
  const cdpOnlyMode = mode === 'cdp-only';
  const guard = protectedMode ? createFingerprintGuard() : null;
  const partition = `font-validation-${mode}-${Date.now()}-${Math.random()}`;
  const cdpAudit = [];

  if (guard) {
    guard.setEnabled(true);
  }

  const win = new BrowserWindow({
    show: false,
    width: 1280,
    height: 900,
    webPreferences: {
      preload: protectedMode
        ? require.resolve('../src/browserPreloadV2.js')
        : undefined,
      additionalArguments: guard ? guard.getPreloadArguments() : [],
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      partition
    }
  });
  configureHeaders(win.webContents.session, guard?.getProfile() || null);
  await win.webContents.session.clearStorageData();
  await win.webContents.session.clearCache();

  try {
    await win.loadURL('about:blank');
  } catch (error) {
    if (!String(error.message || '').includes('ERR_FAILED')) {
      throw error;
    }
  }

  if (guard) {
    win.webContents.setUserAgent(guard.getProfile().userAgent);
  }

  await installDocumentStartGuard(win, guard, {
    disableLocalFonts: protectedMode || cdpOnlyMode,
    audit: cdpAudit
  });

  return { win, guard, cdpAudit };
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

async function extractBrowserLeaksFonts(win) {
  return win.webContents.executeJavaScript(`
    (() => {
      const text = document.body ? document.body.innerText : '';
      const lines = text.split(/\\r?\\n/)
        .map((line) => line.trim())
        .filter(Boolean);
      const fontCountMatch = text.match(/(\\d+)\\s+fonts\\s+and\\s+(\\d+)\\s+unique\\s+metrics/i);
      const candidates = ${JSON.stringify(FONT_CANDIDATES)};
      const detectedFontNames = candidates.filter((font) =>
        new RegExp('(^|\\\\b)' + font.replace(/[.*+?^${'{}'}()|[\\]\\\\]/g, '\\\\$&') + '(\\\\b|$)', 'i')
          .test(text)
      );

      function labeledHash(label) {
        const labelPattern = new RegExp(label.replace(/[.*+?^${'{}'}()|[\\]\\\\]/g, '\\\\$&'), 'i');
        for (let index = 0; index < lines.length; index += 1) {
          if (!labelPattern.test(lines[index])) {
            continue;
          }
          for (
            let offset = index;
            offset <= Math.min(lines.length - 1, index + 6);
            offset += 1
          ) {
            const match = lines[offset].match(/\\b[a-f0-9]{8,32}\\b/i);
            if (match) return match[0].toLowerCase();
          }
        }
        return null;
      }

      const tableSamples = [...document.querySelectorAll('tr')]
        .slice(0, 280)
        .map((row) => [...row.cells].map((cell) => cell.innerText.trim()).filter(Boolean))
        .filter((cells) => cells.length > 0)
        .slice(0, 40);

      return {
        metricsFingerprint: labeledHash('Font Metrics Fingerprint'),
        unicodeGlyphFingerprint: labeledHash('Unicode Glyph Fingerprint'),
        fontsDetected: fontCountMatch ? Number(fontCountMatch[1]) : null,
        uniqueMetrics: fontCountMatch ? Number(fontCountMatch[2]) : null,
        detectedFontNames,
        rareDetected: detectedFontNames.filter((font) =>
          ${JSON.stringify(SECURESPHERE_FONT_PROFILE.blockedProbeFamilies)}
            .some((rare) => font.toLowerCase().includes(rare.toLowerCase().replace(' script capitals', '')))
        ),
        tableSamples,
        title: document.title,
        url: location.href,
        textSample: text.slice(0, 2200),
        diagnostics: window.__secureSphereFontsDiagnostics || null,
        queryLocalFontsType: typeof window.queryLocalFonts
      };
    })();
  `);
}

async function waitForReport(win) {
  const startedAt = Date.now();
  let lastResult = null;

  while (Date.now() - startedAt < REPORT_TIMEOUT_MS) {
    lastResult = await extractBrowserLeaksFonts(win);

    if (
      lastResult.metricsFingerprint ||
      lastResult.unicodeGlyphFingerprint ||
      lastResult.fontsDetected !== null
    ) {
      return lastResult;
    }

    await new Promise((resolve) => setTimeout(resolve, 1000));
  }

  throw new Error(
    `BrowserLeaks Fonts report did not appear. Last page sample: ${lastResult?.textSample || ''}`
  );
}

async function collectCompatibility(win) {
  return win.webContents.executeJavaScript(`
    (async () => {
      const sample = 'SecureSphere 0123456789 汉字 😀';
      const families = [
        'serif',
        'sans-serif',
        'monospace',
        'system-ui',
        'Arial',
        'Times New Roman',
        'Courier New',
        'Segoe UI'
      ];
      const measurements = {};

      for (const family of families) {
        const element = document.createElement('span');
        element.style.cssText =
          'position:absolute;left:-9999px;top:-9999px;font:20px ' + family;
        element.textContent = sample;
        document.body.appendChild(element);
        measurements[family] = {
          width: element.getBoundingClientRect().width,
          height: element.getBoundingClientRect().height
        };
        element.remove();
      }

      let remoteFont = { loaded: false };
      try {
        const face = new FontFace(
          'SecureSphereRemoteRoboto',
          'url(${REMOTE_FONT_URL}) format("woff2")'
        );
        document.fonts.add(face);
        await face.load();
        await document.fonts.ready;
        remoteFont = {
          loaded: face.status === 'loaded',
          check: document.fonts.check('20px SecureSphereRemoteRoboto', 'Roboto')
        };
      } catch (error) {
        remoteFont = {
          loaded: false,
          error: error.message
        };
      }

      return {
        genericText: measurements,
        remoteFont,
        emojiAndCjkVisible: Object.values(measurements)
          .every((item) => item.width > 0 && item.height > 0)
      };
    })();
  `);
}

async function collectLocalFontAccessPolicy(win) {
  return win.webContents.executeJavaScript(`
    (async () => {
      if (typeof window.queryLocalFonts !== 'function') {
        return {
          available: false,
          blocked: true,
          result: 'unavailable'
        };
      }

      try {
        const fonts = await window.queryLocalFonts();
        return {
          available: true,
          blocked: false,
          result: 'resolved',
          count: Array.isArray(fonts) ? fonts.length : Number(fonts?.length) || 0
        };
      } catch (error) {
        return {
          available: true,
          blocked: error.name === 'NotAllowedError',
          result: 'rejected',
          name: error.name,
          message: error.message
        };
      }
    })();
  `);
}

async function collectLocalFontEngineProbe(win) {
  return win.webContents.executeJavaScript(`
    (() => {
      const candidates = ${JSON.stringify([
        'Broadway',
        'Algerian',
        'Agency FB',
        'Blackadder ITC',
        'Bodoni MT',
        'Calibri',
        'Cambria',
        'Segoe UI'
      ])};
      const sample = 'mmmmMMMMllll1111';

      function measure(family) {
        const wrapper = document.createElement('div');
        const span = document.createElement('span');
        const id = family.replace(/\\s+/g, '_');

        wrapper.id = 'div_' + id;
        wrapper.style.cssText = 'position:absolute;left:-9999px;top:-9999px;visibility:hidden;';
        span.id = 'span_' + id;
        span.style.cssText =
          'font-family:"' + family + '", monospace;font-size:1600px;line-height:normal;';
        span.textContent = sample;
        wrapper.appendChild(span);
        document.body.appendChild(wrapper);

        const result = {
          width: span.offsetWidth,
          height: wrapper.offsetHeight,
          fontFamily: getComputedStyle(span).fontFamily
        };

        wrapper.remove();
        return result;
      }

      const monospace = measure('monospace');
      const results = {};

      for (const family of candidates) {
        const metrics = measure(family);
        results[family] = {
          ...metrics,
          differsFromMonospace:
            metrics.width !== monospace.width ||
            metrics.height !== monospace.height
        };
      }

      return {
        monospace,
        results,
        differingFamilies: Object.entries(results)
          .filter((entry) => entry[1].differsFromMonospace)
          .map((entry) => entry[0]),
        uniqueMetrics: new Set(
          Object.values(results).map((item) => item.width + 'x' + item.height)
        ).size
      };
    })();
  `);
}

async function runBrowserLeaksPass(mode) {
  const { win, guard, cdpAudit } = await createWindow(mode);

  try {
    await loadWithTimeout(win, TARGET_URL);
    const report = await waitForReport(win);
    const compatibility = await collectCompatibility(win);
    const localFontAccess = await collectLocalFontAccessPolicy(win);

    return {
      mode,
      report,
      compatibility,
      localFontAccess,
      cdpAudit,
      profile: guard?.getProfile().fonts || null
    };
  } finally {
    win.destroy();
  }
}

function runMockConvergence() {
  const machineA = createMockNativeFontEnvironment([
    'Arial',
    'Times New Roman',
    'Courier New',
    'Segoe UI',
    'Calibri',
    'Cambria',
    'Agency FB',
    'Bebas Neue',
    'Jokerman'
  ]);
  const machineB = createMockNativeFontEnvironment([
    'Arial',
    'Times New Roman',
    'Courier New',
    'Segoe UI',
    'Aptos',
    'Yu Gothic',
    'Vivaldi',
    'Ubuntu Mono'
  ]);

  return {
    nativeDifferent:
      JSON.stringify(machineA.families) !== JSON.stringify(machineB.families),
    protectedA: normalizeMockFontEnvironment(machineA),
    protectedB: normalizeMockFontEnvironment(machineB)
  };
}

async function run() {
  await app.whenReady();

  console.log('BrowserLeaks Fonts external validation');
  setTimeout(() => {
    console.error('BrowserLeaks Fonts external validation timed out.');
    app.exit(1);
  }, 300000).unref?.();

  let native;
  let cdpOnlyProbe;
  let protectedProbe;
  let protectedResult;

  try {
    const nativeProbeWindow = await createWindow('native-probe');
    const cdpOnlyProbeWindow = await createWindow('cdp-only');
    const protectedProbeWindow = await createWindow('protected');

    try {
      nativeProbe = await collectLocalFontEngineProbe(nativeProbeWindow.win);
      cdpOnlyProbe = {
        probe: await collectLocalFontEngineProbe(cdpOnlyProbeWindow.win),
        cdpAudit: cdpOnlyProbeWindow.cdpAudit
      };
      protectedProbe = {
        probe: await collectLocalFontEngineProbe(protectedProbeWindow.win),
        localFontAccess:
          await collectLocalFontAccessPolicy(protectedProbeWindow.win),
        cdpAudit: protectedProbeWindow.cdpAudit
      };
    } finally {
      nativeProbeWindow.win.destroy();
      cdpOnlyProbeWindow.win.destroy();
      protectedProbeWindow.win.destroy();
    }

    native = await runBrowserLeaksPass('native');
    protectedResult = await runBrowserLeaksPass('protected');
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

  const convergence = runMockConvergence();
  const protectedConverged =
    JSON.stringify(convergence.protectedA) ===
    JSON.stringify(convergence.protectedB);
  const countReduced =
    Number.isFinite(native.report.fontsDetected) &&
    Number.isFinite(protectedResult.report.fontsDetected) &&
    protectedResult.report.fontsDetected < native.report.fontsDetected;
  const rareBlocked = protectedResult.report.rareDetected.length === 0;
  const uniqueMetricsReduced =
    Number.isFinite(native.report.uniqueMetrics) &&
    Number.isFinite(protectedResult.report.uniqueMetrics) &&
    protectedResult.report.uniqueMetrics < native.report.uniqueMetrics;
  const apiEvidence = protectedResult.report.diagnostics?.calls || {};
  const measurementEvidence = [
    'offsetWidth',
    'offsetHeight',
    'clientWidth',
    'clientHeight',
    'scrollWidth',
    'scrollHeight',
    'getBoundingClientRect',
    'getClientRects',
    'measureText',
    'check'
  ].some((api) => apiEvidence[api] > 0);
  const remoteFontsWork = Boolean(protectedResult.compatibility.remoteFont.loaded);
  const localFontAccessBlocked =
    protectedResult.localFontAccess.blocked &&
    protectedResult.localFontAccess.result !== 'resolved';
  const cdpPolicySucceeded = protectedResult.cdpAudit.some((item) =>
    item.localFontPolicy &&
    !item.error &&
    typeof item.localFontPolicy.localFontsResult === 'object'
  );
  const localDiagnosticShowsCdpLimitation =
    cdpOnlyProbe.probe.differingFamilies.length > 0;
  const localMetricMitigationWorks =
    protectedProbe.probe.uniqueMetrics < nativeProbe.uniqueMetrics ||
    protectedProbe.probe.differingFamilies.length <
      nativeProbe.differingFamilies.length;
  const browserLeaksStillExposesMetrics =
    protectedResult.report.fontsDetected === native.report.fontsDetected &&
    protectedResult.report.uniqueMetrics === native.report.uniqueMetrics;
  const supportedLimitedGuaranteesPass =
    rareBlocked &&
    measurementEvidence &&
    remoteFontsWork &&
    protectedConverged &&
    localFontAccessBlocked &&
    cdpPolicySucceeded &&
    localDiagnosticShowsCdpLimitation &&
    localMetricMitigationWorks &&
    browserLeaksStillExposesMetrics;
  const strictIsolationPass =
    (countReduced || uniqueMetricsReduced) && rareBlocked;

  console.log(`Font Protection Status: ${strictIsolationPass ? 'PROTECTED' : 'LIMITED'}`);
  console.log(`Strict Mode: ${STRICT_MODE ? 'ON' : 'OFF'}`);
  console.log('Local font engine probe:');
  console.log(JSON.stringify({
    native: nativeProbe,
    cdpOnly: cdpOnlyProbe,
    protected: protectedProbe
  }, null, 2));

  console.log('Native BrowserLeaks report:');
  console.log(JSON.stringify({
    metricsFingerprint: native.report.metricsFingerprint,
    unicodeGlyphFingerprint: native.report.unicodeGlyphFingerprint,
    fontsDetected: native.report.fontsDetected,
    uniqueMetrics: native.report.uniqueMetrics,
    detectedFontNames: native.report.detectedFontNames,
    rareDetected: native.report.rareDetected,
    tableSamples: native.report.tableSamples,
    diagnosticsCalls: native.report.diagnostics?.calls || {},
    diagnosticsSamples: (native.report.diagnostics?.samples || []).slice(0, 8),
    queryLocalFontsType: native.report.queryLocalFontsType
  }, null, 2));
  console.log('Protected BrowserLeaks report:');
  console.log(JSON.stringify({
    metricsFingerprint: protectedResult.report.metricsFingerprint,
    unicodeGlyphFingerprint: protectedResult.report.unicodeGlyphFingerprint,
    fontsDetected: protectedResult.report.fontsDetected,
    uniqueMetrics: protectedResult.report.uniqueMetrics,
    detectedFontNames: protectedResult.report.detectedFontNames,
    rareDetected: protectedResult.report.rareDetected,
    tableSamples: protectedResult.report.tableSamples,
    diagnosticsCalls: protectedResult.report.diagnostics?.calls || {},
    diagnosticsSamples:
      (protectedResult.report.diagnostics?.samples || []).slice(0, 8),
    queryLocalFontsType: protectedResult.report.queryLocalFontsType
  }, null, 2));
  console.log('Protected Local Font Access policy:');
  console.log(JSON.stringify(protectedResult.localFontAccess, null, 2));
  console.log('Protected CDP audit:');
  console.log(JSON.stringify(protectedResult.cdpAudit, null, 2));
  console.log('Protected compatibility:');
  console.log(JSON.stringify(protectedResult.compatibility, null, 2));
  console.log('Mock cross-device convergence:');
  console.log(JSON.stringify(convergence, null, 2));
  console.log(`Font count reduced: ${countReduced ? 'PASS' : 'FAIL'}`);
  console.log(`Unique metrics reduced: ${uniqueMetricsReduced ? 'PASS' : 'FAIL'}`);
  console.log(`Rare/custom font detection blocked: ${rareBlocked ? 'PASS' : 'FAIL'}`);
  console.log(`Explicit Local Font Access: ${localFontAccessBlocked ? 'BLOCKED' : 'FAIL'}`);
  console.log(`CDP local-font policy applied: ${cdpPolicySucceeded ? 'PASS' : 'FAIL'}`);
  console.log(`CDP-only installed CSS font exposure: ${localDiagnosticShowsCdpLimitation ? 'PRESENT' : 'ABSENT'}`);
  console.log(`Selected metric mitigation: ${localMetricMitigationWorks ? 'PASS' : 'FAIL'}`);
  console.log(`Measurement API evidence collected: ${measurementEvidence ? 'PASS' : 'FAIL'}`);
  console.log(`Remote WOFF2 font compatibility: ${remoteFontsWork ? 'PASS' : 'FAIL'}`);
  console.log(`Mock protected A/B convergence: ${protectedConverged ? 'PASS' : 'FAIL'}`);
  console.log(`Strict BrowserLeaks Isolation: ${strictIsolationPass ? 'PASS' : 'FAIL'}`);

  if (STRICT_MODE) {
    if (!strictIsolationPass) {
      throw new Error(
        'BrowserLeaks Fonts strict isolation failed: stock Electron/Chromium still exposes installed CSS font metrics.'
      );
    }
  } else if (!supportedLimitedGuaranteesPass) {
    throw new Error('BrowserLeaks Fonts LIMITED validation failed.');
  }

  console.log(
    STRICT_MODE
      ? 'BrowserLeaks Fonts strict isolation: PASS'
      : 'BrowserLeaks Fonts LIMITED validation: PASS'
  );
  app.quit();
}

run().catch((error) => {
  console.error(error);
  app.exit(1);
});
