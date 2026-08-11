const path = require('path');
const fs = require('fs');
const { app, BrowserWindow, protocol, session } = require('electron');

const {
  createFingerprintGuard
} = require('../src/features/fingerprinting/guard/fingerprintGuard');
const {
  createFingerprintFramePreloadSource
} = require('../src/features/fingerprinting/guard/runtimeConfig');
const {
  createCdpCanvasGuardScript
} = require('../src/features/fingerprinting/guard/cdpCanvasGuard');

let smokeProtocolRegistered = false;
let framePreloadRegistered = false;
let framePreloadRegistrationId = null;
let framePreloadGeneratedPath = null;

app.commandLine.appendSwitch(
  'force-webrtc-ip-handling-policy',
  'disable_non_proxied_udp'
);
app.commandLine.appendSwitch(
  'disable-features',
  'WebGPU,WebGPUService,BatteryStatus,NetworkInformation'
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

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

function frameHtml() {
  return `
    <!doctype html>
    <html>
      <body>
        <canvas id="frameCanvas" width="220" height="30"></canvas>
        <script>
          function hashString(value) {
            let hash = 2166136261;
            for (let i = 0; i < value.length; i += 1) {
              hash ^= value.charCodeAt(i);
              hash = Math.imul(hash, 16777619);
            }
            return (hash >>> 0).toString(16);
          }

          const canvas = document.getElementById('frameCanvas');
          const context = canvas.getContext('2d');
          context.textBaseline = 'top';
          context.font = '14px Arial';
          context.fillStyle = '#f60';
          context.fillRect(100, 5, 80, 20);
          context.fillStyle = '#069';
          context.fillText('BrowserLeaks style canvas', 2, 2);
          context.fillStyle = 'rgba(102, 204, 0, 0.7)';
          context.fillText('SecureSphere', 4, 15);

          function report() {
            parent.postMessage({
              source: 'securesphere-frame-canvas-test',
              href: location.href,
              origin: location.origin,
              installed: Boolean(
                window.__secureSphereFingerprintGuardV2 ||
                  window.__secureSphereCanvasDocumentStartGuardV2
              ),
              fullGuardInstalled: Boolean(window.__secureSphereFingerprintGuardV2),
              canvasGuardInstalled: Boolean(
                window.__secureSphereCanvasDocumentStartGuardV2
              ),
              toDataURLName: HTMLCanvasElement.prototype.toDataURL.name,
              requireType: typeof require,
              nodeProcessType: typeof process,
              hash: hashString(canvas.toDataURL('image/png')),
              width: canvas.width,
              height: canvas.height
            }, '*');
          }

          window.addEventListener('message', (event) => {
            if (event.data === 'securesphere-report-canvas') {
              report();
            }
          });

          report();
        </script>
      </body>
    </html>
  `;
}

function ensureFramePreload(guard, options = {}) {
  if (framePreloadRegistered && !options.replace) {
    return;
  }

  if (typeof session.defaultSession.registerPreloadScript !== 'function') {
    throw new Error('session.registerPreloadScript is unavailable.');
  }

  if (framePreloadRegistrationId) {
    session.defaultSession.unregisterPreloadScript(framePreloadRegistrationId);
    framePreloadRegistrationId = null;
    framePreloadRegistered = false;
  }

  const preloadSource = fs.readFileSync(
    path.join(__dirname, '..', 'src', 'browserPreloadV2.js'),
    'utf8'
  );
  framePreloadGeneratedPath = path.join(
    app.getPath('temp'),
    'securesphere-fingerprint-smoke-frame-preload.js'
  );

  fs.writeFileSync(
    framePreloadGeneratedPath,
    createFingerprintFramePreloadSource(guard.getProfile(), preloadSource),
    'utf8'
  );

  framePreloadRegistrationId = session.defaultSession.registerPreloadScript({
    type: 'frame',
    id: 'securesphere-fingerprint-smoke-frame',
    filePath: framePreloadGeneratedPath
  });
  framePreloadRegistered = true;
}

function ensureSmokeProtocol() {
  if (!smokeProtocolRegistered) {
    protocol.handle('privabrowse', (request) => {
      const parsed = new URL(request.url);

      if (parsed.hostname === 'fingerprint-test') {
        const selfTestDir = path.join(
          __dirname,
          '..',
          'src',
          'features',
          'fingerprinting',
          'self-test'
        );
        const assetMap = new Map([
          ['/', ['fingerprintSelfTest.html', 'text/html']],
          ['/index.html', ['fingerprintSelfTest.html', 'text/html']],
          ['/fingerprintSelfTest.css', ['fingerprintSelfTest.css', 'text/css']],
          ['/fingerprintSelfTest.js', ['fingerprintSelfTest.js', 'text/javascript']]
        ]);
        const asset = assetMap.get(parsed.pathname);

        if (!asset) {
          return new Response('Not found', { status: 404 });
        }

        return new Response(
          fs.readFileSync(path.join(selfTestDir, asset[0])),
          {
            headers: {
              'content-type': asset[1]
            }
          }
        );
      }

      if (parsed.pathname === '/frame.html') {
        return new Response(frameHtml(), {
          headers: {
            'content-type': 'text/html'
          }
        });
      }

      if (
        parsed.hostname !== 'fingerprint-smoke' &&
        parsed.hostname !== 'fingerprint-smoke-alt'
      ) {
        return new Response('Not found', { status: 404 });
      }

      return new Response(`
        <!doctype html>
        <html>
          <body>
            <canvas id="c" width="200" height="60"></canvas>
            <iframe id="sameOriginFrame" src="/frame.html"></iframe>
            <iframe id="crossOriginFrame" src="privabrowse://fingerprint-smoke-alt/frame.html"></iframe>
            <script>
              const canvas = document.getElementById('c');
              const ctx = canvas.getContext('2d');
              ctx.font = '18px Arial';
              ctx.fillText('SecureSphere', 8, 30);
            </script>
          </body>
        </html>
      `, {
        headers: {
          'content-type': 'text/html'
        }
      });
    });
    smokeProtocolRegistered = true;
  }
}

async function createGuardedWindow(options = {}) {
  const guard = options.guard || createFingerprintGuard();
  guard.setEnabled(true);
  ensureSmokeProtocol();
  ensureFramePreload(guard);

  const win = new BrowserWindow({
    show: false,
    width: 1000,
    height: 800,
    webPreferences: {
      preload: path.join(__dirname, '..', 'src', 'browserPreloadV2.js'),
      additionalArguments: guard.getPreloadArguments(),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true
    }
  });

  await win.loadURL('about:blank');
  await installDocumentStartCanvasGuard(win, guard, {
    diagnostics: true
  });
  await win.loadURL(`privabrowse://${options.host || 'fingerprint-smoke'}/`);

  return win;
}

async function installDocumentStartCanvasGuard(win, guard, options = {}) {
  const source = createCdpCanvasGuardScript(guard.getProfile(), options);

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

  await win.webContents.debugger.sendCommand('Target.setAutoAttach', {
    autoAttach: true,
    waitForDebuggerOnStart: true,
    flatten: true
  });
  await win.webContents.debugger.sendCommand('Page.enable');
  await win.webContents.debugger.sendCommand(
    'Page.addScriptToEvaluateOnNewDocument',
    { source }
  );
}

async function getProtectedCanvasHash(win) {
  return win.webContents.executeJavaScript(`
    (() => {
      function hashString(value) {
        let hash = 2166136261;
        for (let i = 0; i < value.length; i += 1) {
          hash ^= value.charCodeAt(i);
          hash = Math.imul(hash, 16777619);
        }
        return (hash >>> 0).toString(16);
      }

      const canvas = document.getElementById('c');
      return hashString(canvas.toDataURL());
    })();
  `);
}

async function reloadAndWait(win) {
  await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      reject(new Error('Timed out waiting for reload.'));
    }, 10000);

    win.webContents.once('did-finish-load', () => {
      clearTimeout(timeout);
      resolve();
    });
    win.webContents.reload();
  });
}

async function runCanvasOutputChecks() {
  const firstGuard = createFingerprintGuard();
  firstGuard.setEnabled(true);
  ensureFramePreload(firstGuard, { replace: true });
  const firstWindow = await createGuardedWindow({
    guard: firstGuard,
    host: 'fingerprint-smoke'
  });
  const sameSessionA = await getProtectedCanvasHash(firstWindow);
  const sameSessionB = await getProtectedCanvasHash(firstWindow);

  await reloadAndWait(firstWindow);
  const reloadHash = await getProtectedCanvasHash(firstWindow);

  await firstWindow.loadURL('privabrowse://fingerprint-smoke-alt/');
  const differentOriginHash = await getProtectedCanvasHash(firstWindow);

  const secondGuard = createFingerprintGuard();
  secondGuard.setEnabled(true);
  ensureFramePreload(secondGuard, { replace: true });
  const secondWindow = await createGuardedWindow({
    guard: secondGuard,
    host: 'fingerprint-smoke'
  });
  const newSessionHash = await getProtectedCanvasHash(secondWindow);

  const report = {
    sameSessionA,
    sameSessionB,
    reloadHash,
    differentOriginHash,
    newSessionHash
  };

  firstWindow.destroy();
  secondWindow.destroy();

  return report;
}

async function runPageChecks(win) {
  return win.webContents.executeJavaScript(`
    (async () => {
      function hashString(value) {
        let hash = 2166136261;
        for (let i = 0; i < value.length; i += 1) {
          hash ^= value.charCodeAt(i);
          hash = Math.imul(hash, 16777619);
        }
        return (hash >>> 0).toString(16);
      }

      const canvas = document.getElementById('c');
      const canvasA = hashString(canvas.toDataURL());
      const canvasB = hashString(canvas.toDataURL());
      const glCanvas = document.createElement('canvas');
      const webgl = glCanvas.getContext('webgl');
      const webgl2 = glCanvas.getContext('webgl2');
      const audioMethod =
        typeof AnalyserNode === 'undefined'
          ? 'unavailable'
          : AnalyserNode.prototype.getFloatFrequencyData.name;
      const audioBufferMethod =
        typeof AudioBuffer === 'undefined'
          ? 'unavailable'
          : AudioBuffer.prototype.getChannelData.name;
      const geolocationPermission = navigator.permissions?.query
        ? await navigator.permissions.query({ name: 'geolocation' })
        : { state: 'unavailable' };
      const highEntropy = navigator.userAgentData
        ? await navigator.userAgentData.getHighEntropyValues([
            'architecture',
            'bitness',
            'platformVersion',
            'fullVersionList',
            'wow64'
          ])
        : null;
      const webgpuAdapter = navigator.gpu?.requestAdapter
        ? await navigator.gpu.requestAdapter()
        : null;
      let battery = {
        available: Boolean(navigator.getBattery),
        blocked: !navigator.getBattery,
        details: 'navigator.getBattery unavailable'
      };

      if (navigator.getBattery) {
        try {
          const batteryState = await navigator.getBattery();
          battery = {
            available: true,
            blocked: false,
            details: {
              charging: batteryState.charging,
              chargingTime: batteryState.chargingTime,
              dischargingTime: batteryState.dischargingTime,
              level: batteryState.level
            }
          };
        } catch (error) {
          battery = {
            available: true,
            blocked: true,
            details: {
              name: error.name,
              message: error.message
            }
          };
        }
      }
      const voices = speechSynthesis?.getVoices
        ? speechSynthesis.getVoices().map((voice) => ({
            name: voice.name,
            lang: voice.lang,
            localService: voice.localService,
            default: voice.default
          }))
        : [];
      const speechNormalized = voices.length > 0 &&
        voices.every((voice) =>
          String(voice.name || '').startsWith('SecureSphere') &&
          String(voice.lang || '').startsWith('en') &&
          voice.localService === false
        );
      const now = new Date();
      const dateString = now.toString();
      const timeString = now.toTimeString();
      const localeString = now.toLocaleString();
      const localeDateString = now.toLocaleDateString();
      const localeTimeString = now.toLocaleTimeString();
      const intlTimeZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
      const timezoneCoherent =
        intlTimeZone === 'UTC' &&
        now.getTimezoneOffset() === 0 &&
        dateString.includes('GMT+0000') &&
        timeString.includes('GMT+0000') &&
        !dateString.includes('GMT+0530') &&
        !timeString.includes('GMT+0530');

      return {
        guardInstalled: Boolean(window.__secureSphereFingerprintGuardV2),
        requireType: typeof require,
        nodeProcessType: typeof process,
        userAgent: navigator.userAgent,
        platform: navigator.platform,
        language: navigator.language,
        languages: navigator.languages,
        hardwareConcurrency: navigator.hardwareConcurrency,
        deviceMemory: navigator.deviceMemory,
        webdriver: navigator.webdriver,
        gpc: navigator.globalPrivacyControl,
        dnt: navigator.doNotTrack,
        clientHints: highEntropy,
        screen: {
          width: screen.width,
          height: screen.height,
          colorDepth: screen.colorDepth,
          pixelDepth: screen.pixelDepth,
          dpr: devicePixelRatio
        },
        timezone: intlTimeZone,
        offset: now.getTimezoneOffset(),
        dateString,
        timeString,
        localeString,
        localeDateString,
        localeTimeString,
        timezoneCoherent,
        canvasStable: canvasA === canvasB,
        webglVendor: webgl ? webgl.getParameter(0x9245) : 'unavailable',
        webglRenderer: webgl ? webgl.getParameter(0x9246) : 'unavailable',
        webgl2Vendor: webgl2 ? webgl2.getParameter(0x9245) : 'unavailable',
        webgl2Renderer: webgl2 ? webgl2.getParameter(0x9246) : 'unavailable',
        audioMethod,
        audioBufferMethod,
        webgpuLimited: !webgpuAdapter,
        battery,
        voices,
        speechNormalized,
        networkInfo: navigator.connection
          ? {
              downlink: navigator.connection.downlink,
              effectiveType: navigator.connection.effectiveType,
              rtt: navigator.connection.rtt,
              saveData: navigator.connection.saveData
            }
          : null,
        permissionState: geolocationPermission.state,
        mediaDevices: Boolean(navigator.mediaDevices?.enumerateDevices)
      };
    })();
  `);
}

async function runFrameCanvasChecks(win) {
  return win.webContents.executeJavaScript(`
    new Promise((resolve, reject) => {
      const reports = [];
      const deadline = Date.now() + 10000;

      function onMessage(event) {
        if (event.data?.source !== 'securesphere-frame-canvas-test') {
          return;
        }

        reports.push(event.data);

        if (reports.length >= 2) {
          window.removeEventListener('message', onMessage);
          resolve(reports);
        }
      }

      window.addEventListener('message', onMessage);

      for (const frame of document.querySelectorAll('iframe')) {
        frame.contentWindow?.postMessage('securesphere-report-canvas', '*');
      }

      function checkTimeout() {
        if (reports.length >= 2) {
          window.removeEventListener('message', onMessage);
          resolve(reports);
          return;
        }

        if (Date.now() > deadline) {
          window.removeEventListener('message', onMessage);
          reject(new Error('Timed out waiting for iframe canvas reports.'));
          return;
        }

        setTimeout(checkTimeout, 100);
      }

      checkTimeout();
    });
  `);
}

async function runSelfTestUiCheck(win) {
  await win.loadURL('privabrowse://fingerprint-test/');

  return win.webContents.executeJavaScript(`
    new Promise((resolve, reject) => {
      const deadline = Date.now() + 10000;

      function check() {
        const complete =
          document.querySelector('#summaryStatus')?.textContent === 'Complete';
        const cards = document.querySelectorAll('.result-card').length;

        if (complete && cards >= 12) {
          resolve({
            complete,
            cards,
            title: document.title,
            heading: document.querySelector('h1')?.textContent,
            fingerprintButtonText:
              document.querySelector('#runFullTest')?.textContent
          });
          return;
        }

        if (Date.now() > deadline) {
          reject(new Error('Fingerprint self-test UI did not complete.'));
          return;
        }

        setTimeout(check, 100);
      }

      check();
    });
  `);
}

async function run() {
  await app.whenReady();

  const win = await createGuardedWindow();
  const report = await runPageChecks(win);
  const frameReports = await runFrameCanvasChecks(win);
  const canvasOutputReport = await runCanvasOutputChecks();

  console.log(JSON.stringify(report, null, 2));
  console.log(JSON.stringify(frameReports, null, 2));
  console.log(JSON.stringify(canvasOutputReport, null, 2));

  assert(report.guardInstalled, 'V2 guard did not install.');
  assert(report.requireType === 'undefined', 'Node require leaked to top page JavaScript.');
  assert(report.nodeProcessType === 'undefined', 'Node process leaked to top page JavaScript.');
  assert(report.platform === 'Win32', 'navigator.platform was not normalized.');
  assert(report.language === 'en-US', 'navigator.language was not normalized.');
  assert(
    JSON.stringify(report.languages) === JSON.stringify(['en-US', 'en']),
    'navigator.languages was not normalized.'
  );
  assert(report.hardwareConcurrency === 4, 'hardwareConcurrency was not normalized.');
  assert(
    typeof report.deviceMemory === 'undefined' || report.deviceMemory === 4,
    'deviceMemory was not normalized when exposed.'
  );
  assert(report.webdriver === false, 'webdriver was not hidden.');
  assert(report.gpc === true, 'Global Privacy Control was not exposed.');
  assert(report.dnt === '1', 'DNT was not normalized.');
  assert(
    !report.clientHints || report.clientHints.platform === 'Windows',
    'Client Hints platform mismatch.'
  );
  assert(report.screen.width === 1920, 'screen.width was not normalized.');
  assert(report.screen.height === 1080, 'screen.height was not normalized.');
  assert(report.screen.colorDepth === 24, 'colorDepth was not normalized.');
  assert(report.timezone === 'UTC', 'Intl timezone was not normalized.');
  assert(report.offset === 0, 'Date timezone offset was not normalized.');
  assert(report.timezoneCoherent, 'Date string timezone representation contradicts Intl.');
  assert(report.canvasStable, 'Canvas randomization was not stable within the page.');
  assert(frameReports.length >= 2, 'Iframe canvas reports were not collected.');

  for (const frameReport of frameReports) {
    assert(frameReport.installed, `V2 guard was not installed in ${frameReport.href}.`);
    assert(
      frameReport.toDataURLName === 'protectedToDataURL',
      `toDataURL was not protected in ${frameReport.href}.`
    );
    assert(
      frameReport.requireType === 'undefined',
      `Node require leaked to frame page JavaScript in ${frameReport.href}.`
    );
    assert(
      frameReport.nodeProcessType === 'undefined',
      `Node process leaked to frame page JavaScript in ${frameReport.href}.`
    );
    assert(frameReport.width === 220, 'BrowserLeaks-pattern iframe width changed.');
    assert(frameReport.height === 30, 'BrowserLeaks-pattern iframe height changed.');
  }

  const sameOriginFrame = frameReports.find((item) =>
    item.href.startsWith('privabrowse://fingerprint-smoke/')
  );
  const crossOriginFrame = frameReports.find((item) =>
    item.href.startsWith('privabrowse://fingerprint-smoke-alt/')
  );

  assert(sameOriginFrame, 'Same-origin iframe report missing.');
  assert(crossOriginFrame, 'Cross-origin iframe report missing.');
  assert(
    sameOriginFrame.hash !== crossOriginFrame.hash,
    'Same-origin and cross-origin iframe canvas hashes should differ.'
  );
  assert(
    canvasOutputReport.sameSessionA === canvasOutputReport.sameSessionB,
    'Canvas export changed within the same page/session.'
  );
  assert(
    canvasOutputReport.sameSessionA === canvasOutputReport.reloadHash,
    'Canvas export changed after reload in the same session.'
  );
  assert(
    canvasOutputReport.sameSessionA !== canvasOutputReport.newSessionHash,
    'Canvas export did not change with a new session secret.'
  );
  assert(
    canvasOutputReport.sameSessionA !== canvasOutputReport.differentOriginHash,
    'Canvas export did not change for a different origin.'
  );
  assert(report.webglVendor === 'Google Inc. (Intel)', 'WebGL vendor mismatch.');
  assert(
    report.webglRenderer === 'ANGLE (Intel, Intel(R) UHD Graphics, D3D11)',
    'WebGL renderer mismatch.'
  );
  if (report.webgl2Vendor !== 'unavailable') {
    assert(report.webgl2Vendor === 'Google Inc. (Intel)', 'WebGL2 vendor mismatch.');
    assert(
      report.webgl2Renderer === 'ANGLE (Intel, Intel(R) UHD Graphics, D3D11)',
      'WebGL2 renderer mismatch.'
    );
  }
  assert(
    report.audioMethod === 'protectedGetFloatFrequencyData',
    'AnalyserNode was not protected.'
  );
  assert(
    report.audioBufferMethod === 'getChannelData',
    'AudioBuffer.getChannelData was unexpectedly patched.'
  );
  assert(report.webgpuLimited, 'WebGPU was not limited.');
  assert(report.battery.blocked, 'Battery API exposed real battery state.');
  assert(report.speechNormalized, 'Speech voices were not normalized.');
  assert(
    !report.networkInfo ||
      (
        report.networkInfo.downlink === 10 &&
        report.networkInfo.effectiveType === '4g' &&
        report.networkInfo.rtt === 50 &&
        report.networkInfo.saveData === false
      ),
    'Network Information API was not normalized.'
  );
  assert(report.permissionState === 'denied', 'Geolocation permission was not controlled.');

  const uiReport = await runSelfTestUiCheck(win);
  console.log(JSON.stringify(uiReport, null, 2));

  assert(
    uiReport.title === 'SecureSphere Fingerprint Guard',
    'Self-test UI title mismatch.'
  );
  assert(
    uiReport.heading === 'Local Privacy Self-Test',
    'Self-test UI heading mismatch.'
  );
  assert(uiReport.cards >= 12, 'Self-test UI did not render enough category cards.');

  console.log('Electron fingerprint smoke test passed.');

  win.destroy();
  app.quit();
}

run().catch((error) => {
  console.error(error);
  app.exit(1);
});
