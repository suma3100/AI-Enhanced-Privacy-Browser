const { app, BrowserWindow, session } = require('electron');

const {
  createFingerprintGuard
} = require('../src/features/fingerprinting/guard/fingerprintGuard');
const {
  createCdpCanvasGuardScript
} = require('../src/features/fingerprinting/guard/cdpCanvasGuard');

const LOAD_TIMEOUT_MS = 60000;
const TARGETS = [
  'https://browserleaks.com/javascript',
  'https://browserleaks.com/features'
];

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

app.on('window-all-closed', () => {});

function skip(reason) {
  console.log('SecureSphere broad external consistency validation');
  console.log(`SKIPPED: ${reason}`);
  app.exit(0);
}

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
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

async function installDocumentStartGuard(win, guard) {
  const source = createCdpCanvasGuardScript(guard.getProfile());

  if (!win.webContents.debugger.isAttached()) {
    win.webContents.debugger.attach('1.3');
  }

  await win.webContents.debugger.sendCommand('Page.enable');
  await win.webContents.debugger.sendCommand(
    'Page.addScriptToEvaluateOnNewDocument',
    { source }
  );
}

async function createGuardedWindow() {
  const guard = createFingerprintGuard();
  guard.setEnabled(true);
  const profile = guard.getProfile();
  configureHeaders(profile);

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

  try {
    await win.loadURL('about:blank');
  } catch (error) {
    if (!String(error.message || '').includes('ERR_FAILED')) {
      throw error;
    }
  }

  win.webContents.setUserAgent(profile.userAgent);
  await installDocumentStartGuard(win, guard);

  return { win, profile };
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

async function collectProbe(win) {
  return win.webContents.executeJavaScript(`
    (async () => {
      const now = new Date();
      const highEntropy = navigator.userAgentData
        ? await navigator.userAgentData.getHighEntropyValues([
            'architecture',
            'bitness',
            'platformVersion',
            'fullVersionList',
            'wow64',
            'model'
          ])
        : null;
      const permissions = {};

      for (const name of ['geolocation', 'camera', 'microphone', 'notifications', 'midi']) {
        if (!navigator.permissions?.query) {
          permissions[name] = 'unavailable';
          continue;
        }
        try {
          permissions[name] = (await navigator.permissions.query({ name })).state;
        } catch (error) {
          permissions[name] = error.name;
        }
      }

      let geolocation = { blocked: true, result: 'unavailable' };
      if (navigator.geolocation?.getCurrentPosition) {
        geolocation = await new Promise((resolve) => {
          navigator.geolocation.getCurrentPosition(
            () => resolve({ blocked: false, result: 'resolved' }),
            (error) => resolve({
              blocked: true,
              result: 'rejected',
              code: error.code,
              message: error.message
            }),
            { timeout: 1000 }
          );
        });
      }

      let battery = { blocked: true, result: 'unavailable' };
      if (navigator.getBattery) {
        try {
          battery = {
            blocked: false,
            result: await navigator.getBattery()
          };
        } catch (error) {
          battery = {
            blocked: true,
            result: 'rejected',
            name: error.name,
            message: error.message
          };
        }
      }

      const devices = navigator.mediaDevices?.enumerateDevices
        ? await navigator.mediaDevices.enumerateDevices()
        : [];
      const webgpuAdapter = navigator.gpu?.requestAdapter
        ? await navigator.gpu.requestAdapter()
        : null;
      const voices = speechSynthesis?.getVoices
        ? speechSynthesis.getVoices().map((voice) => ({
            name: voice.name,
            lang: voice.lang,
            localService: voice.localService,
            default: voice.default
          }))
        : [];

      return {
        url: location.href,
        title: document.title,
        guardInstalled: Boolean(window.__secureSphereFingerprintGuardV2),
        requireType: typeof require,
        processType: typeof process,
        navigator: {
          userAgent: navigator.userAgent,
          appVersion: navigator.appVersion,
          platform: navigator.platform,
          language: navigator.language,
          languages: navigator.languages,
          hardwareConcurrency: navigator.hardwareConcurrency,
          deviceMemory: navigator.deviceMemory,
          webdriver: navigator.webdriver,
          dnt: navigator.doNotTrack,
          gpc: navigator.globalPrivacyControl
        },
        clientHints: highEntropy,
        screen: {
          width: screen.width,
          height: screen.height,
          availWidth: screen.availWidth,
          availHeight: screen.availHeight,
          colorDepth: screen.colorDepth,
          pixelDepth: screen.pixelDepth,
          dpr: devicePixelRatio,
          orientationType: screen.orientation?.type,
          resolution1dppx: matchMedia('(resolution: 1dppx)').matches,
          minWidth1920: matchMedia('(min-device-width: 1920px)').matches
        },
        timezone: {
          intl: Intl.DateTimeFormat().resolvedOptions().timeZone,
          offset: now.getTimezoneOffset(),
          dateString: now.toString(),
          timeString: now.toTimeString(),
          localeString: now.toLocaleString()
        },
        permissions,
        geolocation,
        battery,
        mediaDevices: {
          count: devices.length,
          labeled: devices.filter((device) => device.label).length,
          ids: devices.map((device) => ({
            kind: device.kind,
            label: device.label,
            deviceId: device.deviceId,
            groupId: device.groupId
          }))
        },
        networkInfo: navigator.connection
          ? {
              downlink: navigator.connection.downlink,
              downlinkMax: navigator.connection.downlinkMax,
              effectiveType: navigator.connection.effectiveType,
              rtt: navigator.connection.rtt,
              saveData: navigator.connection.saveData,
              type: navigator.connection.type
            }
          : null,
        speech: voices,
        webgpuAdapterExposed: Boolean(webgpuAdapter),
        gamepads: navigator.getGamepads
          ? Array.from(navigator.getGamepads()).map((item) => item && item.id)
          : 'unavailable',
        deviceApis: {
          bluetooth: 'bluetooth' in navigator,
          usb: 'usb' in navigator,
          serial: 'serial' in navigator,
          hid: 'hid' in navigator,
          deviceMotion: 'DeviceMotionEvent' in window,
          deviceOrientation: 'DeviceOrientationEvent' in window
        }
      };
    })();
  `);
}

function validateProbe(report, profile) {
  const issues = [];
  const chromeMajor = String(profile.chromiumMajor);

  if (!report.guardInstalled) issues.push('Fingerprint guard marker missing.');
  if (report.requireType !== 'undefined') issues.push('Node require leaked.');
  if (report.processType !== 'undefined') issues.push('Node process leaked.');
  if (!report.navigator.userAgent.includes(`Chrome/${chromeMajor}.0.0.0`)) {
    issues.push('User-Agent does not match normalized Chrome major.');
  }
  if (report.navigator.platform !== 'Win32') issues.push('platform mismatch.');
  if (report.navigator.language !== 'en-US') issues.push('language mismatch.');
  if (JSON.stringify(report.navigator.languages) !== JSON.stringify(['en-US', 'en'])) {
    issues.push('languages mismatch.');
  }
  if (report.navigator.hardwareConcurrency !== 4) {
    issues.push('hardwareConcurrency mismatch.');
  }
  if (
    typeof report.navigator.deviceMemory !== 'undefined' &&
    report.navigator.deviceMemory !== 4
  ) {
    issues.push('deviceMemory mismatch.');
  }
  if (report.navigator.webdriver !== false) issues.push('webdriver leak.');
  if (report.navigator.dnt !== '1') issues.push('DNT mismatch.');
  if (report.navigator.gpc !== true) issues.push('GPC mismatch.');
  if (report.clientHints?.platform !== 'Windows') issues.push('CH platform mismatch.');
  if (report.clientHints?.architecture !== 'x86') issues.push('CH architecture mismatch.');
  if (report.clientHints?.bitness !== '64') issues.push('CH bitness mismatch.');
  if (report.clientHints?.fullVersionList?.[0]?.version !== `${chromeMajor}.0.0.0`) {
    issues.push('CH full version mismatch.');
  }
  if (report.screen.width !== 1920 || report.screen.height !== 1080) {
    issues.push('screen size mismatch.');
  }
  if (report.screen.availWidth !== 1920 || report.screen.availHeight !== 1040) {
    issues.push('available screen mismatch.');
  }
  if (report.screen.colorDepth !== 24 || report.screen.pixelDepth !== 24) {
    issues.push('screen depth mismatch.');
  }
  if (report.screen.dpr !== 1 || !report.screen.resolution1dppx) {
    issues.push('DPR / CSS resolution mismatch.');
  }
  if (
    report.timezone.intl !== 'UTC' ||
    report.timezone.offset !== 0 ||
    !report.timezone.dateString.includes('GMT+0000') ||
    !report.timezone.timeString.includes('GMT+0000')
  ) {
    issues.push('timezone mismatch.');
  }
  if (report.permissions.geolocation !== 'denied') {
    issues.push('geolocation permission mismatch.');
  }
  if (!report.geolocation.blocked) issues.push('geolocation resolved.');
  if (!report.battery.blocked) issues.push('battery exposed values.');
  if (report.mediaDevices.labeled > 0) issues.push('media labels exposed.');
  if (
    report.networkInfo &&
    (
      report.networkInfo.downlink !== 10 ||
      report.networkInfo.effectiveType !== '4g' ||
      report.networkInfo.rtt !== 50 ||
      report.networkInfo.saveData !== false
    )
  ) {
    issues.push('Network Information mismatch.');
  }
  if (
    report.speech.length > 0 &&
    !report.speech.every((voice) =>
      String(voice.name).startsWith('SecureSphere') &&
      voice.localService === false
    )
  ) {
    issues.push('native speech voice leaked.');
  }
  if (report.webgpuAdapterExposed) issues.push('WebGPU adapter exposed.');
  if (Array.isArray(report.gamepads) && report.gamepads.some(Boolean)) {
    issues.push('gamepad IDs exposed.');
  }
  for (const api of ['bluetooth', 'usb', 'serial', 'hid']) {
    if (report.deviceApis[api]) {
      issues.push(`${api} API exposed.`);
    }
  }

  return issues;
}

async function run() {
  await app.whenReady();
  console.log('SecureSphere broad external consistency validation');

  const { win, profile } = await createGuardedWindow();
  const reports = [];

  try {
    for (const url of TARGETS) {
      try {
        await loadWithTimeout(win, url);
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

      reports.push(await collectProbe(win));
    }
  } finally {
    win.destroy();
  }

  const issues = reports.flatMap((report) =>
    validateProbe(report, profile).map((issue) => ({
      url: report.url,
      issue
    }))
  );

  console.log(JSON.stringify({ reports, issues }, null, 2));

  assert(issues.length === 0, `External consistency issues: ${JSON.stringify(issues)}`);
  console.log('SecureSphere broad external consistency validation: PASS');
  app.quit();
}

run().catch((error) => {
  console.error(error);
  app.exit(1);
});
