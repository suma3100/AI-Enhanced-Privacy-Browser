const path = require('path');
const { app, BrowserWindow, protocol } = require('electron');

const {
  createFingerprintGuard
} = require('../src/features/fingerprinting/guard/fingerprintGuard');
const {
  createCdpCanvasGuardScript
} = require('../src/features/fingerprinting/guard/cdpCanvasGuard');

app.commandLine.appendSwitch(
  'disable-features',
  'WebGPU,WebGPUService,BatteryStatus,NetworkInformation'
);
app.commandLine.appendSwitch(
  'force-webrtc-ip-handling-policy',
  'disable_non_proxied_udp'
);

app.on('window-all-closed', () => {});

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

function hashString(value) {
  let hash = 2166136261;

  for (let i = 0; i < value.length; i += 1) {
    hash ^= value.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }

  return (hash >>> 0).toString(16);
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

function registerProtocol() {
  protocol.handle('privabrowse', (request) => {
    const parsed = new URL(request.url);

    if (parsed.hostname !== 'audio-fingerprint') {
      return new Response('Not found', { status: 404 });
    }

    return new Response(`
      <!doctype html>
      <html>
        <body>
          <button id="ready">ready</button>
        </body>
      </html>
    `, {
      headers: {
        'content-type': 'text/html'
      }
    });
  });
}

async function createGuardedWindow() {
  const guard = createFingerprintGuard();
  guard.setEnabled(true);

  const win = new BrowserWindow({
    show: false,
    width: 800,
    height: 600,
    webPreferences: {
      preload: path.join(__dirname, '..', 'src', 'browserPreloadV2.js'),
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

  await installDocumentStartGuard(win, guard);
  await win.loadURL('privabrowse://audio-fingerprint/');

  return win;
}

async function collectAudioReport(win) {
  return win.webContents.executeJavaScript(`
    (async () => {
      const hashString = ${hashString.toString()};
      const AudioContextClass = window.AudioContext || window.webkitAudioContext;

      if (!AudioContextClass) {
        return { available: false };
      }

      const context = new AudioContextClass();
      const oscillator = context.createOscillator();
      const analyser = context.createAnalyser();
      const gain = context.createGain();

      gain.gain.value = 0;
      oscillator.type = 'triangle';
      oscillator.frequency.value = 440;
      oscillator.connect(analyser);
      analyser.connect(gain);
      gain.connect(context.destination);
      oscillator.start();

      const floatFrequencyA = new Float32Array(analyser.frequencyBinCount);
      const floatFrequencyB = new Float32Array(analyser.frequencyBinCount);
      const byteFrequency = new Uint8Array(analyser.frequencyBinCount);
      const floatTime = new Float32Array(analyser.fftSize);
      const byteTime = new Uint8Array(analyser.fftSize);

      analyser.getFloatFrequencyData(floatFrequencyA);
      analyser.getFloatFrequencyData(floatFrequencyB);
      analyser.getByteFrequencyData(byteFrequency);
      analyser.getFloatTimeDomainData(floatTime);
      analyser.getByteTimeDomainData(byteTime);
      oscillator.stop();
      await context.close();

      const buffer = new AudioBuffer({
        length: 16,
        numberOfChannels: 1,
        sampleRate: 44100
      });
      const channelA = buffer.getChannelData(0);
      channelA[0] = 0.25;
      const channelB = buffer.getChannelData(0);
      const bufferNativeSemantics =
        channelA === channelB && channelB[0] === 0.25;

      return {
        available: true,
        guardInstalled: Boolean(window.__secureSphereFingerprintGuardV2),
        requireType: typeof require,
        processType: typeof process,
        analyserMethods: {
          getFloatFrequencyData: AnalyserNode.prototype.getFloatFrequencyData.name,
          getByteFrequencyData: AnalyserNode.prototype.getByteFrequencyData.name,
          getFloatTimeDomainData: AnalyserNode.prototype.getFloatTimeDomainData.name,
          getByteTimeDomainData: AnalyserNode.prototype.getByteTimeDomainData.name
        },
        audioBufferMethod: AudioBuffer.prototype.getChannelData.name,
        bufferNativeSemantics,
        hashes: {
          floatFrequencyA: hashString(Array.from(floatFrequencyA).join(',')),
          floatFrequencyB: hashString(Array.from(floatFrequencyB).join(',')),
          byteFrequency: hashString(Array.from(byteFrequency).join(',')),
          floatTime: hashString(Array.from(floatTime).join(',')),
          byteTime: hashString(Array.from(byteTime).join(','))
        },
        nonZeroReadout:
          Array.from(byteTime.slice(0, 96)).some((value) => value !== 128) ||
          Array.from(floatTime.slice(0, 96)).some((value) => value !== 0)
      };
    })();
  `);
}

async function run() {
  await app.whenReady();
  registerProtocol();

  const firstWindow = await createGuardedWindow();
  const firstA = await collectAudioReport(firstWindow);
  const firstB = await collectAudioReport(firstWindow);
  firstWindow.destroy();

  const secondWindow = await createGuardedWindow();
  const second = await collectAudioReport(secondWindow);
  secondWindow.destroy();

  const sameSessionStable =
    firstA.hashes.floatFrequencyA === firstA.hashes.floatFrequencyB &&
    firstA.hashes.floatFrequencyA === firstB.hashes.floatFrequencyA;
  const methodsProtected = Object.values(firstA.analyserMethods || {})
    .every((name) => String(name).startsWith('protected'));
  const crossSessionDifferent =
    firstA.hashes.floatFrequencyA !== second.hashes.floatFrequencyA ||
    firstA.hashes.byteTime !== second.hashes.byteTime;

  console.log('SecureSphere Audio validation');
  console.log(JSON.stringify({
    firstA,
    firstB,
    second,
    sameSessionStable,
    crossSessionDifferent,
    methodsProtected
  }, null, 2));

  assert(firstA.available, 'Web Audio API unavailable.');
  assert(firstA.guardInstalled, 'Fingerprint guard not installed.');
  assert(firstA.requireType === 'undefined', 'Node require leaked.');
  assert(firstA.processType === 'undefined', 'Node process leaked.');
  assert(methodsProtected, 'AnalyserNode readout methods are not protected.');
  assert(
    firstA.audioBufferMethod === 'getChannelData',
    'AudioBuffer.getChannelData should remain native.'
  );
  assert(
    firstA.bufferNativeSemantics,
    'AudioBuffer channel data semantics changed.'
  );
  assert(sameSessionStable, 'Audio readout changed within one session.');
  assert(
    crossSessionDifferent,
    'Audio readout did not change across SecureSphere sessions.'
  );

  console.log('SecureSphere Audio validation: PASS');
  app.quit();
}

run().catch((error) => {
  console.error(error);
  app.exit(1);
});
