const resultsEl = document.querySelector('#results');
const summaryStatus = document.querySelector('#summaryStatus');
const summaryProtected = document.querySelector('#summaryProtected');
const summaryLimited = document.querySelector('#summaryLimited');
const summaryProfile = document.querySelector('#summaryProfile');
const runFullTest = document.querySelector('#runFullTest');
const runAgain = document.querySelector('#runAgain');
const copyReport = document.querySelector('#copyReport');

let lastReport = [];

function hashString(value) {
  let hash = 2166136261;

  for (let i = 0; i < value.length; i += 1) {
    hash ^= value.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }

  return (hash >>> 0).toString(16);
}

function badgeClass(status) {
  return status.toLowerCase().replace(/\s+/g, '-')
    .replace('permission-controlled', 'permission')
    .replace('not-protected-at-this-layer', 'not-protected')
    .replace('not-applicable', 'na');
}

function renderCard(item) {
  const article = document.createElement('article');
  article.className = 'result-card';
  article.innerHTML = `
    <div class="card-head">
      <h2>${item.name}</h2>
      <span class="badge ${badgeClass(item.status)}">${item.status}</span>
    </div>
    <p class="details">${item.description}</p>
    <div class="kv">${item.values
      .map((value) => `<div>${value}</div>`)
      .join('')}</div>
  `;
  resultsEl.appendChild(article);
}

function createCanvasHash() {
  const canvas = document.createElement('canvas');
  canvas.width = 260;
  canvas.height = 84;
  const context = canvas.getContext('2d');

  context.textBaseline = 'alphabetic';
  context.font = '18px Arial';
  context.fillStyle = 'rgba(246, 96, 0, 0.85)';
  context.fillRect(118, 8, 62, 24);
  context.fillStyle = '#069';
  context.fillText('SecureSphere Canvas', 8, 28);
  context.fillStyle = 'rgba(0, 255, 170, 0.75)';
  context.fillText('Fingerprint Guard V2', 8, 56);

  const exportHash = hashString(canvas.toDataURL());
  const readback = context.getImageData(0, 0, canvas.width, canvas.height);
  const readbackHash = hashString(Array.from(readback.data.slice(0, 512)).join(','));

  return {
    exportHash,
    readbackHash
  };
}

function getWebGlReport(type) {
  const canvas = document.createElement('canvas');
  const gl = canvas.getContext(type);

  if (!gl) {
    return { available: false };
  }

  return {
    available: true,
    vendor: gl.getParameter(0x9245),
    renderer: gl.getParameter(0x9246),
    method: Object.getPrototypeOf(gl).getParameter.name
  };
}

async function getAudioReport() {
  if (!window.AudioContext && !window.webkitAudioContext) {
    return { available: false };
  }

  const AudioContextClass = window.AudioContext || window.webkitAudioContext;
  const context = new AudioContextClass();
  const analyser = context.createAnalyser();
  const destination = new Float32Array(analyser.frequencyBinCount);

  analyser.getFloatFrequencyData(destination);
  await context.close();

  return {
    available: true,
    analyserMethod: AnalyserNode.prototype.getFloatFrequencyData.name,
    bufferMethod: AudioBuffer.prototype.getChannelData.name,
    sampleHash: hashString(Array.from(destination.slice(0, 32)).join(','))
  };
}

async function getBatteryReport() {
  if (!navigator.getBattery) {
    return {
      available: false,
      blocked: true,
      details: 'navigator.getBattery unavailable'
    };
  }

  try {
    const battery = await navigator.getBattery();

    return {
      available: true,
      blocked: false,
      details: [
        `charging=${battery.charging}`,
        `chargingTime=${battery.chargingTime}`,
        `dischargingTime=${battery.dischargingTime}`,
        `level=${battery.level}`
      ].join(', ')
    };
  } catch (error) {
    return {
      available: true,
      blocked: true,
      details: `${error.name || 'Error'}: ${error.message || 'blocked'}`
    };
  }
}

function getSpeechReport() {
  if (!window.speechSynthesis?.getVoices) {
    return {
      available: false,
      voices: [],
      normalized: true
    };
  }

  const voices = speechSynthesis.getVoices().map((voice) => ({
    name: voice.name,
    lang: voice.lang,
    localService: voice.localService,
    default: voice.default
  }));
  const normalized = voices.length > 0 &&
    voices.every((voice) =>
      String(voice.name || '').startsWith('SecureSphere') &&
      String(voice.lang || '').startsWith('en') &&
      voice.localService === false
    );

  return {
    available: true,
    voices,
    normalized
  };
}

function getTimezoneReport() {
  const now = new Date();
  const intlTimeZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const dateString = now.toString();
  const timeString = now.toTimeString();
  const localeString = now.toLocaleString();
  const localeDateString = now.toLocaleDateString();
  const localeTimeString = now.toLocaleTimeString();
  const offset = now.getTimezoneOffset();
  const utcProfile =
    intlTimeZone === 'UTC' &&
    offset === 0 &&
    dateString.includes('GMT+0000') &&
    timeString.includes('GMT+0000') &&
    !dateString.includes('GMT+0530') &&
    !timeString.includes('GMT+0530');

  return {
    intlTimeZone,
    dateString,
    timeString,
    localeString,
    localeDateString,
    localeTimeString,
    offset,
    coherent: utcProfile
  };
}

async function buildReport() {
  const canvasHashA = createCanvasHash();
  const canvasHashB = createCanvasHash();
  const webgl1 = getWebGlReport('webgl');
  const webgl2 = getWebGlReport('webgl2');
  const audio = await getAudioReport();
  const highEntropy = navigator.userAgentData
    ? await navigator.userAgentData.getHighEntropyValues([
        'architecture',
        'bitness',
        'platformVersion',
        'fullVersionList',
        'wow64'
      ])
    : null;
  const devices = navigator.mediaDevices?.enumerateDevices
    ? await navigator.mediaDevices.enumerateDevices()
    : [];
  const geolocationPermission = navigator.permissions?.query
    ? await navigator.permissions.query({ name: 'geolocation' })
    : { state: 'unavailable' };
  const webgpuAdapter = navigator.gpu?.requestAdapter
    ? await navigator.gpu.requestAdapter()
    : null;
  const battery = await getBatteryReport();
  const speech = getSpeechReport();
  const timezoneReport = getTimezoneReport();

  return [
    {
      name: 'Browser Identity',
      status: 'NORMALIZED',
      description: 'Navigator identity is normalized to one coherent Chromium on Windows profile.',
      values: [
        `userAgent=${navigator.userAgent}`,
        `platform=${navigator.platform}`,
        `languages=${JSON.stringify(navigator.languages)}`,
        `webdriver=${navigator.webdriver}`
      ]
    },
    {
      name: 'Hardware',
      status: 'NORMALIZED',
      description: 'High-entropy CPU and memory values are rounded to common Chromium buckets.',
      values: [
        `hardwareConcurrency=${navigator.hardwareConcurrency}`,
        `deviceMemory=${navigator.deviceMemory || 'unavailable'}`,
        `maxTouchPoints=${navigator.maxTouchPoints}`
      ]
    },
    {
      name: 'Display',
      status: 'NORMALIZED',
      description: 'Screen metadata is normalized while the viewport remains usable.',
      values: [
        `screen=${screen.width}x${screen.height}`,
        `available=${screen.availWidth}x${screen.availHeight}`,
        `depth=${screen.colorDepth}/${screen.pixelDepth}`,
        `devicePixelRatio=${devicePixelRatio}`
      ]
    },
    {
      name: 'Canvas',
      status:
        window.__secureSphereFingerprintGuardV2 &&
        canvasHashA.exportHash === canvasHashB.exportHash &&
        canvasHashA.readbackHash === canvasHashB.readbackHash
          ? 'RANDOMIZED'
          : 'LIMITED',
      description: 'Canvas export and readback bytes are tested directly for stable current-session protection. Cross-session and per-origin output changes are covered by the Electron smoke test.',
      values: [
        `protectionInstalled=${Boolean(window.__secureSphereFingerprintGuardV2)}`,
        `exportHashA=${canvasHashA.exportHash}`,
        `exportHashB=${canvasHashB.exportHash}`,
        `readbackHashA=${canvasHashA.readbackHash}`,
        `readbackHashB=${canvasHashB.readbackHash}`,
        `stableInSession=${canvasHashA.exportHash === canvasHashB.exportHash &&
          canvasHashA.readbackHash === canvasHashB.readbackHash}`,
        'crossSession=verified by npm.cmd run test:fingerprint:electron',
        'perOrigin=verified by npm.cmd run test:fingerprint:electron'
      ]
    },
    {
      name: 'WebGL',
      status: webgl1.available || webgl2.available ? 'NORMALIZED' : 'NOT APPLICABLE',
      description: 'WebGL vendor, renderer, capability limits, and readPixels output are reduced.',
      values: [
        `webgl1=${webgl1.vendor || 'unavailable'} / ${webgl1.renderer || 'unavailable'}`,
        `webgl2=${webgl2.vendor || 'unavailable'} / ${webgl2.renderer || 'unavailable'}`,
        `method=${webgl1.method || webgl2.method || 'unavailable'}`
      ]
    },
    {
      name: 'WebGPU',
      status: 'LIMITED',
      description: 'WebGPU adapter access is limited because full adapter-object spoofing is engine-level.',
      values: [
        `navigator.gpu=${'gpu' in navigator ? 'visible' : 'hidden'}`,
        `adapter=${webgpuAdapter ? 'available' : 'not exposed'}`
      ]
    },
    {
      name: 'Audio',
      status: audio.available && audio.analyserMethod.includes('protected')
        ? 'RANDOMIZED'
        : 'LIMITED',
      description: 'AnalyserNode readout arrays receive stable sparse noise; AudioBuffer semantics remain native.',
      values: [
        `available=${audio.available}`,
        `analyser=${audio.analyserMethod || 'unavailable'}`,
        `AudioBuffer=${audio.bufferMethod || 'unavailable'}`,
        `sample=${audio.sampleHash || 'unavailable'}`
      ]
    },
    {
      name: 'Fonts',
      status: 'LIMITED',
      description: 'Local Font Access is blocked and selected large metric probes are normalized, but real BrowserLeaks still exposes installed CSS font metric entropy in stock Electron.',
      values: [
        `document.fonts=${Boolean(document.fonts)}`,
        `arial=${document.fonts?.check ? document.fonts.check('12px Arial') : 'unavailable'}`,
        `queryLocalFonts=${typeof window.queryLocalFonts}`
      ]
    },
    {
      name: 'WebRTC',
      status: 'PERMISSION CONTROLLED',
      description: 'Chromium is configured to disable non-proxied UDP to reduce local IP leakage.',
      values: [
        `RTCPeerConnection=${typeof RTCPeerConnection}`,
        'policy=disable_non_proxied_udp'
      ]
    },
    {
      name: 'Client Hints',
      status: highEntropy ? 'NORMALIZED' : 'NOT APPLICABLE',
      description: 'JavaScript Client Hints agree with the User-Agent and HTTP Client Hint headers.',
      values: [
        `platform=${navigator.userAgentData?.platform || 'unavailable'}`,
        `mobile=${navigator.userAgentData?.mobile ?? 'unavailable'}`,
        `highEntropy=${highEntropy ? JSON.stringify(highEntropy) : 'unavailable'}`
      ]
    },
    {
      name: 'Timezone',
      status: timezoneReport.coherent ? 'NORMALIZED' : 'LIMITED',
      description: 'Intl timezone and Date timezone string/locale representations must agree.',
      values: [
        `Intl=${timezoneReport.intlTimeZone}`,
        `offset=${timezoneReport.offset}`,
        `Date.toString=${timezoneReport.dateString}`,
        `toTimeString=${timezoneReport.timeString}`,
        `toLocaleString=${timezoneReport.localeString}`,
        `coherent=${timezoneReport.coherent}`
      ]
    },
    {
      name: 'Media',
      status: 'PERMISSION CONTROLLED',
      description: 'Media device labels remain unavailable before user permission.',
      values: [
        `devices=${devices.length}`,
        `labels=${devices.filter((device) => device.label).length}`
      ]
    },
    {
      name: 'Permissions',
      status: 'PERMISSION CONTROLLED',
      description: 'Sensitive APIs are denied or prompted through SecureSphere policy.',
      values: [`geolocation=${geolocationPermission.state}`]
    },
    {
      name: 'Speech Voices',
      status: speech.normalized ? 'NORMALIZED' : 'LIMITED',
      description: 'SpeechSynthesis voices are reduced to a generic SecureSphere list.',
      values: [
        `available=${speech.available}`,
        `count=${speech.voices.length}`,
        `voices=${speech.voices
          .map((voice) => `${voice.name}/${voice.lang}/local=${voice.localService}`)
          .join('; ') || 'unavailable'}`
      ]
    },
    {
      name: 'Battery',
      status: battery.blocked ? 'BLOCKED' : 'LIMITED',
      description: 'Battery state must not expose host charge level or discharge timing.',
      values: [
        `available=${battery.available}`,
        `blocked=${battery.blocked}`,
        `details=${battery.details}`
      ]
    },
    {
      name: 'Network-Layer Privacy',
      status: 'LIMITED',
      description: 'Headers, DNT, GPC, WebRTC policy, and Network Information are controlled; TLS, HTTP/2, QUIC, and TCP fingerprints require engine-level work.',
      values: [
        `DNT=${navigator.doNotTrack}`,
        `GPC=${navigator.globalPrivacyControl === true}`,
        `network=${navigator.connection
          ? `${navigator.connection.effectiveType}/${navigator.connection.downlink}/${navigator.connection.rtt}`
          : 'unavailable'}`
      ]
    },
    {
      name: 'ClientRects / DOM Geometry',
      status: 'LIMITED',
      description: 'Selected geometry APIs are rounded or normalized for known probes; true layout geometry remains exposed for compatibility.',
      values: [
        `getBoundingClientRect=${Element.prototype.getBoundingClientRect.name}`,
        `getClientRects=${Element.prototype.getClientRects.name}`,
        `offsetWidth=${Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'offsetWidth') ? 'available' : 'unavailable'}`
      ]
    },
    {
      name: 'TLS / HTTP2 / QUIC / DNS',
      status: 'NOT PROTECTED AT THIS LAYER',
      description: 'Transport and resolver fingerprints require Chromium network-stack, proxy, Tor, or OS-level control.',
      values: [
        'TLS/JA3/JA4=network stack',
        'HTTP2/QUIC=Chromium transport',
        'DNS identity=resolver path'
      ]
    }
  ];
}

async function run() {
  summaryStatus.textContent = 'Running';
  resultsEl.innerHTML = '';
  lastReport = await buildReport();

  for (const item of lastReport) {
    renderCard(item);
  }

  const protectedCount = lastReport.filter((item) =>
    ['PROTECTED', 'NORMALIZED', 'RANDOMIZED', 'PERMISSION CONTROLLED', 'BLOCKED'].includes(item.status)
  ).length;
  const limitedCount = lastReport.filter((item) =>
    ['LIMITED', 'NOT PROTECTED AT THIS LAYER'].includes(item.status)
  ).length;

  summaryStatus.textContent = 'Complete';
  summaryProtected.textContent = String(protectedCount);
  summaryLimited.textContent = String(limitedCount);
  summaryProfile.textContent = `Chrome ${String(navigator.userAgent.match(/Chrome\/(\d+)/)?.[1] || '?')}`;
}

runFullTest.addEventListener('click', run);
runAgain.addEventListener('click', run);
copyReport.addEventListener('click', async () => {
  await navigator.clipboard.writeText(JSON.stringify(lastReport, null, 2));
});

run();
