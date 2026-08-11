const { createSessionSecret } = require('./seedManager');

const DEFAULT_PROFILE = Object.freeze({
  osName: 'Windows',
  uaPlatform: 'Windows',
  platform: 'Win32',
  language: 'en-US',
  languages: Object.freeze(['en-US', 'en']),
  acceptLanguage: 'en-US,en;q=0.9',
  hardwareConcurrency: 4,
  deviceMemory: 4,
  maxTouchPoints: 0,
  vendor: 'Google Inc.',
  productSub: '20030107',
  doNotTrack: '1',
  globalPrivacyControl: true,
  screen: Object.freeze({
    width: 1920,
    height: 1080,
    availWidth: 1920,
    availHeight: 1040,
    availTop: 0,
    availLeft: 0,
    colorDepth: 24,
    pixelDepth: 24,
    devicePixelRatio: 1
  }),
  timezone: Object.freeze({
    name: 'UTC',
    offsetMinutes: 0
  }),
  webglVendor: 'Google Inc. (Intel)',
  webglRenderer:
    'ANGLE (Intel, Intel(R) UHD Graphics, D3D11)',
  webglLimits: Object.freeze({
    MAX_TEXTURE_SIZE: 16384,
    MAX_CUBE_MAP_TEXTURE_SIZE: 16384,
    MAX_RENDERBUFFER_SIZE: 16384,
    MAX_VERTEX_TEXTURE_IMAGE_UNITS: 16,
    MAX_TEXTURE_IMAGE_UNITS: 16,
    MAX_COMBINED_TEXTURE_IMAGE_UNITS: 32
  }),
  webgpu: Object.freeze({
    mode: 'limited'
  }),
  permissions: Object.freeze({
    geolocation: 'denied',
    camera: 'prompt',
    microphone: 'prompt',
    notifications: 'denied',
    midi: 'denied'
  })
});

function getChromiumMajor() {
  const rawVersion = process.versions?.chrome || '120.0.0.0';
  const major = Number(String(rawVersion).split('.')[0]);

  return Number.isInteger(major) && major > 0 ? major : 120;
}

function createUserAgent(chromiumMajor) {
  return [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
    'AppleWebKit/537.36 (KHTML, like Gecko)',
    `Chrome/${chromiumMajor}.0.0.0`,
    'Safari/537.36'
  ].join(' ');
}

function createClientHints(chromiumMajor) {
  const chromeVersion = `${chromiumMajor}.0.0.0`;

  return {
    brands: [
      { brand: 'Chromium', version: String(chromiumMajor) },
      { brand: 'Google Chrome', version: String(chromiumMajor) },
      { brand: 'Not)A;Brand', version: '99' }
    ],
    fullVersionList: [
      { brand: 'Chromium', version: chromeVersion },
      { brand: 'Google Chrome', version: chromeVersion },
      { brand: 'Not)A;Brand', version: '99.0.0.0' }
    ],
    mobile: false,
    platform: 'Windows',
    architecture: 'x86',
    bitness: '64',
    model: '',
    platformVersion: '10.0.0',
    uaFullVersion: chromeVersion,
    fullVersion: chromeVersion,
    wow64: false
  };
}

function createFingerprintProfile() {
  const chromiumMajor = getChromiumMajor();
  const userAgent = createUserAgent(chromiumMajor);

  return {
    ...DEFAULT_PROFILE,
    languages: [...DEFAULT_PROFILE.languages],
    screen: { ...DEFAULT_PROFILE.screen },
    timezone: { ...DEFAULT_PROFILE.timezone },
    permissions: { ...DEFAULT_PROFILE.permissions },
    webgpu: { ...DEFAULT_PROFILE.webgpu },
    webglLimits: { ...DEFAULT_PROFILE.webglLimits },
    chromiumMajor,
    userAgent,
    appVersion: userAgent.replace(/^Mozilla\//, ''),
    clientHints: createClientHints(chromiumMajor),

    // Generated once when SecureSphere starts.
    // Later guards derive site-specific deterministic noise from it.
    sessionSeed: createSessionSecret()
  };
}

module.exports = {
  createFingerprintProfile,
  DEFAULT_PROFILE,
  createClientHints,
  createUserAgent,
  getChromiumMajor
};
