const assert = require('assert');
const fs = require('fs');
const path = require('path');

const {
  createFingerprintProfile
} = require('../src/features/fingerprinting/guard/profile');
const {
  createFingerprintPreloadArguments,
  createFingerprintFramePreloadSource,
  PROFILE_ARGUMENT_PREFIX
} = require('../src/features/fingerprinting/guard/runtimeConfig');
const {
  deriveSeed
} = require('../src/features/fingerprinting/guard/seedManager');
const {
  validateFingerprintProfile
} = require('../src/features/fingerprinting/guard/consistencyValidator');
const {
  createFingerprintGuard
} = require('../src/features/fingerprinting/guard/fingerprintGuard');
const {
  DEFAULT_WEBGL_PROFILE,
  createMockNativeProfile,
  normalizeMockWebGlProfile
} = require('../src/features/fingerprinting/guard/webglProfile');
const {
  createMockNativeFontEnvironment,
  normalizeMockFontEnvironment
} = require('../src/features/fingerprinting/guard/fontProfile');

function decodeProfileArgument(argument) {
  assert.ok(argument.startsWith(PROFILE_ARGUMENT_PREFIX));

  return JSON.parse(
    decodeURIComponent(argument.slice(PROFILE_ARGUMENT_PREFIX.length))
  );
}

function testProfileConsistency() {
  const profile = createFingerprintProfile();
  const issues = validateFingerprintProfile(profile);

  assert.deepEqual(issues, []);
  assert.match(profile.userAgent, /Windows NT 10\.0/);
  assert.match(profile.userAgent, new RegExp(`Chrome/${profile.chromiumMajor}\\.0\\.0\\.0`));
  assert.equal(profile.clientHints.platform, 'Windows');
  assert.equal(profile.clientHints.fullVersionList[0].version, `${profile.chromiumMajor}.0.0.0`);
  assert.equal(profile.languages[0], 'en-US');
  assert.equal(profile.acceptLanguage, 'en-US,en;q=0.9');
}

function testSeedDerivation() {
  const secret = 'session-secret-for-test';
  const first = deriveSeed(secret, 'https://example.com', 'canvas');
  const second = deriveSeed(secret, 'https://example.com', 'canvas');
  const otherOrigin = deriveSeed(secret, 'https://example.org', 'canvas');
  const otherSurface = deriveSeed(secret, 'https://example.com', 'audio');
  const sessionA = createFingerprintProfile();
  const sessionB = createFingerprintProfile();
  const sessionASeed = deriveSeed(
    sessionA.sessionSeed,
    'https://browserleaks.com',
    'canvas'
  );
  const sessionBSeed = deriveSeed(
    sessionB.sessionSeed,
    'https://browserleaks.com',
    'canvas'
  );

  assert.equal(first, second);
  assert.notEqual(first, otherOrigin);
  assert.notEqual(first, otherSurface);
  assert.notEqual(
    sessionA.sessionSeed,
    sessionB.sessionSeed,
    'Fresh profiles must not reuse the raw session secret.'
  );
  assert.notEqual(
    sessionASeed,
    sessionBSeed,
    'Fresh sessions must derive different per-origin canvas seeds.'
  );
}

function testRuntimeConfig() {
  const profile = createFingerprintProfile();
  const args = createFingerprintPreloadArguments(profile);
  const decoded = decodeProfileArgument(args[0]);
  const frameSource = createFingerprintFramePreloadSource(
    profile,
    'const preloadLoaded = true;'
  );

  assert.equal(args.length, 1);
  assert.equal(decoded.userAgent, profile.userAgent);
  assert.equal(decoded.sessionSeed, profile.sessionSeed);
  assert.deepEqual(decoded.languages, profile.languages);
  assert.match(frameSource, /__SECURESPHERE_EMBEDDED_FINGERPRINT_PROFILE__/);
  assert.match(frameSource, /preloadLoaded/);
}

function testGuardEnableDisable() {
  const guard = createFingerprintGuard();

  assert.equal(guard.isEnabled(), false);
  assert.deepEqual(guard.getPreloadArguments(), []);

  guard.setEnabled(true);
  assert.equal(guard.isEnabled(), true);
  assert.equal(guard.getPreloadArguments().length, 1);
  assert.ok(guard.getStatus().activeProtections.includes('audio'));

  guard.setEnabled(false);
  assert.equal(guard.getPreloadArguments().length, 0);
}

function testPreloadSemantics() {
  const preloadPath = path.join(__dirname, '..', 'src', 'browserPreloadV2.js');
  const preload = fs.readFileSync(preloadPath, 'utf8');

  assert.match(preload, /__secureSphereFingerprintGuardV2Installed/);
  assert.match(preload, /AnalyserNode\.prototype/);
  assert.match(preload, /protectedGetFloatFrequencyData/);
  assert.doesNotMatch(preload, /AudioBuffer\.prototype\.getChannelData\s*=/);
  assert.match(preload, /original\.toString\(\)/);
}

function testWebGlMockNormalization() {
  const nativeA = createMockNativeProfile({
    extensions: [
      ...DEFAULT_WEBGL_PROFILE.extensions,
      'EXT_clip_control',
      'WEBGL_debug_shaders',
      'WEBGL_multi_draw'
    ],
    webgl2Extensions: [
      ...DEFAULT_WEBGL_PROFILE.webgl2Extensions,
      'EXT_disjoint_timer_query_webgl2'
    ],
    parameters: {
      VENDOR: 'Google Inc.',
      RENDERER: 'ANGLE (NVIDIA, NVIDIA GeForce RTX, D3D11)',
      UNMASKED_VENDOR_WEBGL: 'Google Inc. (NVIDIA)',
      UNMASKED_RENDERER_WEBGL: 'ANGLE (NVIDIA, NVIDIA GeForce RTX, D3D11)',
      MAX_TEXTURE_SIZE: 32768,
      MAX_CUBE_MAP_TEXTURE_SIZE: 32768,
      MAX_RENDERBUFFER_SIZE: 32768,
      MAX_VERTEX_ATTRIBS: 32,
      MAX_VIEWPORT_DIMS: [32768, 32768]
    },
    shaderPrecision: {
      HIGH_FLOAT: { rangeMin: 127, rangeMax: 127, precision: 23 },
      HIGH_INT: { rangeMin: 31, rangeMax: 31, precision: 0 }
    }
  });
  const nativeB = createMockNativeProfile({
    extensions: DEFAULT_WEBGL_PROFILE.extensions,
    webgl2Extensions: DEFAULT_WEBGL_PROFILE.webgl2Extensions,
    parameters: {
      VENDOR: 'Google Inc.',
      RENDERER: 'ANGLE (Intel, Intel(R) Iris Xe, D3D11)',
      UNMASKED_VENDOR_WEBGL: 'Google Inc. (Intel)',
      UNMASKED_RENDERER_WEBGL: 'ANGLE (Intel, Intel(R) Iris Xe, D3D11)',
      MAX_TEXTURE_SIZE: 16384,
      MAX_CUBE_MAP_TEXTURE_SIZE: 16384,
      MAX_RENDERBUFFER_SIZE: 16384,
      MAX_VERTEX_ATTRIBS: 16,
      MAX_VIEWPORT_DIMS: [16384, 16384]
    },
    shaderPrecision: {
      HIGH_FLOAT: { rangeMin: 127, rangeMax: 127, precision: 23 },
      HIGH_INT: { rangeMin: 31, rangeMax: 31, precision: 0 }
    }
  });

  assert.notDeepEqual(nativeA.parameters, nativeB.parameters);

  const protectedA = normalizeMockWebGlProfile(nativeA, DEFAULT_WEBGL_PROFILE);
  const protectedB = normalizeMockWebGlProfile(nativeB, DEFAULT_WEBGL_PROFILE);

  assert.deepEqual(protectedA, protectedB);
  assert.equal(
    protectedA.parameters.UNMASKED_RENDERER_WEBGL,
    DEFAULT_WEBGL_PROFILE.renderer
  );
  assert.equal(protectedA.parameters.MAX_TEXTURE_SIZE, 8192);
  assert.deepEqual(protectedA.parameters.MAX_VIEWPORT_DIMS, [8192, 8192]);
  assert.ok(!protectedA.extensions.includes('WEBGL_debug_shaders'));
  assert.ok(!protectedA.extensions.includes('EXT_clip_control'));
  assert.ok(!protectedA.webgl2Extensions.includes('EXT_disjoint_timer_query_webgl2'));
}

function testFontMockNormalization() {
  const nativeA = createMockNativeFontEnvironment([
    'Arial',
    'Times New Roman',
    'Courier New',
    'Segoe UI',
    'Calibri',
    'Agency FB',
    'Jokerman'
  ]);
  const nativeB = createMockNativeFontEnvironment([
    'Arial',
    'Times New Roman',
    'Courier New',
    'Segoe UI',
    'Bahnschrift',
    'Vivaldi',
    'Yu Gothic'
  ]);

  assert.notDeepEqual(nativeA, nativeB);

  const protectedA = normalizeMockFontEnvironment(nativeA);
  const protectedB = normalizeMockFontEnvironment(nativeB);

  assert.deepEqual(protectedA, protectedB);
  assert.equal(protectedA.localFontsEnabled, false);
  assert.ok(!protectedA.families.includes('Agency FB'));
  assert.ok(!protectedA.families.includes('Vivaldi'));
}

function run() {
  testProfileConsistency();
  testSeedDerivation();
  testRuntimeConfig();
  testGuardEnableDisable();
  testPreloadSemantics();
  testWebGlMockNormalization();
  testFontMockNormalization();

  console.log('Fingerprint Guard V2 tests passed.');
}

run();
