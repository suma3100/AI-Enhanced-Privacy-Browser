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

function run() {
  testProfileConsistency();
  testSeedDerivation();
  testRuntimeConfig();
  testGuardEnableDisable();
  testPreloadSemantics();

  console.log('Fingerprint Guard V2 tests passed.');
}

run();
