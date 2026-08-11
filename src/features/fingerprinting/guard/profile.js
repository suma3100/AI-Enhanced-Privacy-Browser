const crypto = require('crypto');

const DEFAULT_PROFILE = Object.freeze({
  platform: 'Win32',
  language: 'en-US',
  languages: Object.freeze(['en-US', 'en']),
  hardwareConcurrency: 4,
  deviceMemory: 4,
  colorDepth: 24,
pixelDepth: 24,

webglVendor: 'Google Inc. (Intel)',
webglRenderer:
  'ANGLE (Intel, Intel(R) UHD Graphics, D3D11)'});

function createSessionSeed() {
  return crypto.randomBytes(16).toString('hex');
}

function createFingerprintProfile() {
  return {
    ...DEFAULT_PROFILE,
    languages: [...DEFAULT_PROFILE.languages],

    // Generated once when SecureSphere starts.
    // Later guards derive site-specific deterministic noise from it.
    sessionSeed: createSessionSeed()
  };
}

module.exports = {
  createFingerprintProfile,
  DEFAULT_PROFILE
};