const DEFAULT_PROFILE = Object.freeze({
  platform: 'Win32',
  language: 'en-US',
  languages: Object.freeze(['en-US', 'en']),
  hardwareConcurrency: 4,
  deviceMemory: 4,
  colorDepth: 24,
  pixelDepth: 24
});

function createFingerprintProfile() {
  return {
    ...DEFAULT_PROFILE,
    languages: [...DEFAULT_PROFILE.languages]
  };
}

module.exports = {
  createFingerprintProfile,
  DEFAULT_PROFILE
};