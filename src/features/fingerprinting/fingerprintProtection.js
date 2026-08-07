const GENERIC_USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

function createFingerprintProtection(settingsStore) {
  let enabled = Boolean(settingsStore.get('fingerprintProtection'));

  return {
    setEnabled(value) {
      enabled = Boolean(value);
    },
    getGenericUserAgent() {
      return GENERIC_USER_AGENT;
    },
    getStatus() {
      return {
        enabled,
        spoofedValues: {
          userAgent: GENERIC_USER_AGENT,
          platform: 'Win32',
          language: 'en-US',
          hardwareConcurrency: 4,
          deviceMemory: 4,
          plugins: 0,
          webglVendor: 'Intel Inc.',
          canvas: 'light noise added',
          audio: 'light noise added',
          screenColorDepth: 24
        }
      };
    }
  };
}

module.exports = { createFingerprintProtection };
