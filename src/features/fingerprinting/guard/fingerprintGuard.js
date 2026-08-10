const { createFingerprintProfile } = require('./profile');

const {
  createFingerprintPreloadArguments
} = require('./runtimeConfig');

const FINGERPRINT_GUARD_NAME =
  'SecureSphere Fingerprint Guard';

const FINGERPRINT_GUARD_VERSION = 'V2';

const PROTECTION_SURFACES = Object.freeze([
  'navigator',
  'canvas',
  'webgl',
  'audio',
  'webrtc',
  'fonts',
  'screen',
  'timezone'
]);

function createFingerprintGuard() {
  let enabled = false;

  const profile = createFingerprintProfile();

  return {
    setEnabled(value) {
      enabled = Boolean(value);
    },

    isEnabled() {
      return enabled;
    },

    getProfile() {
      return {
        ...profile,
        languages: [...profile.languages]
      };
    },

    getPreloadArguments() {
      if (!enabled) {
        return [];
      }

      return createFingerprintPreloadArguments(profile);
    },

    getStatus() {
      return {
        name: FINGERPRINT_GUARD_NAME,
        version: FINGERPRINT_GUARD_VERSION,
        enabled,
        implementation: 'custom',

        protectedSurfaces: [
          ...PROTECTION_SURFACES
        ],

        implementedProtections: [
          'navigator'
        ],

        activeProtections: []
      };
    }
  };
}

module.exports = {
  createFingerprintGuard,
  FINGERPRINT_GUARD_NAME,
  FINGERPRINT_GUARD_VERSION,
  PROTECTION_SURFACES
};