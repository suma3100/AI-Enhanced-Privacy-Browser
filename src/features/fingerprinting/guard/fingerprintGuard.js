const { createFingerprintProfile } = require('./profile');

const {
  createFingerprintPreloadArguments
} = require('./runtimeConfig');
const {
  validateFingerprintProfile
} = require('./consistencyValidator');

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
      const validationIssues =
        validateFingerprintProfile(profile);

      return {
        name: FINGERPRINT_GUARD_NAME,
        version: FINGERPRINT_GUARD_VERSION,
        enabled,
        implementation: 'custom',
        profile: {
          userAgent: profile.userAgent,
          platform: profile.platform,
          language: profile.language,
          languages: [...profile.languages],
          hardwareConcurrency: profile.hardwareConcurrency,
          deviceMemory: profile.deviceMemory,
          webglVendor: profile.webglVendor,
          webglRenderer: profile.webglRenderer,
          timezone: profile.timezone.name
        },

        protectedSurfaces: [
          ...PROTECTION_SURFACES
        ],

        implementedProtections: [
          'navigator',
          'clientHints',
          'headers',
          'screen',
          'timezone',
          'canvas',
          'webgl',
          'audio',
          'fonts',
          'clientRects',
          'media',
          'permissions',
          'webrtc',
          'webgpu'
        ],

        activeProtections: enabled
          ? [
              'navigator',
              'clientHints',
              'headers',
              'screen',
              'timezone',
              'canvas',
              'webgl',
              'audio',
              'fonts',
              'clientRects',
              'media',
              'permissions',
              'webrtc',
              'webgpu'
            ]
          : [],
        validationIssues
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
