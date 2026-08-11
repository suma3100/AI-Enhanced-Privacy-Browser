const PROFILE_ARGUMENT_PREFIX =
  '--securesphere-fingerprint-profile=';

function createFingerprintProfileArgument(profile) {
  if (!profile || typeof profile !== 'object') {
    throw new TypeError(
      'A valid fingerprint profile is required.'
    );
  }

  const serializedProfile = JSON.stringify(profile);
  const encodedProfile = encodeURIComponent(serializedProfile);

  return `${PROFILE_ARGUMENT_PREFIX}${encodedProfile}`;
}

function createFingerprintPreloadArguments(profile) {
  return [
    createFingerprintProfileArgument(profile)
  ];
}

function createFingerprintFramePreloadSource(profile, preloadSource) {
  if (typeof preloadSource !== 'string' || !preloadSource) {
    throw new TypeError('A preload source string is required.');
  }

  const profileArgument =
    createFingerprintProfileArgument(profile);
  const serializedProfile = JSON.stringify(profile);

  return [
    "'use strict';",
    `globalThis.__SECURESPHERE_EMBEDDED_FINGERPRINT_PROFILE__ = ${serializedProfile};`,
    `if (typeof process !== 'undefined' && process.argv) process.argv.push(${JSON.stringify(profileArgument)});`,
    preloadSource
  ].join('\n');
}

module.exports = {
  PROFILE_ARGUMENT_PREFIX,
  createFingerprintProfileArgument,
  createFingerprintPreloadArguments,
  createFingerprintFramePreloadSource
};
