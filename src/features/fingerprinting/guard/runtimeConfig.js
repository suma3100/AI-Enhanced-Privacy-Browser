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

module.exports = {
  PROFILE_ARGUMENT_PREFIX,
  createFingerprintProfileArgument,
  createFingerprintPreloadArguments
};