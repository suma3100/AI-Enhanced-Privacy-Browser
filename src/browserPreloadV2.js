const { contextBridge, ipcRenderer } = require('electron');
const PROFILE_ARGUMENT_PREFIX =
  '--securesphere-fingerprint-profile=';

function readFingerprintProfile() {
  const argument = process.argv.find((value) =>
    value.startsWith(PROFILE_ARGUMENT_PREFIX)
  );

  if (!argument) {
    return null;
  }

  try {
    const encodedProfile =
      argument.slice(PROFILE_ARGUMENT_PREFIX.length);

    const profile = JSON.parse(
      decodeURIComponent(encodedProfile)
    );

    if (
      !profile ||
      typeof profile.platform !== 'string' ||
      typeof profile.language !== 'string' ||
      !Array.isArray(profile.languages) ||
      typeof profile.hardwareConcurrency !== 'number' ||
      typeof profile.deviceMemory !== 'number'
    ) {
      return null;
    }

    return profile;
  } catch {
    return null;
  }
}

function installNavigatorGuard(profile) {
  contextBridge.executeInMainWorld({
    func: (guardProfile) => {
      'use strict';

      function defineNavigatorValue(property, value) {
        try {
          Object.defineProperty(
            Navigator.prototype,
            property,
            {
              get() {
                return value;
              },
              configurable: true,
              enumerable: true
            }
          );
        } catch {
          // Preserve Chromium's native value
          // if this property cannot be changed.
        }
      }

      defineNavigatorValue(
        'platform',
        guardProfile.platform
      );

      defineNavigatorValue(
        'language',
        guardProfile.language
      );

      defineNavigatorValue(
        'languages',
        Object.freeze([...guardProfile.languages])
      );

      defineNavigatorValue(
        'hardwareConcurrency',
        guardProfile.hardwareConcurrency
      );

      if ('deviceMemory' in navigator) {
        defineNavigatorValue(
          'deviceMemory',
          guardProfile.deviceMemory
        );
      }

      return true;
    },

    args: [profile]
  });
}

const fingerprintProfile = readFingerprintProfile();

if (fingerprintProfile) {
  installNavigatorGuard(fingerprintProfile);
}
contextBridge.exposeInMainWorld('phishingWarningPage', {
  getState(token) {
    return ipcRenderer.invoke(
      'phishing:get-warning-page-state',
      token
    );
  },

  proceed(token) {
    return ipcRenderer.invoke(
      'phishing:proceed-warning',
      token
    );
  },

  goBack() {
    return ipcRenderer.invoke(
      'phishing:warning-go-back'
    );
  }
});