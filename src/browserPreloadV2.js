const { contextBridge } = require('electron');

function installNavigatorGuard(profile) {
  contextBridge.executeInMainWorld({
    func: (guardProfile) => {
      'use strict';

      function defineNavigatorValue(property, value) {
        try {
          Object.defineProperty(Navigator.prototype, property, {
            get() {
              return value;
            },
            configurable: true,
            enumerable: true
          });
        } catch {
          // Keep Chromium's native value if modification is not allowed.
        }
      }

      defineNavigatorValue('platform', guardProfile.platform);
      defineNavigatorValue('language', guardProfile.language);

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

const testProfile = {
  platform: 'Win32',
  language: 'en-US',
  languages: ['en-US', 'en'],
  hardwareConcurrency: 4,
  deviceMemory: 4
};

// V2 development only.
// This preload is NOT connected to SecureSphere yet.
installNavigatorGuard(testProfile);