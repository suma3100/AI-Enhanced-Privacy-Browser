const NAVIGATOR_PROTECTION_NAME = 'navigator';

function createNavigatorGuardScript(profile) {
  const safeProfile = {
    platform: profile.platform,
    language: profile.language,
    languages: [...profile.languages],
    hardwareConcurrency: profile.hardwareConcurrency,
    deviceMemory: profile.deviceMemory
  };

  const serializedProfile = JSON.stringify(safeProfile);

  return `
    (() => {
      'use strict';

      const profile = ${serializedProfile};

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
          // Leave the native value unchanged if Chromium
          // prevents this property from being redefined.
        }
      }

      defineNavigatorValue('platform', profile.platform);
      defineNavigatorValue('language', profile.language);
      defineNavigatorValue(
        'languages',
        Object.freeze([...profile.languages])
      );
      defineNavigatorValue(
        'hardwareConcurrency',
        profile.hardwareConcurrency
      );

      if ('deviceMemory' in navigator) {
        defineNavigatorValue(
          'deviceMemory',
          profile.deviceMemory
        );
      }
    })();
  `;
}

module.exports = {
  createNavigatorGuardScript,
  NAVIGATOR_PROTECTION_NAME
};