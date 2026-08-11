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
function installCanvasGuard(profile) {
  contextBridge.executeInMainWorld({
    func: (guardProfile) => {
      'use strict';

      if (
        typeof HTMLCanvasElement === 'undefined' ||
        typeof CanvasRenderingContext2D === 'undefined'
      ) {
        return false;
      }

      const originalGetImageData =
        CanvasRenderingContext2D.prototype.getImageData;

      const originalPutImageData =
        CanvasRenderingContext2D.prototype.putImageData;

      const originalDrawImage =
        CanvasRenderingContext2D.prototype.drawImage;

      const originalToDataURL =
        HTMLCanvasElement.prototype.toDataURL;

      const originalToBlob =
        HTMLCanvasElement.prototype.toBlob;

      function hashString(value) {
        let hash = 2166136261;

        for (let i = 0; i < value.length; i += 1) {
          hash ^= value.charCodeAt(i);
          hash = Math.imul(hash, 16777619);
        }

        return hash >>> 0;
      }

      function mixNumber(value) {
        let mixed = value >>> 0;

        mixed ^= mixed >>> 16;
        mixed = Math.imul(mixed, 0x7feb352d);
        mixed ^= mixed >>> 15;
        mixed = Math.imul(mixed, 0x846ca68b);
        mixed ^= mixed >>> 16;

        return mixed >>> 0;
      }

      const siteSeed = hashString(
        `${guardProfile.sessionSeed}:${location.origin}`
      );

      function perturbPixels(
  pixels,
  width,
  height,
  offsetX = 0,
  offsetY = 0
) {
  const totalPixels = width * height;

  if (totalPixels <= 0) {
    return;
  }

  const modificationCount =
    Math.min(16, totalPixels);

  for (
    let i = 0;
    i < modificationCount;
    i += 1
  ) {
    const mixed = mixNumber(
      siteSeed ^
      Math.imul(i + 1, 0x9e3779b1) ^
      Math.imul(offsetX, 131) ^
      Math.imul(offsetY, 137) ^
      width ^
      Math.imul(height, 257)
    );

    const pixelIndex =
      mixed % totalPixels;

    const channel =
      (mixed >>> 8) % 3;

    const index =
      (pixelIndex * 4) + channel;

    pixels[index] ^= 1;
  }
}

      CanvasRenderingContext2D.prototype.getImageData =
        function protectedGetImageData(...args) {
          const imageData =
            originalGetImageData.apply(this, args);

          const x = Number(args[0]) || 0;
          const y = Number(args[1]) || 0;

          perturbPixels(
            imageData.data,
            imageData.width,
            imageData.height,
            x,
            y
          );

          return imageData;
        };

      function createProtectedClone(sourceCanvas) {
        const clone = document.createElement('canvas');

        clone.width = sourceCanvas.width;
        clone.height = sourceCanvas.height;

        const context = clone.getContext('2d');

        if (!context) {
          return null;
        }

        originalDrawImage.call(
          context,
          sourceCanvas,
          0,
          0
        );

        if (clone.width === 0 || clone.height === 0) {
          return clone;
        }

        const imageData = originalGetImageData.call(
          context,
          0,
          0,
          clone.width,
          clone.height
        );

        perturbPixels(
          imageData.data,
          imageData.width,
          imageData.height
        );

        originalPutImageData.call(
          context,
          imageData,
          0,
          0
        );

        return clone;
      }

      HTMLCanvasElement.prototype.toDataURL =
        function protectedToDataURL(...args) {
          if (this.width === 0 || this.height === 0) {
            return originalToDataURL.apply(this, args);
          }

          const protectedCanvas =
            createProtectedClone(this);

          if (!protectedCanvas) {
            return originalToDataURL.apply(this, args);
          }

          return originalToDataURL.apply(
            protectedCanvas,
            args
          );
        };

      if (typeof originalToBlob === 'function') {
        HTMLCanvasElement.prototype.toBlob =
          function protectedToBlob(...args) {
            if (this.width === 0 || this.height === 0) {
              return originalToBlob.apply(this, args);
            }

            const protectedCanvas =
              createProtectedClone(this);

            if (!protectedCanvas) {
              return originalToBlob.apply(this, args);
            }

            return originalToBlob.apply(
              protectedCanvas,
              args
            );
          };
      }

      return true;
    },

    args: [{
      sessionSeed: profile.sessionSeed
    }]
  });
}
function installWebGLGuard(profile) {
  contextBridge.executeInMainWorld({
    func: (guardProfile) => {
      'use strict';

      const UNMASKED_VENDOR_WEBGL = 0x9245;
      const UNMASKED_RENDERER_WEBGL = 0x9246;

      function protectContext(WebGLClass) {
        if (!WebGLClass) {
          return;
        }

        const prototype = WebGLClass.prototype;
        const originalGetParameter =
          prototype.getParameter;

        if (
          typeof originalGetParameter !== 'function'
        ) {
          return;
        }

        prototype.getParameter =
          function protectedGetParameter(parameter) {
            if (
              parameter === UNMASKED_VENDOR_WEBGL
            ) {
              return guardProfile.webglVendor;
            }

            if (
              parameter === UNMASKED_RENDERER_WEBGL
            ) {
              return guardProfile.webglRenderer;
            }

            return originalGetParameter.call(
              this,
              parameter
            );
          };
      }

      protectContext(
        window.WebGLRenderingContext
      );

      protectContext(
        window.WebGL2RenderingContext
      );

      return true;
    },

    args: [{
      webglVendor: profile.webglVendor,
      webglRenderer: profile.webglRenderer
    }]
  });
}
const fingerprintProfile = readFingerprintProfile();

if (fingerprintProfile) {
  installNavigatorGuard(fingerprintProfile);
  installCanvasGuard(fingerprintProfile);
  installWebGLGuard(fingerprintProfile);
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