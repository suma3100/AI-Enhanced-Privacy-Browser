function createCdpCanvasGuardScript(profile, options = {}) {
  const payload = {
    sessionSeed: profile.sessionSeed,
    diagnostics: Boolean(options.diagnostics)
  };

  return `
(() => {
  'use strict';

  const guardProfile = ${JSON.stringify(payload)};
  const INSTALL_KEY = '__secureSphereCanvasDocumentStartGuardV2';

  if (window[INSTALL_KEY]) {
    return;
  }

  Object.defineProperty(window, INSTALL_KEY, {
    value: true,
    configurable: false,
    enumerable: false,
    writable: false
  });

  const diagnostics = [];

  function record(event) {
    if (!guardProfile.diagnostics) {
      return;
    }

    diagnostics.push({
      ...event,
      href: location.href,
      origin: location.origin,
      isTop: window.top === window,
      time: Date.now()
    });
  }

  if (guardProfile.diagnostics) {
    Object.defineProperty(window, '__secureSphereCanvasDiagnostics', {
      value: diagnostics,
      configurable: true,
      enumerable: false,
      writable: false
    });
  }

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

  function surfaceSeed(surface) {
    return hashString(
      guardProfile.sessionSeed + ':' + location.origin + ':' + surface
    );
  }

  function defineValue(object, property, value) {
    try {
      Object.defineProperty(object, property, {
        value,
        configurable: true,
        enumerable: false,
        writable: true
      });
    } catch {
      // Preserve native behavior if a descriptor is locked.
    }
  }

  function wrapMethod(prototype, name, replacementFactory) {
    if (!prototype || typeof prototype[name] !== 'function') {
      return false;
    }

    const original = prototype[name];

    if (original.__secureSphereCanvasWrapped) {
      return true;
    }

    const wrapped = replacementFactory(original);
    defineValue(wrapped, '__secureSphereCanvasWrapped', true);
    defineValue(wrapped, 'toString', () => original.toString());

    try {
      Object.defineProperty(prototype, name, {
        value: wrapped,
        configurable: true,
        writable: true
      });
      return true;
    } catch {
      return false;
    }
  }

  function perturbPixels(pixels, width, height, seed, offsetX = 0, offsetY = 0) {
    const totalPixels = width * height;

    if (!pixels || totalPixels <= 0) {
      return;
    }

    const modificationCount = Math.min(48, totalPixels);

    for (let i = 0; i < modificationCount; i += 1) {
      const mixed = mixNumber(
        seed ^
          Math.imul(i + 1, 0x9e3779b1) ^
          Math.imul(offsetX, 131) ^
          Math.imul(offsetY, 137) ^
          width ^
          Math.imul(height, 257)
      );
      const pixelIndex = mixed % totalPixels;
      const baseIndex = pixelIndex * 4;
      const alpha = pixels[baseIndex + 3];
      const sessionBit = (mixed >>> 12) & 1;
      const primaryChannel = (mixed >>> 8) % 3;
      const secondaryChannel = (primaryChannel + 1) % 3;
      const primaryIndex = baseIndex + primaryChannel;
      const secondaryIndex = baseIndex + secondaryChannel;

      pixels[primaryIndex] = (pixels[primaryIndex] & 0xfe) | sessionBit;
      pixels[secondaryIndex] = (pixels[secondaryIndex] & 0xfe) | (sessionBit ^ 1);

      if (alpha === 0) {
        pixels[baseIndex + 3] = 1;
      }
    }
  }

  function installCanvasGuard() {
    if (
      typeof HTMLCanvasElement === 'undefined' ||
      typeof CanvasRenderingContext2D === 'undefined'
    ) {
      record({
        type: 'install',
        installed: false,
        reason: 'canvas unavailable'
      });
      return;
    }

    const canvasSeed = surfaceSeed('canvas');
    const originalGetImageData =
      CanvasRenderingContext2D.prototype.getImageData;
    const originalPutImageData =
      CanvasRenderingContext2D.prototype.putImageData;
    const originalDrawImage =
      CanvasRenderingContext2D.prototype.drawImage;

    wrapMethod(HTMLCanvasElement.prototype, 'getContext', (original) =>
      function protectedGetContext(...args) {
        const result = original.apply(this, args);

        record({
          type: 'getContext',
          contextType: args[0],
          width: this.width,
          height: this.height
        });

        return result;
      }
    );

    wrapMethod(
      CanvasRenderingContext2D.prototype,
      'getImageData',
      (original) =>
        function protectedGetImageData(...args) {
          const imageData = original.apply(this, args);
          perturbPixels(
            imageData.data,
            imageData.width,
            imageData.height,
            canvasSeed,
            Number(args[0]) || 0,
            Number(args[1]) || 0
          );
          record({
            type: 'getImageData',
            width: imageData.width,
            height: imageData.height
          });
          return imageData;
        }
    );

    function createProtectedClone(sourceCanvas) {
      const clone = document.createElement('canvas');
      clone.width = sourceCanvas.width;
      clone.height = sourceCanvas.height;

      const context = clone.getContext('2d');

      if (!context) {
        return null;
      }

      originalDrawImage.call(context, sourceCanvas, 0, 0);

      if (clone.width > 0 && clone.height > 0) {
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
          imageData.height,
          canvasSeed
        );
        originalPutImageData.call(context, imageData, 0, 0);
      }

      return clone;
    }

    wrapMethod(HTMLCanvasElement.prototype, 'toDataURL', (original) =>
      function protectedToDataURL(...args) {
        if (this.width === 0 || this.height === 0) {
          return original.apply(this, args);
        }

        const protectedCanvas = createProtectedClone(this);
        const result = original.apply(protectedCanvas || this, args);

        record({
          type: 'toDataURL',
          width: this.width,
          height: this.height,
          mime: args[0] || 'image/png',
          resultLength: String(result).length,
          resultHash: hashString(String(result)).toString(16)
        });

        return result;
      }
    );

    wrapMethod(HTMLCanvasElement.prototype, 'toBlob', (original) =>
      function protectedToBlob(callback, ...args) {
        if (this.width === 0 || this.height === 0) {
          return original.call(this, callback, ...args);
        }

        const protectedCanvas = createProtectedClone(this);
        record({
          type: 'toBlob',
          width: this.width,
          height: this.height,
          mime: args[0] || 'image/png'
        });
        return original.call(protectedCanvas || this, callback, ...args);
      }
    );

    record({
      type: 'install',
      installed: true,
      toDataURLName: HTMLCanvasElement.prototype.toDataURL.name,
      hasOffscreenCanvas: typeof OffscreenCanvas !== 'undefined'
    });
  }

  installCanvasGuard();
})();
`;
}

module.exports = {
  createCdpCanvasGuardScript
};
