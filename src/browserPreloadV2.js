const { contextBridge, ipcRenderer } = require('electron');

const PROFILE_ARGUMENT_PREFIX =
  '--securesphere-fingerprint-profile=';

window.addEventListener(
  'pointerdown',
  () => {
    ipcRenderer.sendToHost('guest:surface-click');
  },
  {
    capture: true,
    passive: true
  }
);

function readFingerprintProfile() {
  if (
    globalThis.__SECURESPHERE_EMBEDDED_FINGERPRINT_PROFILE__ &&
    typeof globalThis.__SECURESPHERE_EMBEDDED_FINGERPRINT_PROFILE__ === 'object'
  ) {
    return globalThis.__SECURESPHERE_EMBEDDED_FINGERPRINT_PROFILE__;
  }

  const argument = process.argv.find((value) =>
    value.startsWith(PROFILE_ARGUMENT_PREFIX)
  );

  if (!argument) {
    return null;
  }

  try {
    const encodedProfile = argument.slice(PROFILE_ARGUMENT_PREFIX.length);
    const profile = JSON.parse(decodeURIComponent(encodedProfile));

    if (
      !profile ||
      typeof profile.sessionSeed !== 'string' ||
      typeof profile.userAgent !== 'string' ||
      typeof profile.platform !== 'string' ||
      typeof profile.language !== 'string' ||
      !Array.isArray(profile.languages)
    ) {
      return null;
    }

    return profile;
  } catch {
    return null;
  }
}

function installFingerprintGuard(profile) {
  contextBridge.executeInMainWorld({
    func: (guardProfile) => {
      'use strict';

      const INSTALL_KEY = '__secureSphereFingerprintGuardV2Installed';

      if (window[INSTALL_KEY]) {
        return false;
      }

      Object.defineProperty(window, INSTALL_KEY, {
        value: true,
        configurable: false,
        enumerable: false,
        writable: false
      });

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
          `${guardProfile.sessionSeed}:${location.origin}:${surface}`
        );
      }

      function defineGetter(prototype, property, value) {
        if (!prototype) {
          return;
        }

        try {
          Object.defineProperty(prototype, property, {
            get() {
              if (Array.isArray(value)) {
                return Object.freeze([...value]);
              }

              return value;
            },
            configurable: true,
            enumerable: true
          });
        } catch {
          // Leave native behavior in place when Chromium rejects a descriptor.
        }
      }

      function defineValue(object, property, value) {
        if (!object) {
          return;
        }

        try {
          Object.defineProperty(object, property, {
            value,
            configurable: true,
            enumerable: false,
            writable: false
          });
        } catch {
          // Keep native value.
        }
      }

      function wrapMethod(prototype, name, replacementFactory) {
        if (!prototype || typeof prototype[name] !== 'function') {
          return false;
        }

        const original = prototype[name];

        if (
          original.__secureSphereWrapped ||
          original.__secureSphereCanvasWrapped
        ) {
          return true;
        }

        const wrapped = replacementFactory(original);

        try {
          defineValue(wrapped, '__secureSphereWrapped', true);
          defineValue(wrapped, 'toString', () => original.toString());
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

      function defineMethod(object, name, method) {
        if (!object) {
          return false;
        }

        try {
          defineValue(method, '__secureSphereWrapped', true);
          Object.defineProperty(object, name, {
            value: method,
            configurable: true,
            writable: true
          });

          return true;
        } catch {
          return false;
        }
      }

      function installNavigatorGuard() {
        const nav = Navigator.prototype;

        defineGetter(nav, 'userAgent', guardProfile.userAgent);
        defineGetter(nav, 'appVersion', guardProfile.appVersion);
        defineGetter(nav, 'platform', guardProfile.platform);
        defineGetter(nav, 'language', guardProfile.language);
        defineGetter(nav, 'languages', guardProfile.languages);
        defineGetter(nav, 'hardwareConcurrency', guardProfile.hardwareConcurrency);

        if ('deviceMemory' in navigator) {
          defineGetter(nav, 'deviceMemory', guardProfile.deviceMemory);
        }

        defineGetter(nav, 'maxTouchPoints', guardProfile.maxTouchPoints);
        defineGetter(nav, 'webdriver', false);
        defineGetter(nav, 'vendor', guardProfile.vendor);
        defineGetter(nav, 'productSub', guardProfile.productSub);
        defineGetter(nav, 'doNotTrack', guardProfile.doNotTrack);

        try {
          Object.defineProperty(navigator, 'globalPrivacyControl', {
            get() {
              return true;
            },
            configurable: true,
            enumerable: true
          });
        } catch {
          // GPC may not be configurable on every Chromium build.
        }

        if (navigator.plugins) {
          defineGetter(nav, 'plugins', navigator.plugins);
        }

        if (navigator.mimeTypes) {
          defineGetter(nav, 'mimeTypes', navigator.mimeTypes);
        }
      }

      function installClientHintsGuard() {
        if (!('userAgentData' in navigator)) {
          return;
        }

        const hints = guardProfile.clientHints;
        const userAgentData = {
          brands: hints.brands.map((brand) => ({ ...brand })),
          mobile: hints.mobile,
          platform: hints.platform,
          async getHighEntropyValues(keys) {
            const result = {
              brands: hints.brands.map((brand) => ({ ...brand })),
              mobile: hints.mobile,
              platform: hints.platform
            };

            for (const key of keys || []) {
              if (key === 'architecture') result.architecture = hints.architecture;
              if (key === 'bitness') result.bitness = hints.bitness;
              if (key === 'model') result.model = hints.model;
              if (key === 'platformVersion') result.platformVersion = hints.platformVersion;
              if (key === 'uaFullVersion') result.uaFullVersion = hints.uaFullVersion;
              if (key === 'fullVersionList') {
                result.fullVersionList =
                  hints.fullVersionList.map((brand) => ({ ...brand }));
              }
              if (key === 'wow64') result.wow64 = hints.wow64;
            }

            return result;
          },
          toJSON() {
            return {
              brands: this.brands.map((brand) => ({ ...brand })),
              mobile: this.mobile,
              platform: this.platform
            };
          }
        };

        defineGetter(Navigator.prototype, 'userAgentData', userAgentData);
      }

      function installScreenGuard() {
        if (typeof Screen === 'undefined') {
          return;
        }

        const values = guardProfile.screen;

        for (const [property, value] of Object.entries(values)) {
          if (property === 'devicePixelRatio') {
            continue;
          }

          defineGetter(Screen.prototype, property, value);
        }

        try {
          Object.defineProperty(window, 'devicePixelRatio', {
            get() {
              return values.devicePixelRatio;
            },
            configurable: true
          });
        } catch {
          // Some contexts keep devicePixelRatio on a non-configurable path.
        }

        if (screen.orientation) {
          defineGetter(
            Object.getPrototypeOf(screen.orientation),
            'type',
            values.width >= values.height ? 'landscape-primary' : 'portrait-primary'
          );
          defineGetter(
            Object.getPrototypeOf(screen.orientation),
            'angle',
            0
          );
        }

        if (typeof window.matchMedia === 'function') {
          const originalMatchMedia = window.matchMedia;

          function evaluateScreenMediaQuery(query, nativeMatches) {
            const text = String(query || '').toLowerCase();
            let matched = nativeMatches;
            const checks = [
              ['device-width', values.width],
              ['width', values.width],
              ['device-height', values.height],
              ['height', values.height]
            ];

            for (const [name, profileValue] of checks) {
              const minMatch = text.match(
                new RegExp(`min-${name}\\s*:\\s*(\\d+(?:\\.\\d+)?)px`)
              );
              const maxMatch = text.match(
                new RegExp(`max-${name}\\s*:\\s*(\\d+(?:\\.\\d+)?)px`)
              );
              const exactMatch = text.match(
                new RegExp(`(^|\\()\\s*${name}\\s*:\\s*(\\d+(?:\\.\\d+)?)px`)
              );

              if (minMatch) {
                matched = profileValue >= Number(minMatch[1]);
              }

              if (maxMatch) {
                matched = profileValue <= Number(maxMatch[1]);
              }

              if (exactMatch) {
                matched = profileValue === Number(exactMatch[2]);
              }
            }

            const dppxMatch = text.match(
              /(?:^|\()\s*(?:min-|max-)?resolution\s*:\s*(\d+(?:\.\d+)?)dppx/
            );
            const dpiMatch = text.match(
              /(?:^|\()\s*(?:min-|max-)?resolution\s*:\s*(\d+(?:\.\d+)?)dpi/
            );

            if (dppxMatch) {
              const expected = Number(dppxMatch[1]);

              if (text.includes('min-resolution')) {
                matched = values.devicePixelRatio >= expected;
              } else if (text.includes('max-resolution')) {
                matched = values.devicePixelRatio <= expected;
              } else {
                matched = values.devicePixelRatio === expected;
              }
            }

            if (dpiMatch) {
              const expected = Number(dpiMatch[1]);
              const dpi = values.devicePixelRatio * 96;

              if (text.includes('min-resolution')) {
                matched = dpi >= expected;
              } else if (text.includes('max-resolution')) {
                matched = dpi <= expected;
              } else {
                matched = dpi === expected;
              }
            }

            return matched;
          }

          try {
            Object.defineProperty(window, 'matchMedia', {
              value(query) {
                const nativeList = originalMatchMedia.call(window, query);
                const matches = evaluateScreenMediaQuery(query, nativeList.matches);

                return new Proxy(nativeList, {
  get(target, property) {
    if (property === 'matches') {
      return matches;
    }

    const value = Reflect.get(
      target,
      property,
      target
    );

    if (typeof value === 'function') {
      return value.bind(target);
    }

    return value;
  },

  set(target, property, value) {
    return Reflect.set(
      target,
      property,
      value,
      target
    );
  }
});
              },
              configurable: true,
              writable: true
            });
          } catch {
            // Keep native media queries when the method cannot be replaced.
          }
        }
      }

      function installTimezoneGuard() {
        const timezone = guardProfile.timezone || {
          name: 'UTC',
          offsetMinutes: 0
        };
        const originalDateTimeFormat = Intl?.DateTimeFormat;

        function pad(value, length = 2) {
          return String(Math.abs(value)).padStart(length, '0');
        }

        function utcParts(date) {
          return {
            weekday: ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'][date.getUTCDay()],
            month: ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][date.getUTCMonth()],
            day: pad(date.getUTCDate()),
            year: date.getUTCFullYear(),
            hours: pad(date.getUTCHours()),
            minutes: pad(date.getUTCMinutes()),
            seconds: pad(date.getUTCSeconds()),
            milliseconds: pad(date.getUTCMilliseconds(), 3)
          };
        }

        function timezoneSuffix() {
          const offset = Number(timezone.offsetMinutes) || 0;
          const sign = offset <= 0 ? '+' : '-';
          const absolute = Math.abs(offset);
          const hours = Math.floor(absolute / 60);
          const minutes = absolute % 60;
          const label = timezone.name === 'UTC'
            ? 'Coordinated Universal Time'
            : timezone.name;

          return `GMT${sign}${pad(hours)}${pad(minutes)} (${label})`;
        }

        function formatDateString(date) {
          const parts = utcParts(date);

          return `${parts.weekday} ${parts.month} ${parts.day} ${parts.year}`;
        }

        function formatTimeString(date) {
          const parts = utcParts(date);

          return `${parts.hours}:${parts.minutes}:${parts.seconds} ${timezoneSuffix()}`;
        }

        function formatDateTimeString(date) {
          return `${formatDateString(date)} ${formatTimeString(date)}`;
        }

        function normalizeLocaleOptions(args) {
          const normalized = [...args];
          const optionsIndex = normalized.length > 1 ? 1 : 0;
          const existingOptions =
            normalized[optionsIndex] && typeof normalized[optionsIndex] === 'object'
              ? normalized[optionsIndex]
              : {};

          if (normalized.length === 0) {
            normalized.push(guardProfile.language);
          }

          if (normalized.length === 1) {
            normalized.push({
              timeZone: timezone.name
            });
          } else {
            normalized[1] = {
              ...existingOptions,
              timeZone: timezone.name
            };
          }

          return normalized;
        }

        wrapMethod(Date.prototype, 'getTimezoneOffset', () =>
          function protectedGetTimezoneOffset() {
            return timezone.offsetMinutes;
          }
        );

        wrapMethod(Date.prototype, 'toString', () =>
          function protectedDateToString() {
            if (Number.isNaN(this.getTime())) {
              return 'Invalid Date';
            }

            return formatDateTimeString(this);
          }
        );

        wrapMethod(Date.prototype, 'toTimeString', () =>
          function protectedDateToTimeString() {
            if (Number.isNaN(this.getTime())) {
              return 'Invalid Date';
            }

            return formatTimeString(this);
          }
        );

        wrapMethod(Date.prototype, 'toDateString', () =>
          function protectedDateToDateString() {
            if (Number.isNaN(this.getTime())) {
              return 'Invalid Date';
            }

            return formatDateString(this);
          }
        );

        wrapMethod(Date.prototype, 'toLocaleString', (original) =>
          function protectedToLocaleString(...args) {
            return original.apply(this, normalizeLocaleOptions(args));
          }
        );

        wrapMethod(Date.prototype, 'toLocaleDateString', (original) =>
          function protectedToLocaleDateString(...args) {
            return original.apply(this, normalizeLocaleOptions(args));
          }
        );

        wrapMethod(Date.prototype, 'toLocaleTimeString', (original) =>
          function protectedToLocaleTimeString(...args) {
            return original.apply(this, normalizeLocaleOptions(args));
          }
        );

             if (originalDateTimeFormat) {
          const NativeDateTimeFormat = originalDateTimeFormat;

          const ProtectedDateTimeFormat = new Proxy(
            NativeDateTimeFormat,
            {
              apply(target, thisArg, args) {
                return Reflect.apply(
                  target,
                  thisArg,
                  normalizeLocaleOptions(args)
                );
              },

              construct(target, args, newTarget) {
                return Reflect.construct(
                  target,
                  normalizeLocaleOptions(args),
                  newTarget
                );
              }
            }
          );

          const dateTimeFormatDescriptor =
            Object.getOwnPropertyDescriptor(
              Intl,
              'DateTimeFormat'
            );

          try {
            Object.defineProperty(
              Intl,
              'DateTimeFormat',
              {
                ...dateTimeFormatDescriptor,
                value: ProtectedDateTimeFormat
              }
            );
          } catch {
            // Preserve the native constructor if Chromium rejects replacement.
          }

          const nativeResolvedOptions =
            NativeDateTimeFormat.prototype.resolvedOptions;

          const resolvedOptionsDescriptor =
            Object.getOwnPropertyDescriptor(
              NativeDateTimeFormat.prototype,
              'resolvedOptions'
            );

          try {
            Object.defineProperty(
              NativeDateTimeFormat.prototype,
              'resolvedOptions',
              {
                ...resolvedOptionsDescriptor,

                value: function protectedResolvedOptions(...args) {
                  const options = Reflect.apply(
                    nativeResolvedOptions,
                    this,
                    args
                  );

                  return {
                    ...options,
                    timeZone: timezone.name
                  };
                }
              }
            );
          } catch {
            // Preserve native resolvedOptions if it cannot be replaced.
          }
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
          const primaryValue = pixels[primaryIndex];
          const secondaryValue = pixels[secondaryIndex];

          pixels[primaryIndex] = (primaryValue & 0xfe) | sessionBit;
          pixels[secondaryIndex] = (secondaryValue & 0xfe) | (sessionBit ^ 1);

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
          return;
        }

        const canvasSeed = surfaceSeed('canvas');
        const originalGetImageData =
          CanvasRenderingContext2D.prototype.getImageData;
        const originalPutImageData =
          CanvasRenderingContext2D.prototype.putImageData;
        const originalDrawImage =
          CanvasRenderingContext2D.prototype.drawImage;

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
            return original.apply(protectedCanvas || this, args);
          }
        );

        wrapMethod(HTMLCanvasElement.prototype, 'toBlob', (original) =>
          function protectedToBlob(...args) {
            if (this.width === 0 || this.height === 0) {
              return original.apply(this, args);
            }

            const protectedCanvas = createProtectedClone(this);
            return original.apply(protectedCanvas || this, args);
          }
        );

        if (typeof OffscreenCanvas !== 'undefined') {
          wrapMethod(OffscreenCanvas.prototype, 'convertToBlob', (original) =>
            function protectedConvertToBlob(...args) {
              return original.apply(this, args);
            }
          );
        }
      }

      function installWebGlGuard() {
        const constants = {
          VENDOR: 0x1F00,
          RENDERER: 0x1F01,
          VERSION: 0x1F02,
          SHADING_LANGUAGE_VERSION: 0x8B8C,
          ALIASED_LINE_WIDTH_RANGE: 0x846E,
          ALIASED_POINT_SIZE_RANGE: 0x846D,
          MAX_VIEWPORT_DIMS: 0x0D3A,
          UNMASKED_VENDOR_WEBGL: 0x9245,
          UNMASKED_RENDERER_WEBGL: 0x9246,
          MAX_TEXTURE_SIZE: 0x0D33,
          MAX_CUBE_MAP_TEXTURE_SIZE: 0x851C,
          MAX_RENDERBUFFER_SIZE: 0x84E8,
          MAX_VERTEX_ATTRIBS: 0x8869,
          MAX_VERTEX_UNIFORM_VECTORS: 0x8DFB,
          MAX_VARYING_VECTORS: 0x8DFC,
          MAX_VERTEX_TEXTURE_IMAGE_UNITS: 0x8B4C,
          MAX_TEXTURE_IMAGE_UNITS: 0x8872,
          MAX_COMBINED_TEXTURE_IMAGE_UNITS: 0x8B4D,
          MAX_FRAGMENT_UNIFORM_VECTORS: 0x8DFD,
          MAX_SAMPLES: 0x8D57,
          MAX_DRAW_BUFFERS: 0x8824,
          MAX_COLOR_ATTACHMENTS: 0x8CDF,
          MAX_3D_TEXTURE_SIZE: 0x8073,
          MAX_ARRAY_TEXTURE_LAYERS: 0x88FF,
          MAX_TEXTURE_LOD_BIAS: 0x84FD,
          MAX_ELEMENTS_INDICES: 0x80E9,
          MAX_ELEMENTS_VERTICES: 0x80E8,
          MAX_TRANSFORM_FEEDBACK_SEPARATE_ATTRIBS: 0x8C8B,
          MAX_TRANSFORM_FEEDBACK_SEPARATE_COMPONENTS: 0x8C80,
          MAX_TRANSFORM_FEEDBACK_INTERLEAVED_COMPONENTS: 0x8C8A,
          MAX_UNIFORM_BUFFER_BINDINGS: 0x8A2F,
          MAX_UNIFORM_BLOCK_SIZE: 0x8A30,
          MAX_VERTEX_UNIFORM_BLOCKS: 0x8A2B,
          MAX_FRAGMENT_UNIFORM_BLOCKS: 0x8A2D,
          MAX_COMBINED_UNIFORM_BLOCKS: 0x8A2E,
          MAX_VERTEX_OUTPUT_COMPONENTS: 0x9122,
          MAX_FRAGMENT_INPUT_COMPONENTS: 0x9125,
          MAX_SERVER_WAIT_TIMEOUT: 0x9111,
          MAX_TEXTURE_MAX_ANISOTROPY_EXT: 0x84FF,
          VERTEX_SHADER: 0x8B31,
          FRAGMENT_SHADER: 0x8B30,
          LOW_FLOAT: 0x8DF0,
          MEDIUM_FLOAT: 0x8DF1,
          HIGH_FLOAT: 0x8DF2,
          LOW_INT: 0x8DF3,
          MEDIUM_INT: 0x8DF4,
          HIGH_INT: 0x8DF5
        };
        const readPixelsSeed = surfaceSeed('webgl-readpixels');
        const webglProfile = guardProfile.webgl || {
          vendor: guardProfile.webglVendor,
          renderer: guardProfile.webglRenderer,
          numericLimits: guardProfile.webglLimits || {},
          rangeLimits: {},
          extensions: [],
          webgl2Extensions: [],
          shaderPrecision: {},
          contextAttributes: {}
        };
        const numericConstantNames = [
          'MAX_TEXTURE_SIZE',
          'MAX_CUBE_MAP_TEXTURE_SIZE',
          'MAX_RENDERBUFFER_SIZE',
          'MAX_VERTEX_ATTRIBS',
          'MAX_VERTEX_UNIFORM_VECTORS',
          'MAX_VARYING_VECTORS',
          'MAX_VERTEX_TEXTURE_IMAGE_UNITS',
          'MAX_TEXTURE_IMAGE_UNITS',
          'MAX_COMBINED_TEXTURE_IMAGE_UNITS',
          'MAX_FRAGMENT_UNIFORM_VECTORS',
          'MAX_SAMPLES',
          'MAX_DRAW_BUFFERS',
          'MAX_COLOR_ATTACHMENTS',
          'MAX_3D_TEXTURE_SIZE',
          'MAX_ARRAY_TEXTURE_LAYERS',
          'MAX_TEXTURE_LOD_BIAS',
          'MAX_ELEMENTS_INDICES',
          'MAX_ELEMENTS_VERTICES',
          'MAX_TRANSFORM_FEEDBACK_SEPARATE_ATTRIBS',
          'MAX_TRANSFORM_FEEDBACK_SEPARATE_COMPONENTS',
          'MAX_TRANSFORM_FEEDBACK_INTERLEAVED_COMPONENTS',
          'MAX_UNIFORM_BUFFER_BINDINGS',
          'MAX_UNIFORM_BLOCK_SIZE',
          'MAX_VERTEX_UNIFORM_BLOCKS',
          'MAX_FRAGMENT_UNIFORM_BLOCKS',
          'MAX_COMBINED_UNIFORM_BLOCKS',
          'MAX_VERTEX_OUTPUT_COMPONENTS',
          'MAX_FRAGMENT_INPUT_COMPONENTS',
          'MAX_SERVER_WAIT_TIMEOUT',
          'MAX_TEXTURE_MAX_ANISOTROPY_EXT'
        ];
        const rangeConstantNames = [
          'ALIASED_LINE_WIDTH_RANGE',
          'ALIASED_POINT_SIZE_RANGE',
          'MAX_VIEWPORT_DIMS'
        ];
        const precisionNames = {
          [constants.LOW_FLOAT]: 'LOW_FLOAT',
          [constants.MEDIUM_FLOAT]: 'MEDIUM_FLOAT',
          [constants.HIGH_FLOAT]: 'HIGH_FLOAT',
          [constants.LOW_INT]: 'LOW_INT',
          [constants.MEDIUM_INT]: 'MEDIUM_INT',
          [constants.HIGH_INT]: 'HIGH_INT'
        };

        function cloneArrayLike(value) {
          return Array.isArray(value)
            ? [...value]
            : Array.from(value || []);
        }

        function normalizeNumber(nativeValue, profileValue) {
          return typeof nativeValue === 'number' && Number.isFinite(nativeValue)
            ? Math.min(nativeValue, profileValue)
            : profileValue;
        }

        function normalizeRange(nativeValue, profileValue) {
          if (!profileValue) {
            return nativeValue;
          }

          const values = cloneArrayLike(nativeValue);

          if (values.length < 2) {
            return [...profileValue];
          }

          return [
            profileValue[0],
            Math.min(Number(values[1]) || profileValue[1], profileValue[1])
          ];
        }

        function normalizeExtensions(nativeExtensions, contextType) {
          const nativeSet = new Set(nativeExtensions || []);
          const policy = contextType === 'webgl2'
            ? webglProfile.webgl2Extensions || []
            : webglProfile.extensions || [];

          return policy.filter((extension) => nativeSet.has(extension));
        }

        function normalizeParameter(parameter, nativeValue, contextType) {
          if (parameter === constants.VENDOR) {
            return webglProfile.reportedVendor || 'WebKit';
          }

          if (parameter === constants.RENDERER) {
            return webglProfile.reportedRenderer || 'WebKit WebGL';
          }

          if (parameter === constants.VERSION) {
            return contextType === 'webgl2'
              ? webglProfile.version2 || nativeValue
              : webglProfile.version || nativeValue;
          }

          if (parameter === constants.SHADING_LANGUAGE_VERSION) {
            return contextType === 'webgl2'
              ? webglProfile.shadingLanguageVersion2 || nativeValue
              : webglProfile.shadingLanguageVersion || nativeValue;
          }

          if (parameter === constants.UNMASKED_VENDOR_WEBGL) {
            return webglProfile.vendor || guardProfile.webglVendor;
          }

          if (parameter === constants.UNMASKED_RENDERER_WEBGL) {
            return webglProfile.renderer || guardProfile.webglRenderer;
          }

          for (const name of numericConstantNames) {
            if (
              parameter === constants[name] &&
              Object.prototype.hasOwnProperty.call(webglProfile.numericLimits || {}, name)
            ) {
              return normalizeNumber(nativeValue, webglProfile.numericLimits[name]);
            }
          }

          for (const name of rangeConstantNames) {
            if (
              parameter === constants[name] &&
              Object.prototype.hasOwnProperty.call(webglProfile.rangeLimits || {}, name)
            ) {
              return normalizeRange(nativeValue, webglProfile.rangeLimits[name]);
            }
          }

          return nativeValue;
        }

        function normalizePrecision(nativePrecision, precisionType) {
          const precisionName = precisionNames[precisionType];
          const target = precisionName
            ? webglProfile.shaderPrecision?.[precisionName]
            : null;

          if (!target || !nativePrecision) {
            return nativePrecision;
          }

          return {
            rangeMin: Math.min(
              Number(nativePrecision.rangeMin) || target.rangeMin,
              target.rangeMin
            ),
            rangeMax: Math.min(
              Number(nativePrecision.rangeMax) || target.rangeMax,
              target.rangeMax
            ),
            precision: Math.min(
              Number(nativePrecision.precision) || target.precision,
              target.precision
            )
          };
        }

        function normalizeContextAttributes(nativeAttributes) {
          if (!nativeAttributes || typeof nativeAttributes !== 'object') {
            return nativeAttributes;
          }

          return {
            ...nativeAttributes,
            ...webglProfile.contextAttributes
          };
        }

        function protectContext(WebGlClass, contextType) {
          if (!WebGlClass) {
            return;
          }

          wrapMethod(WebGlClass.prototype, 'getParameter', (original) =>
            function protectedGetParameter(parameter) {
              const nativeValue = original.call(this, parameter);
              return normalizeParameter(parameter, nativeValue, contextType);
            }
          );

          wrapMethod(WebGlClass.prototype, 'getSupportedExtensions', (original) =>
            function protectedGetSupportedExtensions(...args) {
              return normalizeExtensions(original.apply(this, args), contextType);
            }
          );

          wrapMethod(WebGlClass.prototype, 'getExtension', (original) =>
            function protectedGetExtension(name) {
              const extensionName = String(name || '');
              const supported = normalizeExtensions(
                this.getSupportedExtensions ? this.getSupportedExtensions() : [],
                contextType
              );

              if (!supported.includes(extensionName)) {
                return null;
              }

              return original.call(this, extensionName);
            }
          );

          wrapMethod(WebGlClass.prototype, 'getShaderPrecisionFormat', (original) =>
            function protectedGetShaderPrecisionFormat(shaderType, precisionType) {
              return normalizePrecision(
                original.call(this, shaderType, precisionType),
                precisionType
              );
            }
          );

          wrapMethod(WebGlClass.prototype, 'getContextAttributes', (original) =>
            function protectedGetContextAttributes(...args) {
              return normalizeContextAttributes(original.apply(this, args));
            }
          );

          wrapMethod(WebGlClass.prototype, 'readPixels', (original) =>
            function protectedReadPixels(...args) {
              const result = original.apply(this, args);
              const pixels = args[6];

              if (pixels && typeof pixels.length === 'number') {
                const width = Number(args[2]) || 0;
                const height = Number(args[3]) || 0;
                const totalPixels = Math.max(0, width * height);
                const count = Math.min(12, totalPixels);

                for (let i = 0; i < count; i += 1) {
                  const mixed = mixNumber(
                    readPixelsSeed ^
                      Math.imul(i + 1, 0x85ebca6b) ^
                      width ^
                      Math.imul(height, 193)
                  );
                  const index = (mixed % Math.max(1, totalPixels)) * 4 +
                    ((mixed >>> 8) % 3);

                  if (index < pixels.length) {
                    pixels[index] = pixels[index] ^ 1;
                  }
                }
              }

              return result;
            }
          );
        }

        protectContext(window.WebGLRenderingContext, 'webgl');
        protectContext(window.WebGL2RenderingContext, 'webgl2');
      }

      function perturbFloatArray(array, seed) {
        if (!array || array.length === 0) {
          return;
        }

        const count = Math.min(12, array.length);

        for (let i = 0; i < count; i += 1) {
          const mixed = mixNumber(seed ^ Math.imul(i + 1, 0x9e3779b1));
          const direction = (mixed & 1) === 0 ? 1 : -1;
          array[mixed % array.length] += direction * 0.000001;
        }
      }

      function perturbByteArray(array, seed) {
        if (!array || array.length === 0) {
          return;
        }

        const count = Math.min(8, array.length);

        for (let i = 0; i < count; i += 1) {
          const mixed = mixNumber(seed ^ Math.imul(i + 1, 0x85ebca6b));
          const index = mixed % array.length;
          array[index] = (mixed & 1) === 0
            ? Math.min(255, array[index] + 1)
            : Math.max(0, array[index] - 1);
        }
      }

      function installAudioGuard() {
        if (typeof AnalyserNode === 'undefined') {
          return;
        }

        const audioSeed = surfaceSeed('audio');
        const analyserPrototype = AnalyserNode.prototype;

        wrapMethod(analyserPrototype, 'getFloatFrequencyData', (original) =>
          function protectedGetFloatFrequencyData(destination) {
            original.call(this, destination);
            perturbFloatArray(destination, audioSeed);
          }
        );

        wrapMethod(analyserPrototype, 'getFloatTimeDomainData', (original) =>
          function protectedGetFloatTimeDomainData(destination) {
            original.call(this, destination);
            perturbFloatArray(destination, audioSeed ^ 0x1234abcd);
          }
        );

        wrapMethod(analyserPrototype, 'getByteFrequencyData', (original) =>
          function protectedGetByteFrequencyData(destination) {
            original.call(this, destination);
            perturbByteArray(destination, audioSeed);
          }
        );

        wrapMethod(analyserPrototype, 'getByteTimeDomainData', (original) =>
          function protectedGetByteTimeDomainData(destination) {
            original.call(this, destination);
            perturbByteArray(destination, audioSeed ^ 0x4567abcd);
          }
        );
      }

      function installFontAndRectGuard() {
        const fontSeed = surfaceSeed('fonts');
        const fontProfile = guardProfile.fonts || {
          commonFamilies: ['Arial', 'Times New Roman', 'Courier New', 'Segoe UI'],
          genericFamilies: ['serif', 'sans-serif', 'monospace', 'cursive', 'fantasy', 'system-ui'],
          blockedProbeFamilies: []
        };
        const commonFamilies = new Set(
          (fontProfile.commonFamilies || []).map((family) => family.toLowerCase())
        );
        const genericFamilies = new Set(
          (fontProfile.genericFamilies || []).map((family) => family.toLowerCase())
        );
        const blockedProbeFamilies = new Set(
          (fontProfile.blockedProbeFamilies || []).map((family) => family.toLowerCase())
        );

        function fontRequestMentions(font, familySet) {
          const requested = String(font || '').toLowerCase();

          for (const family of familySet) {
            if (requested.includes(family)) {
              return true;
            }
          }

          return false;
        }

        function splitFontFamilies(fontFamily) {
          return String(fontFamily || '')
            .split(',')
            .map((family) => family.trim().replace(/^["']|["']$/g, ''))
            .filter(Boolean);
        }

        function normalizeFontFamilyForProbe(fontFamily) {
          const normalizedFamilies = splitFontFamilies(fontFamily)
            .filter((family) => {
              const lower = family.toLowerCase();

              return commonFamilies.has(lower) || genericFamilies.has(lower);
            });

          return normalizedFamilies.length > 0
            ? normalizedFamilies.join(', ')
            : 'sans-serif';
        }

        function isFontProbeElement(element) {
          if (!element || typeof getComputedStyle !== 'function') {
            return false;
          }

          const style = getComputedStyle(element);
          const fontSize = Number.parseFloat(style.fontSize) || 0;
          const id = String(element.id || '');
          const position = style.position;
          const left = Number.parseFloat(style.left) || 0;
          const top = Number.parseFloat(style.top) || 0;

          return (
            /^div_/i.test(id) ||
            (
              fontSize >= 512 &&
            (
              /^span_|^div_/i.test(id) ||
              ((position === 'absolute' || position === 'fixed') &&
                (left <= -1000 || top <= -1000))
            )
            )
          );
        }

        function cloneForSanitizedFontMeasurement(element) {
          const clone = element.cloneNode(true);
          const originalStyle = getComputedStyle(element);
          const sanitizedFamily = normalizeFontFamilyForProbe(
            originalStyle.fontFamily
          );

          clone.style.cssText = element.style.cssText;
          clone.style.setProperty('font-family', sanitizedFamily, 'important');
          clone.style.setProperty('position', 'absolute', 'important');
          clone.style.setProperty('left', '-10000px', 'important');
          clone.style.setProperty('top', '-10000px', 'important');
          clone.style.setProperty('visibility', 'hidden', 'important');
          clone.style.setProperty('pointer-events', 'none', 'important');

          for (const descendant of clone.querySelectorAll('*')) {
            descendant.style.setProperty(
              'font-family',
              sanitizedFamily,
              'important'
            );
          }

          return clone;
        }

        function installFontMetricGetter(property) {
          const descriptor = Object.getOwnPropertyDescriptor(
            HTMLElement.prototype,
            property
          );

          if (!descriptor || typeof descriptor.get !== 'function') {
            return;
          }

          try {
            Object.defineProperty(HTMLElement.prototype, property, {
              get() {
                if (!isFontProbeElement(this)) {
                  return descriptor.get.call(this);
                }

                const parent =
                  this.ownerDocument?.body ||
                  this.ownerDocument?.documentElement;

                if (!parent) {
                  return descriptor.get.call(this);
                }

                const clone = cloneForSanitizedFontMeasurement(this);

                try {
                  parent.appendChild(clone);
                  return descriptor.get.call(clone);
                } finally {
                  clone.remove();
                }
              },
              configurable: true,
              enumerable: descriptor.enumerable
            });
          } catch {
            // Preserve native layout metrics if Chromium locks the descriptor.
          }
        }

        const blockedLocalFontAccess = async function protectedQueryLocalFonts() {
          throw new DOMException(
            'Local font enumeration is blocked by SecureSphere privacy policy.',
            'NotAllowedError'
          );
        };

        if ('queryLocalFonts' in window) {
          defineMethod(window, 'queryLocalFonts', blockedLocalFontAccess);
        }

        if ('queryLocalFonts' in self) {
          defineMethod(self, 'queryLocalFonts', blockedLocalFontAccess);
        }

        if (document.fonts?.check) {
          wrapMethod(Object.getPrototypeOf(document.fonts), 'check', (original) =>
            function protectedFontCheck(font, text) {
              if (fontRequestMentions(font, blockedProbeFamilies)) {
                return false;
              }

              if (
                fontRequestMentions(font, commonFamilies) ||
                fontRequestMentions(font, genericFamilies)
              ) {
                return original.call(this, font, text);
              }

              return original.call(this, font, text);
            }
          );
        }

        for (const property of [
          'offsetWidth',
          'offsetHeight',
          'clientWidth',
          'clientHeight',
          'scrollWidth',
          'scrollHeight'
        ]) {
          installFontMetricGetter(property);
        }

        if (typeof CanvasRenderingContext2D !== 'undefined') {
          wrapMethod(CanvasRenderingContext2D.prototype, 'measureText', (original) =>
            function protectedMeasureText(...args) {
              if (!fontRequestMentions(this.font, blockedProbeFamilies)) {
                return original.apply(this, args);
              }

              const previousFont = this.font;

              try {
                this.font = previousFont.replace(
                  /(["'])?[^"',]+(["'])?/,
                  'Arial'
                );
                return original.apply(this, args);
              } finally {
                this.font = previousFont;
              }
            }
          );
        }

        function roundedRect(rect, seed) {
          const snap = 0.05;
          const jitter = ((mixNumber(seed) % 3) - 1) * 0.01;
          const round = (value) => Math.round((value + jitter) / snap) * snap;

          return new DOMRectReadOnly(
            round(rect.x),
            round(rect.y),
            round(rect.width),
            round(rect.height)
          );
        }

        if (typeof Element !== 'undefined') {
          wrapMethod(Element.prototype, 'getBoundingClientRect', (original) =>
            function protectedGetBoundingClientRect(...args) {
              return roundedRect(
                original.apply(this, args),
                fontSeed ^ hashString(this.tagName || 'element')
              );
            }
          );
        }
      }

      function installMediaAndPermissionGuard() {
        if (navigator.mediaDevices?.enumerateDevices) {
          wrapMethod(Object.getPrototypeOf(navigator.mediaDevices), 'enumerateDevices', (original) =>
            async function protectedEnumerateDevices(...args) {
              const devices = await original.apply(this, args);
              const kinds = [...new Set(
                devices.map((device) => device.kind)
              )];

              return kinds.map((kind) => ({
                deviceId: '',
                groupId: '',
                kind,
                label: ''
              }));
            }
          );
        }

        if (navigator.permissions?.query) {
          wrapMethod(Object.getPrototypeOf(navigator.permissions), 'query', (original) =>
            async function protectedPermissionQuery(descriptor) {
              const name = descriptor?.name;
              const configured = guardProfile.permissions?.[name];

              if (configured) {
                try {
                  const status = await original.call(this, descriptor);

                  return new Proxy(status, {
                    get(target, property, receiver) {
                      if (property === 'state') {
                        return configured;
                      }

                      return Reflect.get(target, property, receiver);
                    }
                  });
                } catch {
                  return {
                    name,
                    state: configured,
                    onchange: null,
                    addEventListener() {},
                    removeEventListener() {},
                    dispatchEvent() {
                      return false;
                    }
                  };
                }
              }

              return original.call(this, descriptor);
            }
          );
        }

        if (navigator.geolocation) {
          wrapMethod(Object.getPrototypeOf(navigator.geolocation), 'getCurrentPosition', () =>
            function protectedGetCurrentPosition(success, error) {
              if (typeof error === 'function') {
                queueMicrotask(() => error({
                  code: 1,
                  message: 'Geolocation is controlled by SecureSphere privacy policy.'
                }));
              }
            }
          );
          wrapMethod(Object.getPrototypeOf(navigator.geolocation), 'watchPosition', () =>
            function protectedWatchPosition(success, error) {
              if (typeof error === 'function') {
                queueMicrotask(() => error({
                  code: 1,
                  message: 'Geolocation is controlled by SecureSphere privacy policy.'
                }));
              }

              return 0;
            }
          );
        }
      }

      function installEntropyReductionGuards() {
        if ('getBattery' in navigator) {
          const protectedGetBattery = function protectedGetBattery() {
            return Promise.reject(new DOMException(
                'Battery status is blocked by SecureSphere privacy policy.',
                'NotAllowedError'
            ));
          };

          wrapMethod(Navigator.prototype, 'getBattery', () => protectedGetBattery);
          defineMethod(navigator, 'getBattery', protectedGetBattery);
        }

        if ('connection' in navigator) {
          const connection = navigator.connection;
          const connectionPrototype = connection && Object.getPrototypeOf(connection);

          for (const [property, value] of Object.entries({
            downlink: 10,
            downlinkMax: 10,
            effectiveType: '4g',
            rtt: 50,
            saveData: false,
            type: 'unknown'
          })) {
            defineGetter(connectionPrototype, property, value);
            defineGetter(connection, property, value);
          }
        }

        if ('gpu' in navigator && guardProfile.webgpu?.mode === 'limited') {
          const gpuPrototype =
            navigator.gpu && Object.getPrototypeOf(navigator.gpu);

          wrapMethod(gpuPrototype, 'requestAdapter', () =>
            function protectedRequestAdapter() {
              return Promise.resolve(null);
            }
          );
        }

        function hideNavigatorProperty(property) {
          try {
            delete Navigator.prototype[property];
          } catch {
            // Fall back to undefined getter below.
          }

          try {
            delete navigator[property];
          } catch {
            // Fall back to undefined getter below.
          }

          if (property in navigator) {
            defineGetter(Navigator.prototype, property, undefined);
            defineGetter(navigator, property, undefined);
          }
        }

        for (const property of ['bluetooth', 'usb', 'serial', 'hid']) {
          hideNavigatorProperty(property);
        }

        if ('getGamepads' in navigator) {
          wrapMethod(Navigator.prototype, 'getGamepads', () =>
            function protectedGetGamepads() {
              return [null, null, null, null];
            }
          );
        }

        if (typeof speechSynthesis !== 'undefined') {
          const normalizedVoices = Object.freeze([
            Object.freeze({
              voiceURI: 'SecureSphere English US',
              name: 'SecureSphere English US',
              lang: 'en-US',
              localService: false,
              default: true
            }),
            Object.freeze({
              voiceURI: 'SecureSphere English',
              name: 'SecureSphere English',
              lang: 'en',
              localService: false,
              default: false
            })
          ]);
          const protectedGetVoices = function protectedGetVoices() {
            return normalizedVoices.map((voice) => ({ ...voice }));
          };

          if (speechSynthesis?.getVoices) {
            wrapMethod(Object.getPrototypeOf(speechSynthesis), 'getVoices', () =>
              protectedGetVoices
            );
            defineMethod(speechSynthesis, 'getVoices', protectedGetVoices);
          }
        }
      }

      installNavigatorGuard();
      installClientHintsGuard();
      installScreenGuard();
      installTimezoneGuard();
      installCanvasGuard();
      installWebGlGuard();
      installAudioGuard();
      installFontAndRectGuard();
      installMediaAndPermissionGuard();
      installEntropyReductionGuards();

      window.__secureSphereFingerprintGuardV2 = Object.freeze({
        enabled: true,
        version: 'V2',
        surfaces: [
          'navigator',
          'clientHints',
          'screen',
          'timezone',
          'canvas',
          'webgl',
          'audio',
          'fonts',
          'clientRects',
          'media',
          'permissions',
          'webrtcPolicy',
          'webgpu'
        ]
      });

      return true;
    },
    args: [profile]
  });
}

const fingerprintProfile = readFingerprintProfile();

if (fingerprintProfile) {
  installFingerprintGuard(fingerprintProfile);
}

let lastPinchZoomSentAt = 0;
let pinchZoomAccumulator = 0;

window.addEventListener(
  'wheel',
  (event) => {
    if (!event.ctrlKey || Math.abs(event.deltaY) < 1) {
      return;
    }

    const now = Date.now();
    pinchZoomAccumulator += event.deltaY;

    if (
      Math.abs(pinchZoomAccumulator) < 70 ||
      now - lastPinchZoomSentAt < 90
    ) {
      event.preventDefault();
      return;
    }

    const direction = pinchZoomAccumulator < 0 ? 1 : -1;
    pinchZoomAccumulator = 0;
    lastPinchZoomSentAt = now;
    event.preventDefault();

    ipcRenderer.sendToHost('guest:pinch-zoom', {
      direction,
      source: 'ctrl-wheel'
    });
  },
  {
    capture: true,
    passive: false
  }
);

try {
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
} catch (error) {
  console.warn('Phishing warning preload API unavailable:', error);
}
