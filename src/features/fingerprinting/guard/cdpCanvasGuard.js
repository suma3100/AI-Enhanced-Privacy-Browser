function createCdpCanvasGuardScript(profile, options = {}) {
  const payload = {
    sessionSeed: profile.sessionSeed,
    webgl: profile.webgl,
    webglVendor: profile.webglVendor,
    webglRenderer: profile.webglRenderer,
    webglLimits: profile.webglLimits,
    fonts: profile.fonts,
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

  function defineMethod(object, name, method) {
    if (!object) {
      return false;
    }

    try {
      defineValue(method, '__secureSphereCanvasWrapped', true);
      Object.defineProperty(object, name, {
        value: method,
        configurable: true,
        enumerable: false,
        writable: true
      });
      return true;
    } catch {
      return false;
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

  function installFontAccessGuard() {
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

    record({
      type: 'font-access-install',
      installed: true,
      queryLocalFonts: 'queryLocalFonts' in window,
      localFontsEnabled: guardProfile.fonts?.localFontsEnabled !== false
    });
  }

  function installFontMetricGuard() {
    const fontProfile = guardProfile.fonts || {
      commonFamilies: ['Arial', 'Times New Roman', 'Courier New', 'Segoe UI'],
      genericFamilies: ['serif', 'sans-serif', 'monospace', 'cursive', 'fantasy', 'system-ui']
    };
    const commonFamilies = new Set(
      (fontProfile.commonFamilies || []).map((family) => family.toLowerCase())
    );
    const genericFamilies = new Set(
      (fontProfile.genericFamilies || []).map((family) => family.toLowerCase())
    );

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
              const value = descriptor.get.call(clone);

              record({
                type: 'font-metric-normalized',
                property,
                id: this.id || '',
                fontFamily: getComputedStyle(this).fontFamily,
                normalizedValue: value
              });

              return value;
            } finally {
              clone.remove();
            }
          },
          configurable: true,
          enumerable: descriptor.enumerable
        });
      } catch {
        // Preserve native behavior if Chromium locks the descriptor.
      }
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
      LOW_FLOAT: 0x8DF0,
      MEDIUM_FLOAT: 0x8DF1,
      HIGH_FLOAT: 0x8DF2,
      LOW_INT: 0x8DF3,
      MEDIUM_INT: 0x8DF4,
      HIGH_INT: 0x8DF5
    };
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

    function normalizeNumber(nativeValue, profileValue) {
      return typeof nativeValue === 'number' && Number.isFinite(nativeValue)
        ? Math.min(nativeValue, profileValue)
        : profileValue;
    }

    function normalizeRange(nativeValue, profileValue) {
      if (!profileValue) {
        return nativeValue;
      }

      const values = Array.from(nativeValue || []);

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
      if (parameter === constants.VENDOR) return webglProfile.reportedVendor || 'WebKit';
      if (parameter === constants.RENDERER) return webglProfile.reportedRenderer || 'WebKit WebGL';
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
      if (parameter === constants.UNMASKED_VENDOR_WEBGL) return webglProfile.vendor || guardProfile.webglVendor;
      if (parameter === constants.UNMASKED_RENDERER_WEBGL) return webglProfile.renderer || guardProfile.webglRenderer;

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
        rangeMin: Math.min(Number(nativePrecision.rangeMin) || target.rangeMin, target.rangeMin),
        rangeMax: Math.min(Number(nativePrecision.rangeMax) || target.rangeMax, target.rangeMax),
        precision: Math.min(Number(nativePrecision.precision) || target.precision, target.precision)
      };
    }

    function protectContext(WebGlClass, contextType) {
      if (!WebGlClass) {
        return;
      }

      wrapMethod(WebGlClass.prototype, 'getParameter', (original) =>
        function protectedGetParameter(parameter) {
          return normalizeParameter(
            parameter,
            original.call(this, parameter),
            contextType
          );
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
          const attributes = original.apply(this, args);
          return attributes
            ? { ...attributes, ...webglProfile.contextAttributes }
            : attributes;
        }
      );
    }

    protectContext(window.WebGLRenderingContext, 'webgl');
    protectContext(window.WebGL2RenderingContext, 'webgl2');

    record({
      type: 'webgl-install',
      installed: true,
      webgl: typeof WebGLRenderingContext !== 'undefined',
      webgl2: typeof WebGL2RenderingContext !== 'undefined'
    });
  }

  installCanvasGuard();
  installWebGlGuard();
  installFontAccessGuard();
  installFontMetricGuard();
})();
`;
}

module.exports = {
  createCdpCanvasGuardScript
};
