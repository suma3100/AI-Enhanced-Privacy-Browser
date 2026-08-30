const { contextBridge, ipcRenderer } = require('electron');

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

function defineNavigatorValue(name, value) {
  try {
    Object.defineProperty(Navigator.prototype, name, {
      get: () => value,
      configurable: true
    });
  } catch {
    // Some Chromium properties are non-configurable in specific frames.
  }
}

function patchCanvas() {
  const originalToDataURL = HTMLCanvasElement.prototype.toDataURL;
  const originalGetImageData = CanvasRenderingContext2D.prototype.getImageData;

  HTMLCanvasElement.prototype.toDataURL = function patchedToDataURL(...args) {
    const context = this.getContext('2d');

    if (context && this.width > 0 && this.height > 0) {
      context.save();
      context.globalAlpha = 0.01;
      context.fillStyle = 'rgb(1, 1, 1)';
      context.fillRect(0, 0, 1, 1);
      context.restore();
    }

    return originalToDataURL.apply(this, args);
  };

  CanvasRenderingContext2D.prototype.getImageData = function patchedGetImageData(...args) {
    const imageData = originalGetImageData.apply(this, args);

    for (let i = 0; i < imageData.data.length; i += 64) {
      imageData.data[i] = imageData.data[i] ^ 1;
    }

    return imageData;
  };
}

function patchWebGl() {
  const genericVendor = 'Intel Inc.';
  const genericRenderer = 'Intel Iris OpenGL Engine';
  const debugInfoConstant = 0x9245;
  const debugRendererConstant = 0x9246;

  for (const WebGlClass of [window.WebGLRenderingContext, window.WebGL2RenderingContext].filter(Boolean)) {
    const originalGetParameter = WebGlClass.prototype.getParameter;

    WebGlClass.prototype.getParameter = function patchedGetParameter(parameter) {
      if (parameter === debugInfoConstant) {
        return genericVendor;
      }

      if (parameter === debugRendererConstant) {
        return genericRenderer;
      }

      return originalGetParameter.call(this, parameter);
    };
  }
}

function patchAudio() {
  if (!window.AudioBuffer) {
    return;
  }

  const originalGetChannelData = AudioBuffer.prototype.getChannelData;

  AudioBuffer.prototype.getChannelData = function patchedGetChannelData(...args) {
    const data = originalGetChannelData.apply(this, args);

    for (let i = 0; i < data.length; i += 100) {
      data[i] += 0.0000001;
    }

    return data;
  };
}

function hidePlugins() {
  defineNavigatorValue('plugins', Object.freeze([]));
  defineNavigatorValue('mimeTypes', Object.freeze([]));
}

function patchScreenMetadata() {
  try {
    Object.defineProperty(Screen.prototype, 'colorDepth', {
      get: () => 24,
      configurable: true
    });
    Object.defineProperty(Screen.prototype, 'pixelDepth', {
      get: () => 24,
      configurable: true
    });
  } catch {
    // Width and height are intentionally not spoofed because that can break layouts.
  }
}

async function applyProtection() {
  const config = await ipcRenderer.invoke('privacy:get-fingerprint-config');

  if (!config.enabled) {
    return;
  }

  defineNavigatorValue('userAgent', config.genericUserAgent);
  defineNavigatorValue('platform', 'Win32');
  defineNavigatorValue('language', 'en-US');
  defineNavigatorValue('languages', Object.freeze(['en-US', 'en']));
  defineNavigatorValue('hardwareConcurrency', 4);
  defineNavigatorValue('deviceMemory', 4);
  hidePlugins();
  patchScreenMetadata();
  patchCanvas();
  patchWebGl();
  patchAudio();

  window.__privacyBrowserFingerprintProtection = {
    enabled: true,
    note: 'Prototype fingerprinting resistance is active for this page.'
  };
}

try {
try {
  contextBridge.exposeInMainWorld('phishingWarningPage', {
    getState(token) {
      return ipcRenderer.invoke('phishing:get-warning-page-state', token);
    },
    proceed(token) {
      return ipcRenderer.invoke('phishing:proceed-warning', token);
    },
    goBack() {
      return ipcRenderer.invoke('phishing:warning-go-back');
    }
  });
} catch (error) {
  console.warn('Phishing warning preload API unavailable:', error);
}
} catch (error) {
  console.warn('Phishing warning preload API unavailable:', error);
}

applyProtection().catch((error) => {
  console.warn('Fingerprint protection preload failed:', error);
});
