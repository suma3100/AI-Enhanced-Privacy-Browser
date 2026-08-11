const { app, BrowserWindow, session } = require('electron');

const {
  createFingerprintGuard
} = require('../src/features/fingerprinting/guard/fingerprintGuard');
const {
  createCdpCanvasGuardScript
} = require('../src/features/fingerprinting/guard/cdpCanvasGuard');
const {
  DEFAULT_WEBGL_PROFILE
} = require('../src/features/fingerprinting/guard/webglProfile');

const TARGET_URL = 'https://browserleaks.com/webgl';
const LOAD_TIMEOUT_MS = 60000;
const HASH_TIMEOUT_MS = 60000;
let activeHeaderProfile = null;
let headersConfigured = false;

app.commandLine.appendSwitch(
  'disable-features',
  'WebGPU,WebGPUService,BatteryStatus,NetworkInformation'
);
app.commandLine.appendSwitch(
  'force-webrtc-ip-handling-policy',
  'disable_non_proxied_udp'
);

app.on('window-all-closed', () => {});

function skip(reason) {
  console.log('SecureSphere WebGL External Validation');
  console.log(`SKIPPED: ${reason}`);
  app.exit(0);
}

async function withTimeout(promise, timeoutMs, message) {
  let timeout;

  try {
    return await Promise.race([
      promise,
      new Promise((resolve, reject) => {
        timeout = setTimeout(() => reject(new Error(message)), timeoutMs);
      })
    ]);
  } finally {
    clearTimeout(timeout);
  }
}

function configureHeaders(profile) {
  activeHeaderProfile = profile;

  if (headersConfigured) {
    return;
  }

  headersConfigured = true;
  session.defaultSession.webRequest.onBeforeSendHeaders((details, callback) => {
    const currentProfile = activeHeaderProfile;

    if (!currentProfile) {
      callback({});
      return;
    }

    const requestHeaders = {
      ...details.requestHeaders,
      DNT: '1',
      'Sec-GPC': '1',
      'User-Agent': currentProfile.userAgent,
      'Accept-Language': currentProfile.acceptLanguage,
      'Sec-CH-UA': currentProfile.clientHints.brands
        .map((brand) => `"${brand.brand}";v="${brand.version}"`)
        .join(', '),
      'Sec-CH-UA-Mobile': '?0',
      'Sec-CH-UA-Platform': `"${currentProfile.clientHints.platform}"`
    };

    delete requestHeaders.Referer;
    delete requestHeaders.referer;
    delete requestHeaders['X-Client-Data'];

    callback({ requestHeaders });
  });
}

async function installDocumentStartGuard(win, guard) {
  const source = createCdpCanvasGuardScript(guard.getProfile(), {
    diagnostics: true
  });

  if (!win.webContents.debugger.isAttached()) {
    win.webContents.debugger.attach('1.3');
  }

  win.webContents.debugger.on('message', (event, method, params, sessionId) => {
    if (method !== 'Target.attachedToTarget' || !params?.sessionId) {
      return;
    }

    const targetSessionId = params.sessionId || sessionId;

    Promise.all([
      win.webContents.debugger.sendCommand('Page.enable', {}, targetSessionId),
      win.webContents.debugger.sendCommand(
        'Page.addScriptToEvaluateOnNewDocument',
        { source },
        targetSessionId
      )
    ])
      .finally(() => {
        win.webContents.debugger
          .sendCommand('Runtime.runIfWaitingForDebugger', {}, targetSessionId)
          .catch(() => {});
      })
      .catch(() => {});
  });

  await withTimeout(
    win.webContents.debugger.sendCommand('Target.setAutoAttach', {
      autoAttach: true,
      waitForDebuggerOnStart: true,
      flatten: true
    }),
    15000,
    'Timed out enabling CDP target auto-attach.'
  );
  await withTimeout(
    win.webContents.debugger.sendCommand('Page.enable'),
    15000,
    'Timed out enabling CDP Page domain.'
  );
  await withTimeout(
    win.webContents.debugger.sendCommand(
      'Page.addScriptToEvaluateOnNewDocument',
      { source }
    ),
    15000,
    'Timed out installing CDP document-start WebGL guard.'
  );
}

async function createGuardedWindow(guard) {
  const profile = guard.getProfile();
  configureHeaders(profile);

  const win = new BrowserWindow({
    show: false,
    width: 1280,
    height: 900,
    webPreferences: {
      preload: require.resolve('../src/browserPreloadV2.js'),
      additionalArguments: guard.getPreloadArguments(),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true
    }
  });

  await win.loadURL('about:blank');
  win.webContents.setUserAgent(profile.userAgent);
  await installDocumentStartGuard(win, guard);

  return win;
}

async function loadWithTimeout(win, url) {
  await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      cleanup();
      reject(new Error(`Timed out loading ${url}`));
    }, LOAD_TIMEOUT_MS);

    function cleanup() {
      clearTimeout(timeout);
      win.webContents.off('did-finish-load', onFinish);
      win.webContents.off('did-fail-load', onFail);
    }

    function onFinish() {
      cleanup();
      resolve();
    }

    function onFail(event, errorCode, errorDescription, validatedURL) {
      if (errorCode === -3) {
        return;
      }

      cleanup();
      reject(new Error(
        `Load failed ${errorCode} ${errorDescription} ${validatedURL}`
      ));
    }

    win.webContents.on('did-finish-load', onFinish);
    win.webContents.on('did-fail-load', onFail);
    win.loadURL(url);
  });
}

async function reloadWithTimeout(win) {
  await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      cleanup();
      reject(new Error('Timed out reloading BrowserLeaks WebGL.'));
    }, LOAD_TIMEOUT_MS);

    function cleanup() {
      clearTimeout(timeout);
      win.webContents.off('did-finish-load', onFinish);
    }

    function onFinish() {
      cleanup();
      resolve();
    }

    win.webContents.on('did-finish-load', onFinish);
    win.webContents.reload();
  });
}

async function extractBrowserLeaksWebGl(win) {
  return win.webContents.executeJavaScript(`
    (() => {
      const text = document.body ? document.body.innerText : '';
      const lines = text.split(/\\r?\\n/).map((line) => line.trim()).filter(Boolean);
      const hexMatches = [...text.matchAll(/\\b[a-f0-9]{32}\\b/gi)]
        .map((match) => match[0].toLowerCase());

      function labeledHash(label) {
        const pattern = new RegExp(label.replace(/[.*+?^${'{}'}()|[\\]\\\\]/g, '\\\\$&'), 'i');
        for (let index = 0; index < lines.length; index += 1) {
          if (!pattern.test(lines[index])) {
            continue;
          }
          for (
            let offset = index;
            offset <= Math.min(lines.length - 1, index + 6);
            offset += 1
          ) {
            const match = lines[offset].match(/\\b[a-f0-9]{32}\\b/i);
            if (match) return match[0].toLowerCase();
          }
        }
        return null;
      }

      return {
        reportHash:
          labeledHash('WebGL Report Hash') ||
          labeledHash('Report Hash') ||
          hexMatches[0] ||
          null,
        imageHash:
          labeledHash('WebGL Image Hash') ||
          labeledHash('Image Hash') ||
          hexMatches[1] ||
          null,
        hashes: [...new Set(hexMatches)],
        textSample: text.slice(0, 2000),
        title: document.title,
        url: location.href
      };
    })();
  `);
}

async function waitForHashes(win) {
  const startedAt = Date.now();
  let lastResult = null;

  while (Date.now() - startedAt < HASH_TIMEOUT_MS) {
    lastResult = await extractBrowserLeaksWebGl(win);

    if (lastResult.reportHash && lastResult.imageHash) {
      return lastResult;
    }

    await new Promise((resolve) => setTimeout(resolve, 1000));
  }

  throw new Error(
    `BrowserLeaks WebGL hashes did not appear. Last page sample: ${lastResult?.textSample || ''}`
  );
}

function webGlProbeSource() {
  return `
    (() => {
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
        MAX_TEXTURE_MAX_ANISOTROPY_EXT: 0x84FF
      };

      function readContext(type) {
        const canvas = document.createElement('canvas');
        const gl = canvas.getContext(type);

        if (!gl) {
          return { supported: false };
        }

        gl.getExtension('WEBGL_debug_renderer_info');
        gl.getExtension('EXT_texture_filter_anisotropic');

        const values = {};
        for (const [name, value] of Object.entries(constants)) {
          try {
            values[name] = gl.getParameter(value);
          } catch (error) {
            values[name] = { error: error.message };
          }
        }

        const precision = {};
        for (const shaderType of [
          ['VERTEX_SHADER', gl.VERTEX_SHADER],
          ['FRAGMENT_SHADER', gl.FRAGMENT_SHADER]
        ]) {
          for (const precisionType of [
            ['LOW_FLOAT', gl.LOW_FLOAT],
            ['MEDIUM_FLOAT', gl.MEDIUM_FLOAT],
            ['HIGH_FLOAT', gl.HIGH_FLOAT],
            ['LOW_INT', gl.LOW_INT],
            ['MEDIUM_INT', gl.MEDIUM_INT],
            ['HIGH_INT', gl.HIGH_INT]
          ]) {
            const result = gl.getShaderPrecisionFormat(shaderType[1], precisionType[1]);
            precision[shaderType[0] + ':' + precisionType[0]] = result
              ? {
                  rangeMin: result.rangeMin,
                  rangeMax: result.rangeMax,
                  precision: result.precision
                }
              : null;
          }
        }

        const extensions = gl.getSupportedExtensions() || [];
        const extensionAvailability = Object.fromEntries(
          extensions.map((extension) => [
            extension,
            Boolean(gl.getExtension(extension))
          ])
        );
        while (gl.getError() !== gl.NO_ERROR) {}

        return {
          supported: true,
          values,
          extensions,
          extensionAvailability,
          attributes: gl.getContextAttributes(),
          compatibility: runCompatibilityProbe(gl),
          getParameterName: Object.getPrototypeOf(gl).getParameter.name,
          getSupportedExtensionsName:
            Object.getPrototypeOf(gl).getSupportedExtensions.name,
          getShaderPrecisionFormatName:
            Object.getPrototypeOf(gl).getShaderPrecisionFormat.name
        };
      }

      function runCompatibilityProbe(gl) {
        try {
          while (gl.getError() !== gl.NO_ERROR) {}
          const isWebGl2 =
            typeof WebGL2RenderingContext !== 'undefined' &&
            gl instanceof WebGL2RenderingContext;
          const vertexShader = gl.createShader(gl.VERTEX_SHADER);
          gl.shaderSource(
            vertexShader,
            isWebGl2
              ? '#version 300 es\\nin vec2 p; void main() { gl_Position = vec4(p, 0.0, 1.0); }'
              : 'attribute vec2 p; void main() { gl_Position = vec4(p, 0.0, 1.0); }'
          );
          gl.compileShader(vertexShader);

          const fragmentShader = gl.createShader(gl.FRAGMENT_SHADER);
          gl.shaderSource(
            fragmentShader,
            isWebGl2
              ? '#version 300 es\\nprecision mediump float; out vec4 secureSphereColor; void main() { secureSphereColor = vec4(0.1, 0.4, 0.8, 1.0); }'
              : 'precision mediump float; void main() { gl_FragColor = vec4(0.1, 0.4, 0.8, 1.0); }'
          );
          gl.compileShader(fragmentShader);

          const program = gl.createProgram();
          gl.attachShader(program, vertexShader);
          gl.attachShader(program, fragmentShader);
          gl.linkProgram(program);

          const shaderOk =
            gl.getShaderParameter(vertexShader, gl.COMPILE_STATUS) &&
            gl.getShaderParameter(fragmentShader, gl.COMPILE_STATUS) &&
            gl.getProgramParameter(program, gl.LINK_STATUS);

          const buffer = gl.createBuffer();
          gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
          gl.bufferData(
            gl.ARRAY_BUFFER,
            new Float32Array([-1, -1, 1, -1, -1, 1]),
            gl.STATIC_DRAW
          );
          gl.useProgram(program);
          const location = gl.getAttribLocation(program, 'p');
          gl.enableVertexAttribArray(location);
          gl.vertexAttribPointer(location, 2, gl.FLOAT, false, 0, 0);

          const texture = gl.createTexture();
          gl.bindTexture(gl.TEXTURE_2D, texture);
          gl.texImage2D(
            gl.TEXTURE_2D,
            0,
            gl.RGBA,
            1,
            1,
            0,
            gl.RGBA,
            gl.UNSIGNED_BYTE,
            new Uint8Array([255, 0, 0, 255])
          );
          gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST);
          gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST);

          const framebuffer = gl.createFramebuffer();
          gl.bindFramebuffer(gl.FRAMEBUFFER, framebuffer);
          gl.framebufferTexture2D(
            gl.FRAMEBUFFER,
            gl.COLOR_ATTACHMENT0,
            gl.TEXTURE_2D,
            texture,
            0
          );
          gl.bindTexture(gl.TEXTURE_2D, null);
          const framebufferOk =
            gl.checkFramebufferStatus(gl.FRAMEBUFFER) === gl.FRAMEBUFFER_COMPLETE;

          gl.viewport(0, 0, 1, 1);
          gl.drawArrays(gl.TRIANGLES, 0, 3);

          return {
            ok: Boolean(shaderOk && framebufferOk && gl.getError() === gl.NO_ERROR),
            shaderOk: Boolean(shaderOk),
            framebufferOk,
            shaderVersion: isWebGl2 ? 'webgl2' : 'webgl1'
          };
        } catch (error) {
          return {
            ok: false,
            error: error.message
          };
        }
      }

      return {
        webgl: readContext('webgl'),
        webgl2: readContext('webgl2')
      };
    })();
  `;
}

async function collectProbe(win) {
  return win.webContents.executeJavaScript(webGlProbeSource());
}

async function collectNativeProbe() {
  const win = new BrowserWindow({
    show: false,
    width: 640,
    height: 480,
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true
    }
  });

  try {
    await win.loadURL('about:blank');
    return await collectProbe(win);
  } finally {
    win.destroy();
  }
}

async function runBrowserLeaksPass(label) {
  const guard = createFingerprintGuard();
  guard.setEnabled(true);
  const win = await createGuardedWindow(guard);

  try {
    await loadWithTimeout(win, TARGET_URL);
    const initial = await waitForHashes(win);
    const initialProbe = await collectProbe(win);

    await reloadWithTimeout(win);
    const refreshed = await waitForHashes(win);
    const refreshProbe = await collectProbe(win);

    return {
      label,
      initial,
      refreshed,
      initialProbe,
      refreshProbe,
      profile: guard.getProfile().webgl
    };
  } finally {
    win.destroy();
  }
}

function includesOnlyAvailableExtensions(report) {
  for (const contextName of ['webgl', 'webgl2']) {
    const context = report[contextName];

    if (!context?.supported) {
      continue;
    }

    for (const extension of context.extensions) {
      if (!context.extensionAvailability[extension]) {
        return false;
      }
    }
  }

  return true;
}

function normalizedValuesMatchProfile(probe, profile) {
  const webgl = probe.webgl;

  if (!webgl?.supported) {
    return false;
  }

  const values = webgl.values;

  return (
    values.UNMASKED_VENDOR_WEBGL === profile.vendor &&
    values.UNMASKED_RENDERER_WEBGL === profile.renderer &&
    values.VENDOR === profile.reportedVendor &&
    values.RENDERER === profile.reportedRenderer &&
    values.MAX_TEXTURE_SIZE <= profile.numericLimits.MAX_TEXTURE_SIZE &&
    values.MAX_RENDERBUFFER_SIZE <= profile.numericLimits.MAX_RENDERBUFFER_SIZE &&
    JSON.stringify(Array.from(values.MAX_VIEWPORT_DIMS || [])) ===
      JSON.stringify(profile.rangeLimits.MAX_VIEWPORT_DIMS)
  );
}

function nativeLeakageBlocked(nativeProbe, protectedProbe, profile) {
  const nativeWebgl = nativeProbe.webgl;
  const protectedWebgl = protectedProbe.webgl;

  if (!nativeWebgl?.supported || !protectedWebgl?.supported) {
    return false;
  }

  const rareExtensions = [
    'EXT_clip_control',
    'WEBGL_debug_shaders',
    'WEBGL_multi_draw',
    'WEBGL_polygon_mode',
    'WEBGL_provoking_vertex',
    'WEBGL_stencil_texturing',
    'EXT_disjoint_timer_query_webgl2'
  ];
  const rareExtensionBlocked = rareExtensions.every((extension) =>
    !protectedWebgl.extensions.includes(extension) &&
    !protectedProbe.webgl2.extensions.includes(extension)
  );
  const profileApplied = normalizedValuesMatchProfile(protectedProbe, profile);
  const nativeValuesDiffer =
    JSON.stringify(nativeWebgl.extensions) !==
      JSON.stringify(protectedWebgl.extensions) ||
    nativeWebgl.values.MAX_TEXTURE_SIZE !== protectedWebgl.values.MAX_TEXTURE_SIZE ||
    nativeWebgl.values.MAX_VIEWPORT_DIMS?.[0] !==
      protectedWebgl.values.MAX_VIEWPORT_DIMS?.[0];

  return rareExtensionBlocked && profileApplied && nativeValuesDiffer;
}

async function run() {
  await app.whenReady();

  console.log('SecureSphere WebGL External Validation');
  setTimeout(() => {
    console.error('SecureSphere WebGL external validation timed out.');
    app.exit(1);
  }, 240000).unref?.();

  let nativeProbe;
  let first;
  let second;

  try {
    nativeProbe = await collectNativeProbe();
    first = await runBrowserLeaksPass('session-1');
    second = await runBrowserLeaksPass('session-2');
  } catch (error) {
    const message = String(error.message || error);

    if (
      /ERR_INTERNET_DISCONNECTED|ERR_NAME_NOT_RESOLVED|ERR_CONNECTION|ERR_TIMED_OUT|Timed out loading/i
        .test(message)
    ) {
      skip(message);
      return;
    }

    throw error;
  }

  const profile = first.profile || DEFAULT_WEBGL_PROFILE;
  const sameSessionReportStable =
    first.initial.reportHash === first.refreshed.reportHash;
  const sameSessionImageStable =
    first.initial.imageHash === first.refreshed.imageHash;
  const crossSessionImageRandomized =
    first.initial.imageHash !== second.initial.imageHash;
  const webglPass = Boolean(first.initialProbe.webgl?.supported);
  const webgl2Pass = Boolean(first.initialProbe.webgl2?.supported);
  const vendorPass =
    first.initialProbe.webgl.values.UNMASKED_VENDOR_WEBGL === profile.vendor;
  const rendererPass =
    first.initialProbe.webgl.values.UNMASKED_RENDERER_WEBGL === profile.renderer;
  const capabilityPass =
    normalizedValuesMatchProfile(first.initialProbe, profile) &&
    includesOnlyAvailableExtensions(first.initialProbe);
  const compatibilityPass =
    Boolean(first.initialProbe.webgl?.compatibility?.ok) &&
    Boolean(first.initialProbe.webgl2?.compatibility?.ok);
  const nativeLeakagePass =
    nativeLeakageBlocked(nativeProbe, first.initialProbe, profile);

  console.log(`Initial Report Hash: ${first.initial.reportHash}`);
  console.log(`Refresh Report Hash: ${first.refreshed.reportHash}`);
  console.log(`New-session Report Hash: ${second.initial.reportHash}`);
  console.log(`Initial Image Hash: ${first.initial.imageHash}`);
  console.log(`Refresh Image Hash: ${first.refreshed.imageHash}`);
  console.log(`New-session Image Hash: ${second.initial.imageHash}`);
  console.log(`WebGL: ${webglPass ? 'PASS' : 'FAIL'}`);
  console.log(`WebGL2: ${webgl2Pass ? 'PASS' : 'FAIL'}`);
  console.log(`Vendor normalization: ${vendorPass ? 'PASS' : 'FAIL'}`);
  console.log(`Renderer normalization: ${rendererPass ? 'PASS' : 'FAIL'}`);
  console.log(`Capability normalization: ${capabilityPass ? 'PASS' : 'FAIL'}`);
  console.log(`Performance/compatibility: ${compatibilityPass ? 'PASS' : 'FAIL'}`);
  console.log(`Same-session report stability: ${sameSessionReportStable ? 'PASS' : 'FAIL'}`);
  console.log(`Same-session image stability: ${sameSessionImageStable ? 'PASS' : 'FAIL'}`);
  console.log(`Cross-session image randomization: ${crossSessionImageRandomized ? 'PASS' : 'FAIL'}`);
  console.log(`Native high-entropy leakage: ${nativeLeakagePass ? 'PASS' : 'FAIL'}`);
  console.log('Native/protected comparison:');
  console.log(JSON.stringify({
    native: {
      webgl: nativeProbe.webgl?.values,
      webgl2: nativeProbe.webgl2?.values,
      webglExtensions: nativeProbe.webgl?.extensions,
      webgl2Extensions: nativeProbe.webgl2?.extensions
    },
      protected: {
        webgl: first.initialProbe.webgl?.values,
        webgl2: first.initialProbe.webgl2?.values,
        webglExtensions: first.initialProbe.webgl?.extensions,
        webgl2Extensions: first.initialProbe.webgl2?.extensions,
        webglCompatibility: first.initialProbe.webgl?.compatibility,
        webgl2Compatibility: first.initialProbe.webgl2?.compatibility
      }
  }, null, 2));

  if (
    !webglPass ||
    !webgl2Pass ||
    !vendorPass ||
    !rendererPass ||
    !capabilityPass ||
    !compatibilityPass ||
    !sameSessionImageStable ||
    !crossSessionImageRandomized ||
    !nativeLeakagePass
  ) {
    throw new Error('SecureSphere WebGL external validation failed.');
  }

  console.log('SecureSphere WebGL External Validation: PASS');
  app.quit();
}

run().catch((error) => {
  console.error(error);
  app.exit(1);
});
