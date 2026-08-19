const net = require('net');

const TOR_HOST = '127.0.0.1';
const TOR_PORTS = [9150, 9050];
const TEST_URL = 'https://check.torproject.org/';
const PROXY_BYPASS_RULES = '<local>;privabrowse://*';
const TOR_STATES = Object.freeze({
  STOPPED: 'STOPPED',
  STARTING: 'STARTING',
  READY: 'READY',
  FAILED: 'FAILED'
});
const TOR_SOURCES = Object.freeze({
  MANAGED: 'managed',
  DEVELOPMENT_FALLBACK: 'external-development-fallback',
  UNAVAILABLE: 'unavailable'
});

function createProxyUrl(port) {
  return `socks5://${TOR_HOST}:${port}`;
}

function createUnavailableMessage() {
  return 'Managed Tor runtime unavailable. Local Tor development fallback not detected.';
}

function createSourceLabel(source) {
  if (source === TOR_SOURCES.MANAGED) {
    return 'SecureSphere Embedded Tor';
  }

  if (source === TOR_SOURCES.DEVELOPMENT_FALLBACK) {
    return 'Local Tor development fallback';
  }

  return 'Tor unavailable';
}

function checkTorPort(port, timeoutMs = 900) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;

    function finish(result) {
      if (!settled) {
        settled = true;
        socket.destroy();
        resolve(result);
      }
    }

    socket.setTimeout(timeoutMs);
    socket.once('connect', () => {
      console.log(`[tor] Port check ${TOR_HOST}:${port}: open`);
      finish({ port, available: true });
    });
    socket.once('timeout', () => {
      console.log(`[tor] Port check ${TOR_HOST}:${port}: timeout`);
      finish({ port, available: false, error: 'timeout' });
    });
    socket.once('error', (error) => {
      console.log(`[tor] Port check ${TOR_HOST}:${port}: ${error.code || error.message}`);
      finish({ port, available: false, error: error.code || error.message });
    });
    socket.connect(port, TOR_HOST);
  });
}

async function detectTorProxy() {
  const checks = [];

  for (const port of TOR_PORTS) {
    const result = await checkTorPort(port);
    checks.push(result);

    if (result.available) {
      const proxyUrl = createProxyUrl(port);
      console.log(`[tor] Selected proxy ${proxyUrl}`);
      return {
        available: true,
        host: TOR_HOST,
        port,
        proxyUrl,
        source: TOR_SOURCES.DEVELOPMENT_FALLBACK,
        checks
      };
    }
  }

  console.log('[tor] No local Tor SOCKS proxy detected.');
  return {
    available: false,
    host: TOR_HOST,
    port: null,
    proxyUrl: '',
    source: TOR_SOURCES.UNAVAILABLE,
    checks
  };
}

function proxyResolutionMatches(resolveProxyResult, port) {
  const value = String(resolveProxyResult || '').toLowerCase();
  return value.includes('socks') && value.includes(TOR_HOST) && value.includes(String(port));
}

async function closeConnectionsIfPossible(sessionToUpdate) {
  if (typeof sessionToUpdate.closeAllConnections === 'function') {
    await sessionToUpdate.closeAllConnections();
  }
}

async function verifySessionProxy(sessionToCheck, port) {
  const resolveProxyResult = await sessionToCheck.resolveProxy(TEST_URL);
  const active = proxyResolutionMatches(resolveProxyResult, port);

  console.log(`[tor] resolveProxy(${TEST_URL}) => ${resolveProxyResult}`);
  console.log(`[tor] Proxy active: ${active}`);

  return {
    active,
    resolveProxyResult
  };
}

function createTorService(
  targetSession,
  settingsStore,
  runtimeManager = null,
  options = {}
) {
  const failClosedOnUnavailable = Boolean(options.failClosedOnUnavailable);
  const blockedProxyUrl = options.blockedProxyUrl || 'socks5://127.0.0.1:9';
  const detectFallbackProxy = options.detectTorProxy || detectTorProxy;
  const checkManagedPort = options.checkManagedPort || checkTorPort;
  const appliedSessions = new WeakMap();
  let ensurePromise = null;
  let status = {
    enabled: Boolean(settingsStore.get('torMode')),
    state: TOR_STATES.STOPPED,
    available: false,
    connected: false,
    source: TOR_SOURCES.UNAVAILABLE,
    sourceLabel: createSourceLabel(TOR_SOURCES.UNAVAILABLE),
    host: TOR_HOST,
    port: null,
    proxyUrl: '',
    proxy: '',
    checkedPorts: TOR_PORTS,
    resolveProxyResult: '',
    message: 'Tor Disabled',
    failClosed: failClosedOnUnavailable,
    lastEnsureMs: 0,
    startupMs: 0,
    runtime: runtimeManager ? runtimeManager.getStatus() : null
  };

  async function setDirect(sessionToUpdate) {
    console.log('[tor] Disabling Tor proxy and returning to direct mode.');
    await sessionToUpdate.setProxy({ mode: 'direct' });
    await sessionToUpdate.forceReloadProxyConfig();
    await closeConnectionsIfPossible(sessionToUpdate);
    appliedSessions.delete(sessionToUpdate);
  }

  async function setBlocked(sessionToUpdate) {
    console.log('[tor] Strong Anonymity unavailable; blocking anonymous session.');
    await sessionToUpdate.setProxy({
      proxyRules: blockedProxyUrl,
      proxyBypassRules: PROXY_BYPASS_RULES
    });
    await sessionToUpdate.forceReloadProxyConfig();
    await closeConnectionsIfPossible(sessionToUpdate);
    appliedSessions.set(sessionToUpdate, blockedProxyUrl);
  }

  async function setTorProxy(sessionToUpdate, proxyUrl) {
    if (appliedSessions.get(sessionToUpdate) === proxyUrl) {
      console.log(`[tor] Reusing Electron proxy: ${proxyUrl}`);
      return;
    }

    console.log(`[tor] Applying Electron proxy: ${proxyUrl}`);
    await sessionToUpdate.setProxy({
      proxyRules: proxyUrl,
      proxyBypassRules: PROXY_BYPASS_RULES
    });
    await sessionToUpdate.forceReloadProxyConfig();
    await closeConnectionsIfPossible(sessionToUpdate);
    appliedSessions.set(sessionToUpdate, proxyUrl);
  }

  async function detectManagedProxy() {
    if (!runtimeManager) {
      return null;
    }

    const runtimeStatus = await runtimeManager.start();
    status.runtime = runtimeStatus;

    if (!runtimeStatus.running || !runtimeStatus.socksPort) {
      return null;
    }

    const check = await checkManagedPort(runtimeStatus.socksPort);

    if (!check.available) {
      return null;
    }

    const proxyUrl = createProxyUrl(runtimeStatus.socksPort);
    console.log(`[tor] Selected managed proxy ${proxyUrl}`);

    return {
      available: true,
      host: runtimeStatus.socksHost || TOR_HOST,
      port: runtimeStatus.socksPort,
      proxyUrl,
      source: TOR_SOURCES.MANAGED,
      checks: [check]
    };
  }

  async function detectPreferredProxy() {
    const managedDetection = await detectManagedProxy();

    if (managedDetection?.available) {
      return managedDetection;
    }

    const fallbackDetection = await detectFallbackProxy();
    return {
      ...fallbackDetection,
      source: fallbackDetection.available
        ? fallbackDetection.source || TOR_SOURCES.DEVELOPMENT_FALLBACK
        : TOR_SOURCES.UNAVAILABLE
    };
  }

  function updateUnavailable(detection) {
    status.enabled = false;
    status.state = TOR_STATES.FAILED;
    status.available = false;
    status.connected = false;
    status.source = TOR_SOURCES.UNAVAILABLE;
    status.sourceLabel = createSourceLabel(status.source);
    status.port = null;
    status.proxyUrl = '';
    status.proxy = '';
    status.resolveProxyResult = '';
    status.message = createUnavailableMessage();
    status.checks = detection.checks;
    settingsStore.set('torMode', false);
  }

  function updateConnected(detection, verification) {
    status.enabled = true;
    status.state = TOR_STATES.READY;
    status.available = true;
    status.connected = true;
    status.source = detection.source;
    status.sourceLabel = createSourceLabel(detection.source);
    status.host = detection.host;
    status.port = detection.port;
    status.proxyUrl = detection.proxyUrl;
    status.proxy = detection.proxyUrl;
    status.resolveProxyResult = verification.resolveProxyResult;
    status.message =
      `Strong Anonymity ready through ${status.sourceLabel} (${detection.host}:${detection.port})`;
    status.checks = detection.checks;
    settingsStore.set('lastWorkingTorPort', detection.port);
  }

  async function apply(enable) {
    const startedAt = Date.now();
    status.enabled = Boolean(enable);
    console.log(`[tor] Tor mode ${status.enabled ? 'enabled' : 'disabled'}.`);

    if (!status.enabled) {
      if (runtimeManager) {
        await runtimeManager.stop();
      }

      await setDirect(targetSession);
      status.state = TOR_STATES.STOPPED;
      status.available = false;
      status.connected = false;
      status.source = TOR_SOURCES.UNAVAILABLE;
      status.sourceLabel = createSourceLabel(status.source);
      status.port = null;
      status.proxyUrl = '';
      status.proxy = '';
      status.resolveProxyResult = '';
      status.message = 'Tor Disabled';
      status.startupMs = Date.now() - startedAt;
      status.runtime = runtimeManager ? runtimeManager.getStatus() : null;
      return { ...status };
    }

    if (status.state === TOR_STATES.READY && status.connected && status.proxyUrl) {
      status.lastEnsureMs = Date.now() - startedAt;
      console.log(`[anonymous] ensure routing: ${status.lastEnsureMs} ms`);
      console.log(`[anonymous] Tor state: ${status.state}`);
      return { ...status };
    }

    status.state = TOR_STATES.STARTING;
    status.message = 'Preparing Strong Anonymity...';
    const detection = await detectPreferredProxy();

    if (!detection.available) {
      if (failClosedOnUnavailable) {
        await setBlocked(targetSession);
      } else {
        await setDirect(targetSession);
      }

      updateUnavailable(detection);
      status.failClosed = failClosedOnUnavailable;
      status.message = failClosedOnUnavailable
        ? 'Strong Anonymity unavailable. Anonymous navigation is blocked.'
        : status.message;
      status.runtime = runtimeManager ? runtimeManager.getStatus() : null;
      status.startupMs = Date.now() - startedAt;
      console.log(`[anonymous] Tor state: ${status.state}`);
      return { ...status };
    }

    try {
      await setTorProxy(targetSession, detection.proxyUrl);
      const verification = await verifySessionProxy(targetSession, detection.port);

      if (!verification.active) {
        if (failClosedOnUnavailable) {
          await setBlocked(targetSession);
        } else {
          await setDirect(targetSession);
        }

        status.enabled = false;
        status.state = TOR_STATES.FAILED;
        status.available = true;
        status.connected = false;
        status.failClosed = failClosedOnUnavailable;
        status.source = detection.source;
        status.sourceLabel = createSourceLabel(detection.source);
        status.host = detection.host;
        status.port = detection.port;
        status.proxyUrl = detection.proxyUrl;
        status.proxy = detection.proxyUrl;
        status.resolveProxyResult = verification.resolveProxyResult;
        status.message = failClosedOnUnavailable
          ? 'Strong Anonymity unavailable. Anonymous navigation is blocked because Electron is not routing through Tor.'
          : `Tor proxy found at ${detection.host}:${detection.port}, but Electron is not routing through it.`;
        status.checks = detection.checks;
        settingsStore.set('torMode', false);
        status.startupMs = Date.now() - startedAt;
        console.log(`[anonymous] Tor state: ${status.state}`);
        return { ...status };
      }

      updateConnected(detection, verification);
      status.runtime = runtimeManager ? runtimeManager.getStatus() : null;
      status.startupMs = Date.now() - startedAt;
      console.log(`[anonymous] Tor startup: ${status.startupMs} ms`);
      console.log(`[anonymous] Tor state: ${status.state}`);
      return { ...status };
    } catch (error) {
      console.warn('[tor] Error applying proxy:', error);
      if (failClosedOnUnavailable) {
        await setBlocked(targetSession);
      } else {
        await setDirect(targetSession);
      }

      status.enabled = false;
      status.state = TOR_STATES.FAILED;
      status.available = true;
      status.connected = false;
      status.failClosed = failClosedOnUnavailable;
      status.source = detection.source;
      status.sourceLabel = createSourceLabel(detection.source);
      status.host = detection.host;
      status.port = detection.port;
      status.proxyUrl = detection.proxyUrl;
      status.proxy = detection.proxyUrl;
      status.message = failClosedOnUnavailable
        ? `Strong Anonymity unavailable. Anonymous navigation is blocked: ${error.message}`
        : `Tor proxy error: ${error.message}`;
      status.checks = detection.checks;
      status.runtime = runtimeManager ? runtimeManager.getStatus() : null;
      settingsStore.set('torMode', false);
      status.startupMs = Date.now() - startedAt;
      console.log(`[anonymous] Tor state: ${status.state}`);
      return { ...status };
    }
  }

  async function ensure() {
    const startedAt = Date.now();

    if (status.state === TOR_STATES.READY && status.connected && status.proxyUrl) {
      if (appliedSessions.get(targetSession) !== status.proxyUrl) {
        await setTorProxy(targetSession, status.proxyUrl);
      }
      status.lastEnsureMs = Date.now() - startedAt;
      console.log(`[anonymous] ensure routing: ${status.lastEnsureMs} ms`);
      console.log(`[anonymous] Tor state: ${status.state}`);
      return { ...status };
    }

    if (!ensurePromise) {
      ensurePromise = apply(true).finally(() => {
        ensurePromise = null;
      });
    }

    const result = await ensurePromise;
    status.lastEnsureMs = Date.now() - startedAt;
    console.log(`[anonymous] ensure routing: ${status.lastEnsureMs} ms`);
    return result;
  }

  async function applyToSession(sessionToUpdate) {
    if (!status.enabled || !status.connected) {
      if (failClosedOnUnavailable && (status.enabled || status.state === TOR_STATES.FAILED)) {
        await setBlocked(sessionToUpdate);
      } else {
        await setDirect(sessionToUpdate);
      }

      return { ...status };
    }

    if (appliedSessions.get(sessionToUpdate) === status.proxyUrl) {
      return { ...status };
    }

    await setTorProxy(sessionToUpdate, status.proxyUrl);
    const verification = await verifySessionProxy(sessionToUpdate, status.port);

    if (!verification.active) {
      if (failClosedOnUnavailable) {
        await setBlocked(sessionToUpdate);
      } else {
        await setDirect(sessionToUpdate);
      }

      status.enabled = false;
      status.state = TOR_STATES.FAILED;
      status.connected = false;
      status.failClosed = failClosedOnUnavailable;
      status.resolveProxyResult = verification.resolveProxyResult;
      status.message = failClosedOnUnavailable
        ? 'Strong Anonymity unavailable. Anonymous navigation is blocked because Tor routing could not be verified.'
        : `Tor proxy configured, but Electron resolved ${TEST_URL} as ${verification.resolveProxyResult}`;
      settingsStore.set('torMode', false);
    }

    return { ...status };
  }

  return {
    apply,
    ensure,
    applyToSession,
    async checkAvailability() {
      const detection = await detectPreferredProxy();

      if (!detection.available) {
        return {
          available: false,
          connected: status.connected,
          proxyActive: false,
          source: TOR_SOURCES.UNAVAILABLE,
          sourceLabel: createSourceLabel(TOR_SOURCES.UNAVAILABLE),
          message: createUnavailableMessage(),
          checkedPorts: TOR_PORTS,
          checks: detection.checks,
          runtime: runtimeManager ? runtimeManager.getStatus() : null
        };
      }

      const verification = status.enabled
        ? await verifySessionProxy(targetSession, detection.port)
        : { active: false, resolveProxyResult: 'Tor Mode is disabled' };

      return {
        available: true,
        connected: status.connected,
        proxyActive: verification.active,
        source: detection.source,
        sourceLabel: createSourceLabel(detection.source),
        host: detection.host,
        port: detection.port,
        proxyUrl: detection.proxyUrl,
        checkedPorts: TOR_PORTS,
        checks: detection.checks,
        resolveProxyResult: verification.resolveProxyResult,
        runtime: runtimeManager ? runtimeManager.getStatus() : null,
        message: status.enabled
          ? verification.active
            ? `Strong Anonymity ready through ${createSourceLabel(detection.source)} (${detection.host}:${detection.port})`
            : `Tor proxy detected at ${detection.host}:${detection.port}, but routing is not active.`
          : `Tor proxy detected at ${detection.host}:${detection.port}. Turn on Tor Mode to use it.`
      };
    },
    async verifyRouting() {
      if (!status.enabled || !status.connected || !status.port) {
        return {
          active: false,
          message: status.message,
          status: { ...status }
        };
      }

      const verification = await verifySessionProxy(targetSession, status.port);
      status.resolveProxyResult = verification.resolveProxyResult;
      status.connected = verification.active;
      status.state = verification.active ? TOR_STATES.READY : TOR_STATES.FAILED;

      if (!verification.active) {
        status.message = `Tor proxy configured, but Electron resolved ${TEST_URL} as ${verification.resolveProxyResult}`;
      }

      return {
        active: verification.active,
        message: status.message,
        status: { ...status }
      };
    },
    getStatus() {
      return {
        ...status,
        runtime: runtimeManager ? runtimeManager.getStatus() : status.runtime
      };
    }
  };
}

module.exports = {
  createTorService,
  detectTorProxy,
  checkTorPort,
  TOR_PORTS,
  TOR_HOST,
  TOR_STATES,
  TOR_SOURCES,
  PROXY_BYPASS_RULES
};
