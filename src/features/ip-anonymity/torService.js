const net = require('net');

const TOR_HOST = '127.0.0.1';
const TOR_PORTS = [9150, 9050];
const TEST_URL = 'https://check.torproject.org/';

function createProxyUrl(port) {
  return `socks5://${TOR_HOST}:${port}`;
}

function createUnavailableMessage() {
  return 'Local Tor proxy not found. Start Tor Browser or Tor service and try again.';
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
  let status = {
    enabled: Boolean(settingsStore.get('torMode')),
    available: false,
    connected: false,
    host: TOR_HOST,
    port: null,
    proxyUrl: '',
    proxy: '',
    checkedPorts: TOR_PORTS,
    resolveProxyResult: '',
    message: 'Tor Disabled',
    runtime: runtimeManager ? runtimeManager.getStatus() : null
  };

  async function setDirect(sessionToUpdate) {
    console.log('[tor] Disabling Tor proxy and returning to direct mode.');
    await sessionToUpdate.setProxy({ mode: 'direct' });
    await sessionToUpdate.forceReloadProxyConfig();
    await closeConnectionsIfPossible(sessionToUpdate);
  }

  async function setBlocked(sessionToUpdate) {
    console.log('[tor] Strong Anonymity unavailable; blocking anonymous session.');
    await sessionToUpdate.setProxy({
      proxyRules: blockedProxyUrl,
      proxyBypassRules: '<local>'
    });
    await sessionToUpdate.forceReloadProxyConfig();
    await closeConnectionsIfPossible(sessionToUpdate);
  }

  async function setTorProxy(sessionToUpdate, proxyUrl) {
    console.log(`[tor] Applying Electron proxy: ${proxyUrl}`);
    await sessionToUpdate.setProxy({
      proxyRules: proxyUrl,
      proxyBypassRules: '<local>'
    });
    await sessionToUpdate.forceReloadProxyConfig();
    await closeConnectionsIfPossible(sessionToUpdate);
  }

  function updateUnavailable(detection) {
    status.enabled = false;
    status.available = false;
    status.connected = false;
    status.port = null;
    status.proxyUrl = '';
    status.proxy = '';
    status.resolveProxyResult = '';
    status.message = createUnavailableMessage();
    status.checks = detection.checks;
    settingsStore.set('torMode', false);
  }

  function updateConnected(detection, verification) {
    status.available = true;
    status.connected = true;
    status.host = detection.host;
    status.port = detection.port;
    status.proxyUrl = detection.proxyUrl;
    status.proxy = detection.proxyUrl;
    status.resolveProxyResult = verification.resolveProxyResult;
    status.message = `Tor Connected (${detection.host}:${detection.port})`;
    status.checks = detection.checks;
    settingsStore.set('lastWorkingTorPort', detection.port);
  }

  async function apply(enable) {
    status.enabled = Boolean(enable);
    console.log(`[tor] Tor mode ${status.enabled ? 'enabled' : 'disabled'}.`);

    if (!status.enabled) {
      if (runtimeManager) {
        await runtimeManager.stop();
      }

      await setDirect(targetSession);
      status.available = false;
      status.connected = false;
      status.port = null;
      status.proxyUrl = '';
      status.proxy = '';
      status.resolveProxyResult = '';
      status.message = 'Tor Disabled';
      status.runtime = runtimeManager ? runtimeManager.getStatus() : null;
      return { ...status };
    }

    if (runtimeManager) {
      const runtimeStatus = await runtimeManager.start();
      status.runtime = runtimeStatus;
    }

    const detection = await detectTorProxy();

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
        status.available = true;
        status.connected = false;
        status.failClosed = failClosedOnUnavailable;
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
        return { ...status };
      }

      updateConnected(detection, verification);
      status.runtime = runtimeManager ? runtimeManager.getStatus() : null;
      return { ...status };
    } catch (error) {
      console.warn('[tor] Error applying proxy:', error);
      if (failClosedOnUnavailable) {
        await setBlocked(targetSession);
      } else {
        await setDirect(targetSession);
      }

      status.enabled = false;
      status.available = true;
      status.connected = false;
      status.failClosed = failClosedOnUnavailable;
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
      return { ...status };
    }
  }

  return {
    apply,
    async applyToSession(sessionToUpdate) {
      if (!status.enabled || !status.connected) {
        if (failClosedOnUnavailable && status.enabled) {
          await setBlocked(sessionToUpdate);
        } else {
          await setDirect(sessionToUpdate);
        }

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
        status.connected = false;
        status.failClosed = failClosedOnUnavailable;
        status.resolveProxyResult = verification.resolveProxyResult;
        status.message = failClosedOnUnavailable
          ? 'Strong Anonymity unavailable. Anonymous navigation is blocked because Tor routing could not be verified.'
          : `Tor proxy configured, but Electron resolved ${TEST_URL} as ${verification.resolveProxyResult}`;
        settingsStore.set('torMode', false);
      }

      return { ...status };
    },
    async checkAvailability() {
      const detection = await detectTorProxy();

      if (!detection.available) {
        return {
          available: false,
          connected: status.connected,
          proxyActive: false,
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
        host: detection.host,
        port: detection.port,
        proxyUrl: detection.proxyUrl,
        checkedPorts: TOR_PORTS,
        checks: detection.checks,
        resolveProxyResult: verification.resolveProxyResult,
        runtime: runtimeManager ? runtimeManager.getStatus() : null,
        message: status.enabled
          ? verification.active
            ? `Tor Connected (${detection.host}:${detection.port})`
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
  TOR_HOST
};
