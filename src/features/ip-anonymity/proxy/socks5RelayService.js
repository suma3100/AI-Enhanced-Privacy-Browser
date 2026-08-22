const net = require('net');
const {
  normalizeRelayConfig,
  isRelayConfigured,
  validateRelayConfig
} = require('./relayConfig');
const {
  createLocalRelayClient,
  checkRemoteRelay,
  fetchJsonThroughRelay
} = require('./localRelayClient');

const RELAY_TEST_URL = 'https://example.com/';
const BLOCKED_PROXY_URL = 'socks5://127.0.0.1:9';
const PROXY_BYPASS_RULES = '<local>;privabrowse://*';

function createLocalProxyUrl(config) {
  return `socks5://${config.localHost}:${config.localPort}`;
}

function checkLocalRelayPort(host, port, timeoutMs = 900) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;

    function finish(result) {
      if (settled) {
        return;
      }

      settled = true;
      socket.destroy();
      resolve(result);
    }

    socket.setTimeout(timeoutMs);

    socket.once('connect', () => {
      console.log(`[relay] Local SOCKS5 endpoint ${host}:${port}: open`);

      finish({
        available: true,
        host,
        port
      });
    });

    socket.once('timeout', () => {
      console.log(`[relay] Local SOCKS5 endpoint ${host}:${port}: timeout`);

      finish({
        available: false,
        host,
        port,
        error: 'timeout'
      });
    });

    socket.once('error', (error) => {
      console.log(
        `[relay] Local SOCKS5 endpoint ${host}:${port}: ${
          error.code || error.message
        }`
      );

      finish({
        available: false,
        host,
        port,
        error: error.code || error.message
      });
    });

    socket.connect(port, host);
  });
}

function proxyResolutionMatches(resolveProxyResult, config) {
  const value = String(resolveProxyResult || '').toLowerCase();

  return (
    value.includes('socks') &&
    value.includes(config.localHost.toLowerCase()) &&
    value.includes(String(config.localPort))
  );
}

async function closeConnectionsIfPossible(sessionToUpdate) {
  if (typeof sessionToUpdate.closeAllConnections === 'function') {
    await sessionToUpdate.closeAllConnections();
  }
}

async function verifySessionProxy(sessionToCheck, config) {
  const resolveProxyResult =
    await sessionToCheck.resolveProxy(RELAY_TEST_URL);

  const active = proxyResolutionMatches(
    resolveProxyResult,
    config
  );

  console.log(
    `[relay] resolveProxy(${RELAY_TEST_URL}) => ${resolveProxyResult}`
  );

  console.log(`[relay] Proxy active: ${active}`);

  return {
    active,
    resolveProxyResult
  };
}

function createSocks5RelayService(targetSession, relayConfig = {}) {
  const config = normalizeRelayConfig(relayConfig);
  const validation = validateRelayConfig(config);
  const configured = isRelayConfigured(config);
  const localRelayClient = createLocalRelayClient(config);

  let status = {
    enabled: false,
    configured,
    available: false,
    connected: false,

    remoteHost: config.host,
    remotePort: config.port,

    localHost: config.localHost,
    localPort: config.localPort,

    proxyUrl: '',
    resolveProxyResult: '',

    message: configured
      ? 'SecureSphere relay is configured but disabled.'
      : validation.errors[0] || 'SecureSphere relay is not configured.'
  };

  async function setDirect(sessionToUpdate) {
    await sessionToUpdate.setProxy({
      mode: 'direct'
    });

    await sessionToUpdate.forceReloadProxyConfig();
    await closeConnectionsIfPossible(sessionToUpdate);
  }

  async function setBlocked(sessionToUpdate) {
    await sessionToUpdate.setProxy({
      proxyRules: BLOCKED_PROXY_URL,
      proxyBypassRules: PROXY_BYPASS_RULES
    });

    await sessionToUpdate.forceReloadProxyConfig();
    await closeConnectionsIfPossible(sessionToUpdate);
  }

  async function setRelayProxy(sessionToUpdate) {
    const proxyUrl = createLocalProxyUrl(config);

    console.log(
      `[relay] Applying local SOCKS5 proxy ${proxyUrl}`
    );

    await sessionToUpdate.setProxy({
      proxyRules: proxyUrl,
      proxyBypassRules: PROXY_BYPASS_RULES
    });

    await sessionToUpdate.forceReloadProxyConfig();
    await closeConnectionsIfPossible(sessionToUpdate);

    return proxyUrl;
  }

  async function checkAvailability() {
    if (!configured) {
      return {
        available: false,
        configured: false,
        connected: false,
        errors: validation.errors,
        message: validation.errors[0] || 'SecureSphere relay is not configured.'
      };
    }

    if (!localRelayClient.getStatus().running) {
      try {
        await localRelayClient.start();
      } catch (error) {
        return {
          configured: true,
          available: false,
          connected: false,
          remoteHost: config.host,
          remotePort: config.port,
          localHost: config.localHost,
          localPort: config.localPort,
          client: localRelayClient.getStatus(),
          message: `Local SecureSphere relay client failed to start: ${error.message}`
        };
      }
    }

    const remoteCheck = await checkRemoteRelay(config);

    if (!remoteCheck.available) {
      return {
        configured: true,
        available: false,
        connected: false,
        remoteHost: config.host,
        remotePort: config.port,
        localHost: config.localHost,
        localPort: config.localPort,
        remoteCheck,
        client: localRelayClient.getStatus(),
        message:
          `SecureSphere remote relay is unavailable: ` +
          `${remoteCheck.error || 'health check failed'}.`
      };
    }

    const localCheck = await checkLocalRelayPort(
      config.localHost,
      config.localPort
    );

    return {
      configured: true,
      available: localCheck.available,
      connected: status.connected,

      remoteHost: config.host,
      remotePort: config.port,

      localHost: config.localHost,
      localPort: config.localPort,

      check: localCheck,
      client: localRelayClient.getStatus(),

      message: localCheck.available
        ? `Local SecureSphere relay client detected at ${config.localHost}:${config.localPort}.`
        : `Local SecureSphere relay client is not running at ${config.localHost}:${config.localPort}.`
    };
  }

  async function apply(enable) {
    status.enabled = Boolean(enable);

    if (!status.enabled) {
      await localRelayClient.stop();
      await setDirect(targetSession);

      status.available = false;
      status.connected = false;
      status.proxyUrl = '';
      status.resolveProxyResult = '';
      status.message = 'SecureSphere relay disabled.';

      return { ...status };
    }

    if (!configured) {
      await localRelayClient.stop();
      await setBlocked(targetSession);

      status.enabled = true;
      status.available = false;
      status.connected = false;
      status.failClosed = true;
      status.message =
        'Standard Privacy unavailable. Protected navigation is blocked because SecureSphere relay is not configured.';
      status.errors = validation.errors;

      return { ...status };
    }

    try {
      await localRelayClient.start();
    } catch (error) {
      await setBlocked(targetSession);

      status.enabled = true;
      status.available = false;
      status.connected = false;
      status.failClosed = true;
      status.proxyUrl = '';
      status.message =
        `Standard Privacy unavailable. Protected navigation is blocked: ${error.message}`;
      status.client = localRelayClient.getStatus();

      return { ...status };
    }

    const remoteCheck = await checkRemoteRelay(config);

    if (!remoteCheck.available) {
      await setBlocked(targetSession);
      await localRelayClient.stop();

      status.enabled = true;
      status.available = false;
      status.connected = false;
      status.failClosed = true;
      status.proxyUrl = '';
      status.remoteCheck = remoteCheck;
      status.message =
        `Standard Privacy unavailable. Protected navigation is blocked. SecureSphere remote relay is unavailable: ` +
        `${remoteCheck.error || 'health check failed'}.`;

      return { ...status };
    }

    const localCheck = await checkLocalRelayPort(
      config.localHost,
      config.localPort
    );

    if (!localCheck.available) {
      await setBlocked(targetSession);
      await localRelayClient.stop();

      status.enabled = true;
      status.available = false;
      status.connected = false;
      status.failClosed = true;
      status.proxyUrl = '';
      status.message =
        `Standard Privacy unavailable. Protected navigation is blocked. Local SecureSphere relay client is unavailable at ` +
        `${config.localHost}:${config.localPort}.`;
      status.client = localRelayClient.getStatus();

      return { ...status };
    }

    try {
      const proxyUrl = await setRelayProxy(targetSession);

      const verification = await verifySessionProxy(
        targetSession,
        config
      );

      if (!verification.active) {
        await setBlocked(targetSession);

        status.enabled = true;
        status.available = true;
        status.connected = false;
        status.failClosed = true;
        status.proxyUrl = proxyUrl;
        status.resolveProxyResult =
          verification.resolveProxyResult;

        status.message =
          'Standard Privacy unavailable. Protected navigation is blocked because Electron is not routing through the relay.';

        return { ...status };
      }

      status.available = true;
      status.connected = true;
      status.failClosed = false;
      status.proxyUrl = proxyUrl;
      status.resolveProxyResult =
        verification.resolveProxyResult;
      status.client = localRelayClient.getStatus();
      status.remoteCheck = remoteCheck;

      status.message =
        `SecureSphere relay connected through ` +
        `${config.localHost}:${config.localPort}.`;

      return { ...status };
    } catch (error) {
      console.warn(
        '[relay] Error applying relay:',
        error
      );

      await setBlocked(targetSession);
      await localRelayClient.stop();

      status.enabled = true;
      status.connected = false;
      status.failClosed = true;
      status.message =
        `Standard Privacy unavailable. Protected navigation is blocked: ${error.message}`;

      return { ...status };
    }
  }

  async function applyToSession(sessionToUpdate) {
    if (!status.enabled || !status.connected) {
      if (status.enabled) {
        await setBlocked(sessionToUpdate);
      } else {
        await setDirect(sessionToUpdate);
      }

      return { ...status };
    }

    await setRelayProxy(sessionToUpdate);

    const verification = await verifySessionProxy(
      sessionToUpdate,
      config
    );

    if (!verification.active) {
      await setBlocked(sessionToUpdate);

      status.enabled = true;
      status.connected = false;
      status.failClosed = true;
      status.resolveProxyResult =
        verification.resolveProxyResult;

      status.message =
        'Standard Privacy unavailable. Protected navigation is blocked because relay routing could not be verified.';
    }

    return { ...status };
  }

  async function verifyRouting() {
    if (!status.enabled || !status.connected) {
      return {
        active: false,
        message: status.message,
        status: { ...status }
      };
    }

    const verification = await verifySessionProxy(
      targetSession,
      config
    );

    status.connected = verification.active;
    status.failClosed = !verification.active;
    status.resolveProxyResult =
      verification.resolveProxyResult;

    if (!verification.active) {
      status.message =
        'Standard Privacy unavailable. Protected navigation is blocked because relay routing is no longer active.';
    }

    return {
      active: verification.active,
      message: status.message,
      status: { ...status }
    };
  }

  function getStatus() {
    return {
      ...status,
      client: localRelayClient.getStatus()
    };
  }

  function getConfig() {
    return { ...config };
  }

  async function fetchJson(url, timeoutMs) {
    if (!status.enabled || !status.connected) {
      throw new Error(
        'Standard Privacy unavailable. Public IP check blocked while relay is not connected.'
      );
    }

    return fetchJsonThroughRelay(
      config,
      url,
      timeoutMs || config.connectionTimeoutMs
    );
  }

  return {
    apply,
    applyToSession,
    checkAvailability,
    verifyRouting,
    fetchJson,
    startClient: localRelayClient.start,
    stopClient: localRelayClient.stop,
    restartClient: localRelayClient.restart,
    getStatus,
    getConfig
  };
}

module.exports = {
  createSocks5RelayService,
  checkLocalRelayPort,
  createLocalProxyUrl,
  proxyResolutionMatches,
  RELAY_TEST_URL
};
