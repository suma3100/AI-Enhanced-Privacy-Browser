const assert = require('assert');

const {
  createIpPrivacyManager,
  IP_PRIVACY_MODES
} = require('../src/features/ip-anonymity/ipPrivacyManager');
const {
  validateRelayConfig
} = require('../src/features/ip-anonymity/proxy/relayConfig');
const {
  createLocalRelayClient
} = require('../src/features/ip-anonymity/proxy/localRelayClient');
const {
  createTorRuntimeManager
} = require('../src/features/ip-anonymity/tor/torRuntimeManager');
const {
  createIpCheckService
} = require('../src/features/ip-anonymity/checks/ipCheckService');
const {
  createTorService,
  TOR_SOURCES,
  PROXY_BYPASS_RULES
} = require('../src/features/ip-anonymity/torService');

function createMockSettingsStore() {
  const state = {
    ipPrivacyMode: IP_PRIVACY_MODES.DIRECT,
    torMode: false
  };

  return {
    get(key) {
      return state[key];
    },

    set(key, value) {
      state[key] = value;
      return value;
    }
  };
}

async function run() {
  const settingsStore = createMockSettingsStore();

  const targetSession = {
    proxyConfigs: [],
    reloads: 0,
    closes: 0,
    async setProxy(config) {
      this.proxyConfigs.push(config);
    },
    async forceReloadProxyConfig() {
      this.reloads += 1;
    },
    async closeAllConnections() {
      this.closes += 1;
    }
  };

  const relayCalls = [];

  const relayService = {
    async apply(enabled) {
      relayCalls.push(enabled);

      return {
        enabled,
        connected: enabled,
        message: enabled
          ? 'SecureSphere Relay Connected'
          : 'SecureSphere Relay Disabled'
      };
    },
    async applyToSession(sessionToUpdate) {
      sessionToUpdate.appliedRelay = true;
      return { connected: true };
    },
    getStatus() {
      return { connected: false };
    }
  };

  const manager = createIpPrivacyManager({
    targetSession,
    settingsStore,
    relayService
  });

  // DIRECT
  let result = await manager.applyMode(
    IP_PRIVACY_MODES.DIRECT
  );

  assert.strictEqual(result.mode, 'direct');
  assert.strictEqual(result.active, false);
  assert.strictEqual(result.backend, 'direct');

  // RELAY
  relayCalls.length = 0;

  result = await manager.applyMode(
    IP_PRIVACY_MODES.RELAY
  );

  assert.strictEqual(result.mode, 'relay');
  assert.strictEqual(result.active, true);
  assert.strictEqual(result.backend, 'relay');

  assert.deepStrictEqual(relayCalls, [true]);
  assert.strictEqual(settingsStore.get('torMode'), false);

  const relaySession = {};
  await manager.applyToSession(relaySession);
  assert.strictEqual(relaySession.appliedRelay, true);

  // RELAY FAILURE -> FAIL CLOSED
  const failingRelayService = {
    async apply(enabled) {
      return {
        enabled,
        connected: false,
        message: 'Relay unavailable'
      };
    },
    async applyToSession(sessionToUpdate) {
      sessionToUpdate.appliedRelayFailure = true;
      return { connected: false, failClosed: true };
    },
    getStatus() {
      return { connected: false, failClosed: true };
    }
  };

  const fallbackManager = createIpPrivacyManager({
    targetSession,
    settingsStore,
    relayService: failingRelayService
  });

  result = await fallbackManager.applyMode(
    IP_PRIVACY_MODES.RELAY
  );

  assert.strictEqual(result.mode, 'relay');
  assert.strictEqual(result.active, false);
  assert.strictEqual(result.backend, 'relay');
  assert.strictEqual(result.failClosed, true);

  assert.strictEqual(
    settingsStore.get('ipPrivacyMode'),
    'relay'
  );
  assert.strictEqual(settingsStore.get('torMode'), false);

  result = await fallbackManager.applyMode(
    IP_PRIVACY_MODES.DIRECT
  );

  assert.strictEqual(result.mode, 'direct');
  assert.strictEqual(result.active, false);
  assert.strictEqual(result.backend, 'direct');
  assert.strictEqual(result.failClosed, false);
  assert.deepStrictEqual(
    targetSession.proxyConfigs.at(-1),
    { mode: 'direct' }
  );
  const anonymousMockSession = {
    proxy: 'tor'
  };
  assert.strictEqual(anonymousMockSession.proxy, 'tor');

  const invalidModes = ['vpn', '', null, undefined];

  for (const mode of invalidModes) {
    await assert.rejects(
      () => manager.applyMode(mode),
      /Unsupported IP privacy mode/
    );
  }

  const legacySettingsStore = createMockSettingsStore();
  legacySettingsStore.set('torMode', true);
  legacySettingsStore.set('ipPrivacyMode', 'tor');

  const legacyManager = createIpPrivacyManager({
    targetSession,
    settingsStore: legacySettingsStore,
    relayService
  });

  assert.strictEqual(
    legacyManager.getStatus().mode,
    IP_PRIVACY_MODES.DIRECT
  );

  assert.strictEqual(
    validateRelayConfig({
      enabled: true,
      host: '',
      port: 9443,
      authToken: ''
    }).valid,
    false
  );

  assert.strictEqual(
    validateRelayConfig({
      enabled: true,
      host: 'relay.example.test',
      port: 9443,
      localHost: '127.0.0.1',
      localPort: 1088,
      authToken: '012345678901234567890123'
    }).valid,
    true
  );

  const localRelayClient = createLocalRelayClient({
    host: 'relay.example.test',
    port: 9443,
    localHost: '127.0.0.1',
    localPort: 0,
    connectionTimeoutMs: 500,
    authToken: '012345678901234567890123',
    tlsServerName: '',
    rejectUnauthorized: true
  });

  await localRelayClient.start();
  assert.strictEqual(localRelayClient.getStatus().running, true);
  await localRelayClient.stop();
  assert.strictEqual(localRelayClient.getStatus().running, false);

  const torRuntimeManager = createTorRuntimeManager({
    torPath: 'Z:\\missing\\tor.exe'
  });

  assert.strictEqual(
    torRuntimeManager.detectRuntime().available,
    false
  );

  const endpointFailureCheck = createIpCheckService({
    getStatus: () => ({
      mode: 'relay',
      backend: 'relay',
      active: true,
      relay: { connected: true },
      message: 'Standard Privacy active'
    }),
    endpoints: ['https://ip-check.test/fail'],
    timeoutMs: 20,
    fetchImpl: async () => {
      throw new Error('endpoint failed');
    }
  });

  result = await endpointFailureCheck.verify();
  assert.strictEqual(result.ok, false);
  assert.strictEqual(result.verified, false);
  assert.strictEqual(result.publicIp, '');
  assert.strictEqual(result.errors.length, 1);

  const failClosedCheck = createIpCheckService({
    getStatus: () => ({
      mode: 'relay',
      backend: 'relay',
      active: false,
      message: 'Standard Privacy unavailable'
    }),
    endpoints: ['https://ip-check.test/fail'],
    timeoutMs: 20,
    fetchImpl: async () => {
      throw new Error('must not fetch while fail-closed');
    }
  });

  result = await failClosedCheck.verify();
  assert.strictEqual(result.ok, false);
  assert.strictEqual(result.verified, false);
  assert.strictEqual(result.publicIp, '');
  assert.strictEqual(result.errors.length, 1);
  assert.match(result.message, /skipped while fail-closed/);

  const bodyTimeoutCheck = createIpCheckService({
    getStatus: () => ({
      mode: 'relay',
      backend: 'relay',
      active: true,
      relay: { connected: true },
      message: 'Standard Privacy active'
    }),
    endpoints: ['https://ip-check.test/stall'],
    timeoutMs: 20,
    fetchImpl: async () => ({
      ok: true,
      async json() {
        return new Promise(() => {});
      }
    })
  });

  result = await bodyTimeoutCheck.verify();
  assert.strictEqual(result.publicIp, '');
  assert.match(result.errors[0], /response body timeout/);

  const malformedJsonCheck = createIpCheckService({
    getStatus: () => ({
      mode: 'direct',
      backend: 'direct',
      active: false,
      message: 'Direct connection'
    }),
    endpoints: ['https://ip-check.test/malformed'],
    timeoutMs: 20,
    fetchImpl: async () => ({
      ok: true,
      async json() {
        return { origin: '203.0.113.8' };
      }
    })
  });

  result = await malformedJsonCheck.verify();
  assert.strictEqual(result.publicIp, '');
  assert.match(result.errors[0], /missing IP field/);

  const directSuccessCheck = createIpCheckService({
    getStatus: () => ({
      mode: 'direct',
      backend: 'direct',
      active: false,
      message: 'Direct connection'
    }),
    endpoints: ['https://ip-check.test/success'],
    timeoutMs: 20,
    fetchImpl: async () => ({
      ok: true,
      async json() {
        return { ip: '198.51.100.4' };
      }
    })
  });

  result = await directSuccessCheck.verify();
  assert.strictEqual(result.ok, true);
  assert.strictEqual(result.verified, true);
  assert.strictEqual(result.publicIp, '198.51.100.4');

  let routedIpChecks = 0;
  const relayRoutedSuccessCheck = createIpCheckService({
    getStatus: () => ({
      mode: 'relay',
      backend: 'relay',
      active: true,
      relay: { connected: true },
      message: 'Standard Privacy active'
    }),
    endpoints: ['https://ip-check.test/success'],
    timeoutMs: 20,
    fetchJsonForStatus: async (status, endpoint) => {
      routedIpChecks += 1;
      assert.strictEqual(status.mode, 'relay');
      assert.strictEqual(endpoint, 'https://ip-check.test/success');

      return {
        payload: { ip: '203.0.113.44' },
        latencyMs: 7
      };
    },
    fetchImpl: async () => {
      throw new Error('direct fetch must not run for active relay checks');
    }
  });

  result = await relayRoutedSuccessCheck.verify();
  assert.strictEqual(routedIpChecks, 1);
  assert.strictEqual(result.ok, true);
  assert.strictEqual(result.verified, true);
  assert.strictEqual(result.publicIp, '203.0.113.44');

  const torSession = {
    proxyConfigs: [],
    reloads: 0,
    closes: 0,
    async setProxy(config) {
      this.proxyConfigs.push(config);
    },
    async forceReloadProxyConfig() {
      this.reloads += 1;
    },
    async closeAllConnections() {
      this.closes += 1;
    },
    async resolveProxy() {
      return 'SOCKS5 127.0.0.1:19050';
    }
  };
  const torSettings = createMockSettingsStore();
  const torRuntime = {
    starts: 0,
    async start() {
      this.starts += 1;
      return {
        running: true,
        socksHost: '127.0.0.1',
        socksPort: 19050
      };
    },
    async stop() {
      return { running: false };
    },
    getStatus() {
      return {
        running: true,
        socksHost: '127.0.0.1',
        socksPort: 19050
      };
    }
  };
  let fallbackDetects = 0;
  const torService = createTorService(torSession, torSettings, torRuntime, {
    failClosedOnUnavailable: true,
    checkManagedPort: async (port) => ({
      port,
      available: true
    }),
    detectTorProxy: async () => {
      fallbackDetects += 1;
      return {
        available: true,
        host: '127.0.0.1',
        port: 9150,
        proxyUrl: 'socks5://127.0.0.1:9150',
        checks: []
      };
    }
  });

  result = await torService.apply(true);
  assert.strictEqual(result.connected, true);
  assert.strictEqual(result.source, TOR_SOURCES.MANAGED);
  assert.strictEqual(result.port, 19050);
  assert.strictEqual(fallbackDetects, 0);
  assert.strictEqual(
    torSession.proxyConfigs.at(-1).proxyBypassRules,
    PROXY_BYPASS_RULES
  );

  result = await torService.ensure();
  assert.strictEqual(result.connected, true);
  assert.strictEqual(torSession.proxyConfigs.length, 1);
  assert.strictEqual(torRuntime.starts, 1);

  const fallbackSession = {
    proxyConfigs: [],
    async setProxy(config) {
      this.proxyConfigs.push(config);
    },
    async forceReloadProxyConfig() {},
    async closeAllConnections() {},
    async resolveProxy() {
      return 'SOCKS5 127.0.0.1:9150';
    }
  };
  const fallbackRuntime = {
    async start() {
      return {
        running: false,
        socksHost: '127.0.0.1',
        socksPort: 19050
      };
    },
    async stop() {
      return { running: false };
    },
    getStatus() {
      return { running: false };
    }
  };
  const fallbackTorService = createTorService(
    fallbackSession,
    createMockSettingsStore(),
    fallbackRuntime,
    {
      failClosedOnUnavailable: true,
      detectTorProxy: async () => ({
        available: true,
        host: '127.0.0.1',
        port: 9150,
        proxyUrl: 'socks5://127.0.0.1:9150',
        checks: []
      })
    }
  );

  result = await fallbackTorService.apply(true);
  assert.strictEqual(result.connected, true);
  assert.strictEqual(result.source, TOR_SOURCES.DEVELOPMENT_FALLBACK);
  assert.strictEqual(result.port, 9150);

  const noTorSession = {
    proxyConfigs: [],
    async setProxy(config) {
      this.proxyConfigs.push(config);
    },
    async forceReloadProxyConfig() {},
    async closeAllConnections() {},
    async resolveProxy() {
      return 'DIRECT';
    }
  };
  const noTorService = createTorService(
    noTorSession,
    createMockSettingsStore(),
    fallbackRuntime,
    {
      failClosedOnUnavailable: true,
      detectTorProxy: async () => ({
        available: false,
        host: '127.0.0.1',
        port: null,
        proxyUrl: '',
        checks: []
      })
    }
  );

  result = await noTorService.apply(true);
  assert.strictEqual(result.connected, false);
  assert.strictEqual(result.failClosed, true);
  assert.strictEqual(result.source, TOR_SOURCES.UNAVAILABLE);
  assert.strictEqual(
    noTorSession.proxyConfigs.at(-1).proxyRules,
    'socks5://127.0.0.1:9'
  );

  const sharedSession = {
    proxyConfigs: [],
    async setProxy(config) {
      this.proxyConfigs.push(config);
    },
    async forceReloadProxyConfig() {},
    async closeAllConnections() {},
    async resolveProxy() {
      return 'SOCKS5 127.0.0.1:19051';
    }
  };
  let sharedStarts = 0;
  const sharedRuntime = {
    async start() {
      sharedStarts += 1;
      await new Promise((resolve) => setTimeout(resolve, 10));
      return {
        running: true,
        socksHost: '127.0.0.1',
        socksPort: 19051
      };
    },
    async stop() {
      return { running: false };
    },
    getStatus() {
      return {
        running: sharedStarts > 0,
        socksHost: '127.0.0.1',
        socksPort: 19051
      };
    }
  };
  const sharedTorService = createTorService(
    sharedSession,
    createMockSettingsStore(),
    sharedRuntime,
    {
      failClosedOnUnavailable: true,
      checkManagedPort: async (port) => ({
        port,
        available: true
      })
    }
  );

  const sharedResults = await Promise.all([
    sharedTorService.ensure(),
    sharedTorService.ensure(),
    sharedTorService.ensure()
  ]);
  assert.strictEqual(sharedStarts, 1);
  assert.strictEqual(sharedResults.every((item) => item.connected), true);

  console.log(
    'IP Privacy Manager smoke test passed.'
  );

  console.log(
    'DIRECT -> RELAY switching passed.'
  );

  console.log(
    'Relay failure -> fail-closed Standard Privacy passed.'
  );
}

run().catch((error) => {
  console.error(
    'IP Privacy Manager smoke test failed:',
    error
  );

  process.exitCode = 1;
});
