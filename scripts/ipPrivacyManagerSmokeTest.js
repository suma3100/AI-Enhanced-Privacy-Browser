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
      active: false,
      message: 'Standard Privacy unavailable'
    }),
    endpoints: ['https://ip-check.test/fail'],
    timeoutMs: 20,
    fetchImpl: async () => {
      throw new Error('endpoint failed');
    }
  });

  result = await endpointFailureCheck.verify();
  assert.strictEqual(result.publicIp, '');
  assert.strictEqual(result.errors.length, 1);

  const bodyTimeoutCheck = createIpCheckService({
    getStatus: () => ({
      mode: 'relay',
      backend: 'relay',
      active: false,
      message: 'Standard Privacy unavailable'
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
