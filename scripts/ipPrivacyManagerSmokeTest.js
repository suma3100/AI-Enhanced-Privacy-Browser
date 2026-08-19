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

  const torCalls = [];
  const relayCalls = [];

  const torService = {
    async apply(enabled) {
      torCalls.push(enabled);

      return {
        enabled,
        connected: enabled,
        message: enabled
          ? 'Tor Connected'
          : 'Tor Disabled'
      };
    },
    async applyToSession(sessionToUpdate) {
      sessionToUpdate.appliedTor = true;
      return { connected: true };
    },
    getStatus() {
      return { connected: false };
    }
  };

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
    torService,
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
  torCalls.length = 0;
  relayCalls.length = 0;

  result = await manager.applyMode(
    IP_PRIVACY_MODES.RELAY
  );

  assert.strictEqual(result.mode, 'relay');
  assert.strictEqual(result.active, true);
  assert.strictEqual(result.backend, 'relay');

  assert.deepStrictEqual(torCalls, [false]);
  assert.deepStrictEqual(relayCalls, [true]);
  assert.strictEqual(settingsStore.get('torMode'), false);

  const relaySession = {};
  await manager.applyToSession(relaySession);
  assert.strictEqual(relaySession.appliedRelay, true);

  // TOR
  torCalls.length = 0;
  relayCalls.length = 0;

  result = await manager.applyMode(
    IP_PRIVACY_MODES.TOR
  );

  assert.strictEqual(result.mode, 'tor');
  assert.strictEqual(result.active, true);
  assert.strictEqual(result.backend, 'tor');

  assert.deepStrictEqual(relayCalls, [false]);
  assert.deepStrictEqual(torCalls, [true]);
  assert.strictEqual(settingsStore.get('torMode'), true);

  const torSession = {};
  await manager.applyToSession(torSession);
  assert.strictEqual(torSession.appliedTor, true);

  // RELAY FAILURE → DIRECT
  const failingRelayService = {
    async apply(enabled) {
      return {
        enabled,
        connected: false,
        message: 'Relay unavailable'
      };
    }
  };

  const fallbackManager = createIpPrivacyManager({
    targetSession,
    settingsStore,
    torService,
    relayService: failingRelayService
  });

  result = await fallbackManager.applyMode(
    IP_PRIVACY_MODES.RELAY
  );

  assert.strictEqual(result.mode, 'direct');
  assert.strictEqual(result.active, false);
  assert.strictEqual(result.backend, 'direct');

  assert.strictEqual(
    settingsStore.get('ipPrivacyMode'),
    'direct'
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

  const legacyManager = createIpPrivacyManager({
    targetSession,
    settingsStore: legacySettingsStore,
    torService,
    relayService
  });

  assert.strictEqual(
    legacyManager.getStatus().mode,
    IP_PRIVACY_MODES.TOR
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

  console.log(
    'IP Privacy Manager smoke test passed.'
  );

  console.log(
    'DIRECT -> RELAY -> TOR switching passed.'
  );

  console.log(
    'Relay failure -> DIRECT fallback passed.'
  );
}

run().catch((error) => {
  console.error(
    'IP Privacy Manager smoke test failed:',
    error
  );

  process.exitCode = 1;
});
