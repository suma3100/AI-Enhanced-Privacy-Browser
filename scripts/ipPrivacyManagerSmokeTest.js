const assert = require('assert');

const {
  createIpPrivacyManager,
  IP_PRIVACY_MODES
} = require('../src/features/ip-anonymity/ipPrivacyManager');

function createMockSettingsStore() {
  const state = {
    ipPrivacyMode: IP_PRIVACY_MODES.DIRECT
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
    async setProxy() {},
    async forceReloadProxyConfig() {},
    async closeAllConnections() {}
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