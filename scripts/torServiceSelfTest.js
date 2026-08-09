const assert = require('assert');
const { createTorService, TOR_PORTS } = require('../src/features/ip-anonymity/torService')

const fakeSession = {
  lastProxyConfig: null,
  async setProxy(config) {
    this.lastProxyConfig = config;
  },
  async forceReloadProxyConfig() {}
};

const fakeSettings = {
  values: { torMode: false },
  get(key) {
    return this.values[key];
  },
  set(key, value) {
    this.values[key] = value;
  }
};

async function run() {
  const service = createTorService(fakeSession, fakeSettings);
  const status = await service.apply(false);

  assert.equal(status.enabled, false);
  assert.deepEqual(fakeSession.lastProxyConfig, { mode: 'direct' });

  const check = await service.checkAvailability();
  assert.ok(Array.isArray(check.checkedPorts));
  assert.ok(check.checkedPorts.includes(9050));
  assert.ok(check.checkedPorts.includes(9150));
  assert.deepEqual(TOR_PORTS, [9150, 9050]);

  fakeSettings.set('torMode', true);
  const unavailableService = createTorService(fakeSession, fakeSettings);
  const unavailableStatus = await unavailableService.apply(true);
  assert.equal(unavailableStatus.enabled, false);
  assert.equal(fakeSettings.get('torMode'), false);
  assert.deepEqual(fakeSession.lastProxyConfig, { mode: 'direct' });

  console.log('Tor service self-test passed.');
}

run().catch((error) => {
  console.error(error);
  process.exit(1);
});
