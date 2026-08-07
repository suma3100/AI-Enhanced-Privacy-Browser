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
  get(key) {
    return key === 'torMode' ? false : undefined;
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

  console.log('Tor service self-test passed.');
}

run().catch((error) => {
  console.error(error);
  process.exit(1);
});
