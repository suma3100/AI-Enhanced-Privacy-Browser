const assert = require('assert');
const { createTorService, TOR_PORTS } = require('../src/features/ip-anonymity/torService')
const { EventEmitter } = require('events');
const {
  createTorRuntimeManager,
  parseBootstrapProgress,
  RUNTIME_STATES
} = require('../src/features/ip-anonymity/tor/torRuntimeManager');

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

function createFakeTorSpawn(schedule) {
  let spawnCount = 0;

  function spawnImpl() {
    spawnCount += 1;
    const child = new EventEmitter();
    child.stdout = new EventEmitter();
    child.stderr = new EventEmitter();
    child.killed = false;
    child.kill = () => {
      child.killed = true;
      child.emit('exit', 0, null);
    };

    schedule(child);

    return child;
  }

  spawnImpl.getSpawnCount = () => spawnCount;
  return spawnImpl;
}

async function run() {
  assert.strictEqual(parseBootstrapProgress('Bootstrapped 5% (conn): Connecting'), 5);
  assert.strictEqual(parseBootstrapProgress('Bootstrapped 100% (done): Done'), 100);
  assert.strictEqual(parseBootstrapProgress('SOCKS listener opened'), null);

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

  const portOpenBeforeBootstrapSpawn = createFakeTorSpawn((child) => {
    setTimeout(() => child.stderr.emit('data', 'Bootstrapped 50% (loading): Loading relay descriptors\n'), 1);
  });
  const portOpenBeforeBootstrap = createTorRuntimeManager({
    torPath: __filename,
    bootstrapTimeoutMs: 20,
    spawnImpl: portOpenBeforeBootstrapSpawn,
    checkTorPortImpl: async () => ({
      available: true,
      port: 9050
    })
  });
  let runtimeStatus = await portOpenBeforeBootstrap.start();
  assert.strictEqual(runtimeStatus.state, RUNTIME_STATES.FAILED);
  assert.strictEqual(runtimeStatus.bootstrapProgress, 50);
  assert.match(runtimeStatus.error, /bootstrap timed out/);

  const bootstrapCompleteSpawn = createFakeTorSpawn((child) => {
    setTimeout(() => child.stdout.emit('data', 'Bootstrapped 100% (done): Done\n'), 1);
  });
  const bootstrapComplete = createTorRuntimeManager({
    torPath: __filename,
    bootstrapTimeoutMs: 50,
    spawnImpl: bootstrapCompleteSpawn,
    checkTorPortImpl: async () => ({
      available: true,
      port: 9050
    })
  });
  runtimeStatus = await bootstrapComplete.start();
  assert.strictEqual(runtimeStatus.state, RUNTIME_STATES.READY);
  assert.strictEqual(runtimeStatus.bootstrapProgress, 100);

  const exitDuringBootstrapSpawn = createFakeTorSpawn((child) => {
    setTimeout(() => child.emit('exit', 1, null), 1);
  });
  const exitDuringBootstrap = createTorRuntimeManager({
    torPath: __filename,
    bootstrapTimeoutMs: 50,
    spawnImpl: exitDuringBootstrapSpawn,
    checkTorPortImpl: async () => ({
      available: true,
      port: 9050
    })
  });
  runtimeStatus = await exitDuringBootstrap.start();
  assert.strictEqual(runtimeStatus.state, RUNTIME_STATES.FAILED);
  assert.match(runtimeStatus.error, /exited before bootstrap/);

  const sharedStartSpawn = createFakeTorSpawn((child) => {
    setTimeout(() => child.stderr.emit('data', 'Bootstrapped 100% (done): Done\n'), 10);
  });
  const sharedRuntime = createTorRuntimeManager({
    torPath: __filename,
    bootstrapTimeoutMs: 100,
    spawnImpl: sharedStartSpawn,
    checkTorPortImpl: async () => ({
      available: true,
      port: 9050
    })
  });
  const starts = await Promise.all([
    sharedRuntime.start(),
    sharedRuntime.start(),
    sharedRuntime.start()
  ]);
  assert.strictEqual(sharedStartSpawn.getSpawnCount(), 1);
  assert.strictEqual(starts.every((status) => status.state === RUNTIME_STATES.READY), true);
  runtimeStatus = await sharedRuntime.start();
  assert.strictEqual(runtimeStatus.state, RUNTIME_STATES.READY);
  assert.strictEqual(sharedStartSpawn.getSpawnCount(), 1);

  console.log('Tor service self-test passed.');
}

run().catch((error) => {
  console.error(error);
  process.exit(1);
});
