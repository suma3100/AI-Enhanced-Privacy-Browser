const assert = require('assert');
const { createTabManager } = require('../src/renderer/components/tabManager');

async function run() {
  const manager = createTabManager();
  const normalSession = { name: 'normal', proxy: 'relay' };
  const anonymousSession = { name: 'anonymous', proxy: 'tor' };

  const normalTab = manager.create({
    title: 'Normal',
    isAnonymous: false,
    session: normalSession
  });

  const anonymousTab = manager.create({
    title: 'Anonymous',
    isAnonymous: true,
    partition: 'securesphere-anonymous',
    session: anonymousSession
  });

  assert.notStrictEqual(normalTab.session, anonymousTab.session);
  assert.strictEqual(normalTab.session.proxy, 'relay');
  assert.strictEqual(anonymousTab.session.proxy, 'tor');
  assert.strictEqual(anonymousTab.partition, 'securesphere-anonymous');

  normalTab.session.proxy = 'direct';
  assert.strictEqual(anonymousTab.session.proxy, 'tor');

  manager.close(anonymousTab.id);
  assert.strictEqual(manager.active().id, normalTab.id);

  console.log('Anonymous routing smoke test passed.');
  console.log('Normal and anonymous tab metadata remain isolated.');
}

run().catch((error) => {
  console.error('Anonymous routing smoke test failed:', error);
  process.exitCode = 1;
});
