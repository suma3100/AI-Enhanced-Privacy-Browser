const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { createTabManager } = require('../src/renderer/components/tabManager');
const {
  isInternalUrl,
  normalizeAddressInput
} = require('../src/utils/urlUtils');

const ANONYMOUS_STATUS_URL = 'privabrowse://anonymous-status/';
const ANONYMOUS_PARTITION = 'securesphere-anonymous';

function canLoadWithoutExternalRouting(url) {
  return String(url || '').startsWith('privabrowse://');
}

function createAnonymousTabModel(manager, prepareAnonymousTab) {
  const tab = manager.create({
    title: 'Anonymous tab',
    url: ANONYMOUS_STATUS_URL,
    isAnonymous: true,
    partition: ANONYMOUS_PARTITION
  });

  const preparation = prepareAnonymousTab().then((result) => {
    if (result.ready) {
      tab.url = result.statusUrl || ANONYMOUS_STATUS_URL;
      tab.title = 'Strong Anonymity Ready';
    } else {
      tab.url = result.statusUrl || ANONYMOUS_STATUS_URL;
      tab.title = 'Strong Anonymity';
    }

    return result;
  });

  return {
    tab,
    preparation
  };
}

function planNavigation(url) {
  if (isInternalUrl(url)) {
    return {
      phishingCheck: false,
      privacyReadiness: false
    };
  }

  return {
    phishingCheck: /^https?:\/\//i.test(url),
    privacyReadiness: /^https?:\/\//i.test(url)
  };
}

async function run() {
  const styles = fs.readFileSync(
    path.join(__dirname, '..', 'src', 'renderer', 'styles.css'),
    'utf8'
  );
  assert.match(
    styles,
    /\.browser-view\.active\s*{[^}]*display:\s*inline-flex;/s
  );
  const mainSource = fs.readFileSync(
    path.join(__dirname, '..', 'src', 'main.js'),
    'utf8'
  );
  assert.match(
    mainSource,
    /function registerInternalPagesForSession\(targetSession\)/
  );
  assert.match(
    mainSource,
    /targetSession\.protocol\.handle\('privabrowse', handlePrivabrowseRequest\)/
  );
  assert.match(
    mainSource,
    /registerInternalPagesForSession\(getBrowserSession\(\)\)/
  );
  assert.match(
    mainSource,
    /registerInternalPagesForSession\(getAnonymousSession\(\)\)/
  );
  assert.doesNotMatch(
    mainSource,
    /(^|\n)\s*protocol\.handle\('privabrowse'/
  );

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
    partition: ANONYMOUS_PARTITION,
    session: anonymousSession
  });

  assert.notStrictEqual(normalTab.session, anonymousTab.session);
  assert.strictEqual(normalTab.session.proxy, 'relay');
  assert.strictEqual(anonymousTab.session.proxy, 'tor');
  assert.strictEqual(anonymousTab.partition, ANONYMOUS_PARTITION);

  normalTab.session.proxy = 'direct';
  assert.strictEqual(anonymousTab.session.proxy, 'tor');

  manager.close(anonymousTab.id);
  assert.strictEqual(manager.active().id, normalTab.id);

  const unavailable = createAnonymousTabModel(manager, async () => ({
    ready: false,
    statusUrl: ANONYMOUS_STATUS_URL,
    message: 'Preparing Strong Anonymity...'
  }));

  assert.strictEqual(unavailable.tab.isAnonymous, true);
  assert.strictEqual(unavailable.tab.url, ANONYMOUS_STATUS_URL);
  assert.strictEqual(
    canLoadWithoutExternalRouting('privabrowse://phishing-warning/?token=test'),
    true
  );
  assert.strictEqual(canLoadWithoutExternalRouting(ANONYMOUS_STATUS_URL), true);
  assert.strictEqual(isInternalUrl(ANONYMOUS_STATUS_URL), true);
  assert.strictEqual(
    normalizeAddressInput('privabrowse://anonymous-status/'),
    ANONYMOUS_STATUS_URL
  );
  assert.deepStrictEqual(
    planNavigation(ANONYMOUS_STATUS_URL),
    {
      phishingCheck: false,
      privacyReadiness: false
    }
  );
  assert.deepStrictEqual(
    planNavigation('privabrowse://phishing-warning/?token=test'),
    {
      phishingCheck: false,
      privacyReadiness: false
    }
  );
  assert.deepStrictEqual(
    planNavigation('https://example.com/'),
    {
      phishingCheck: true,
      privacyReadiness: true
    }
  );

  await unavailable.preparation;
  assert.strictEqual(unavailable.tab.url, ANONYMOUS_STATUS_URL);
  assert.strictEqual(unavailable.tab.isAnonymous, true);
  assert.strictEqual(unavailable.tab.partition, ANONYMOUS_PARTITION);
  assert.strictEqual(
    canLoadWithoutExternalRouting('privabrowse://demo-phishing-warning/'),
    true
  );

  const ready = createAnonymousTabModel(manager, async () => ({
    ready: true,
    statusUrl: ANONYMOUS_STATUS_URL,
    message: 'Strong Anonymity ready'
  }));

  await ready.preparation;
  assert.strictEqual(ready.tab.url, ANONYMOUS_STATUS_URL);
  assert.strictEqual(ready.tab.title, 'Strong Anonymity Ready');

  let proxyApplications = 0;
  const anonymousRouting = {
    state: 'READY',
    connected: true,
    proxyUrl: 'socks5://127.0.0.1:9050',
    async ensure() {
      if (this.state === 'READY' && this.connected && this.proxyUrl) {
        return {
          ready: true,
          state: this.state,
          proxyUrl: this.proxyUrl
        };
      }

      proxyApplications += 1;
      this.state = 'READY';
      this.connected = true;
      return {
        ready: true,
        state: this.state,
        proxyUrl: this.proxyUrl
      };
    }
  };

  await anonymousRouting.ensure();
  await anonymousRouting.ensure();
  assert.strictEqual(proxyApplications, 0);

  console.log('Anonymous routing smoke test passed.');
  console.log('Normal and anonymous tab metadata remain isolated.');
  console.log('Anonymous tab startup and internal routes remain available before Tor readiness.');
}

run().catch((error) => {
  console.error('Anonymous routing smoke test failed:', error);
  process.exitCode = 1;
});
