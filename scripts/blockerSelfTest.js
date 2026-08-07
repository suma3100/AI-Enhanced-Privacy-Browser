const assert = require('assert');
const path = require('path');
const {
  createAllowlistChecker
} = require('../src/features/tracker-blocking/allowlistChecker');

const {
  createRuleMatcher
} = require('../src/features/tracker-blocking/ruleMatcher');
const { isThirdParty, getHostname } = require('../src/utils/domainUtils');

const checker = createAllowlistChecker({
  configPath: path.join(__dirname, '..', 'config', 'allowlist.json'),
  userAllowlist: [],
  disabledSites: []
});

const matcher = createRuleMatcher([
  {
    kind: 'domain',
    domain: 'doubleclick.net',
    source: 'test',
    text: '||doubleclick.net^$third-party',
    thirdPartyOnly: true,
    resourceTypes: new Set(),
    excludedResourceTypes: new Set()
  }
]);

function shouldBlock({ pageUrl, requestUrl, resourceType }) {
  if (resourceType === 'mainFrame') {
    return false;
  }

  const pageHost = getHostname(pageUrl);
  const requestHost = getHostname(requestUrl);
  const thirdParty = isThirdParty(requestHost, pageHost);
  const allow = checker.isAllowed({ pageHost, requestHost });

  if (allow.allowed || !thirdParty) {
    return false;
  }

  return Boolean(
    matcher.match({
      requestUrl,
      requestHost,
      resourceType,
      thirdParty
    })
  );
}

assert.equal(
  shouldBlock({
    pageUrl: 'https://www.youtube.com/watch?v=test',
    requestUrl: 'https://r1---sn.googlevideo.com/videoplayback',
    resourceType: 'media'
  }),
  false,
  'YouTube video media should be allowed'
);

assert.equal(
  shouldBlock({
    pageUrl: 'https://www.youtube.com/watch?v=test',
    requestUrl: 'https://i.ytimg.com/vi/test/hqdefault.jpg',
    resourceType: 'image'
  }),
  false,
  'YouTube image assets should be allowed'
);

assert.equal(
  shouldBlock({
    pageUrl: 'https://www.wikipedia.org/',
    requestUrl: 'https://stats.g.doubleclick.net/r/collect',
    resourceType: 'image'
  }),
  true,
  'Known third-party tracker should be blocked'
);

for (const url of [
  'https://www.youtube.com/',
  'https://www.google.com/',
  'https://www.wikipedia.org/',
  'https://github.com/',
  'https://www.bbc.com/'
]) {
  assert.equal(
    shouldBlock({ pageUrl: url, requestUrl: url, resourceType: 'mainFrame' }),
    false,
    `${url} main-frame navigation should be allowed`
  );
}

console.log('Blocker self-test passed.');
