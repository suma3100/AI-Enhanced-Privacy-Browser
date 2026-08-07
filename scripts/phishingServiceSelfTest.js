const assert = require('assert');
const path = require('path');

const { createPhishingService } = require('../src/main/phishingService');

async function run() {
  const service = createPhishingService({
    projectRoot: path.resolve(__dirname, '..'),
    enabled: true
  });

  const legitimateUrls = [
    'https://google.com',
    'https://youtube.com',
    'https://github.com',
    'https://browserleaks.com/javascript'
  ];

  for (const url of legitimateUrls) {
    const result = await service.checkUrl(url);
    assert.equal(result.decision, 'allow', `Expected allow for ${url}, got ${result.decision}`);
  }

  const duckDuckGoWrappedUrl =
    'https://duckduckgo.com/l/?uddg=https%3A%2F%2Fbrowserleaks.com%2Fjavascript';
  const wrappedResult = await service.checkUrl(duckDuckGoWrappedUrl);
  assert.equal(wrappedResult.decision, 'allow');
  assert.equal(wrappedResult.url, 'https://browserleaks.com/javascript');
  assert.equal(wrappedResult.load_url, 'https://browserleaks.com/javascript');

  const blockedUrls = [
    'http://gsmunlockusa.com',
    'http://secure-paypal-login.verify-account.tk',
    'http://account-update-bank-login.gq'
  ];

  for (const url of blockedUrls) {
    const result = await service.checkUrl(url);
    assert.equal(result.decision, 'block', `Expected block for ${url}, got ${result.decision}`);
    assert.ok(result.risk_score >= 90, `Expected high risk for ${url}, got ${result.risk_score}`);
  }

  console.log('Phishing service self-test passed.');
}

run().catch((error) => {
  console.error(error);
  process.exit(1);
});
