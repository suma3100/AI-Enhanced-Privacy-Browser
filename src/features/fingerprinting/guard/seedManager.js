const crypto = require('crypto');

function createSessionSecret() {
  return crypto.randomBytes(32).toString('hex');
}

function deriveSeed(sessionSecret, origin, surface) {
  if (typeof sessionSecret !== 'string' || !sessionSecret) {
    throw new TypeError('sessionSecret is required.');
  }

  const normalizedOrigin =
    typeof origin === 'string' && origin ? origin : 'opaque-origin';
  const normalizedSurface =
    typeof surface === 'string' && surface ? surface : 'default';

  return crypto
    .createHmac('sha256', sessionSecret)
    .update(`${normalizedOrigin}\n${normalizedSurface}`)
    .digest('hex');
}

module.exports = {
  createSessionSecret,
  deriveSeed
};
