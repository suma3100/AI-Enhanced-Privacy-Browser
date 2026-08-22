const fs = require('fs');

function parsePort(value, fallback) {
  const port = Number(value || fallback);

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('SECURESPHERE_RELAY_PORT must be between 1 and 65535.');
  }

  return port;
}

function readRequiredFile(pathValue, name) {
  if (!pathValue) {
    throw new Error(`${name} is required.`);
  }

  return fs.readFileSync(pathValue);
}

function loadRelayServerConfig(env = process.env) {
  const token = String(env.SECURESPHERE_RELAY_AUTH_TOKEN || '').trim();

  if (!token || token.length < 24) {
    throw new Error(
      'SECURESPHERE_RELAY_AUTH_TOKEN must be set to a strong secret.'
    );
  }

  return {
    host: env.SECURESPHERE_RELAY_BIND_HOST || '127.0.0.1',
    port: parsePort(env.SECURESPHERE_RELAY_PORT, 9443),
    authToken: token,
    allowPrivateDestinations: false,
    tls: {
      key: readRequiredFile(
        env.SECURESPHERE_RELAY_TLS_KEY,
        'SECURESPHERE_RELAY_TLS_KEY'
      ),
      cert: readRequiredFile(
        env.SECURESPHERE_RELAY_TLS_CERT,
        'SECURESPHERE_RELAY_TLS_CERT'
      )
    },
    connectTimeoutMs:
      Number(env.SECURESPHERE_RELAY_CONNECT_TIMEOUT_MS) || 8000
  };
}

module.exports = {
  loadRelayServerConfig
};
