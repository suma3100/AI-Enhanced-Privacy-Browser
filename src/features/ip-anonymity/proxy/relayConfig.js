const fs = require('fs');

const DEFAULT_RELAY_CONFIG = Object.freeze({
  host: '',
  port: null,
  localHost: '127.0.0.1',
  localPort: 1088,
  connectionTimeoutMs: 3000,
  enabled: false,
  authToken: '',
  tlsServerName: '',
  ca: '',
  rejectUnauthorized: true
});

function parseBoolean(value, fallback = false) {
  if (typeof value === 'boolean') {
    return value;
  }

  if (typeof value !== 'string') {
    return fallback;
  }

  const normalized = value.trim().toLowerCase();

  if (['1', 'true', 'yes', 'on'].includes(normalized)) {
    return true;
  }

  if (['0', 'false', 'no', 'off'].includes(normalized)) {
    return false;
  }

  return fallback;
}

function configFromEnvironment(env = process.env) {
  const caCertPath = env.SECURESPHERE_RELAY_CA_CERT || '';
  let ca = '';
  let caError = '';

  if (caCertPath) {
    try {
      ca = fs.readFileSync(caCertPath, 'utf8');
    } catch (error) {
      caError = `Could not read relay CA certificate: ${error.message}`;
    }
  }

  return {
    enabled: parseBoolean(env.SECURESPHERE_RELAY_ENABLED, false),
    host: env.SECURESPHERE_RELAY_HOST || '',
    port: env.SECURESPHERE_RELAY_PORT || null,
    localHost: env.SECURESPHERE_RELAY_LOCAL_HOST || '127.0.0.1',
    localPort: env.SECURESPHERE_RELAY_LOCAL_PORT || 1088,
    connectionTimeoutMs:
      env.SECURESPHERE_RELAY_TIMEOUT_MS || 3000,
    authToken: env.SECURESPHERE_RELAY_AUTH_TOKEN || '',
    tlsServerName: env.SECURESPHERE_RELAY_TLS_SERVER_NAME || '',
    ca,
    caError,
    rejectUnauthorized: true
  };
}

function normalizeRelayConfig(config = {}) {
  const merged = {
    ...DEFAULT_RELAY_CONFIG,
    ...config
  };

  return {
    host: String(merged.host || '').trim(),
    port: Number.isInteger(Number(merged.port))
      ? Number(merged.port)
      : null,
    localHost: String(merged.localHost || '127.0.0.1'),
    localPort: Number(merged.localPort) || 1088,
    connectionTimeoutMs:
      Number(merged.connectionTimeoutMs) || 3000,
    enabled: Boolean(merged.enabled),
    authToken: String(merged.authToken || '').trim(),
    tlsServerName: String(merged.tlsServerName || '').trim(),
    ca: merged.ca ? String(merged.ca) : '',
    caError: String(merged.caError || ''),
    rejectUnauthorized: true
  };
}

function isValidHost(value) {
  const host = String(value || '').trim();

  return (
    host.length > 0 &&
    host.length <= 253 &&
    !/[\s/:]/.test(host)
  );
}

function isValidPort(value) {
  return (
    Number.isInteger(value) &&
    value > 0 &&
    value <= 65535
  );
}

function validateRelayConfig(config = {}) {
  const normalized = normalizeRelayConfig(config);
  const errors = [];

  if (normalized.enabled) {
    if (!isValidHost(normalized.host)) {
      errors.push('Remote relay host is missing or malformed.');
    }

    if (!isValidPort(normalized.port)) {
      errors.push('Remote relay port must be between 1 and 65535.');
    }

    if (normalized.localHost !== '127.0.0.1') {
      errors.push('Local relay client must bind to 127.0.0.1.');
    }

    if (!isValidPort(normalized.localPort)) {
      errors.push('Local relay port must be between 1 and 65535.');
    }

    if (normalized.connectionTimeoutMs < 500) {
      errors.push('Relay timeout must be at least 500 ms.');
    }

    if (!normalized.authToken) {
      errors.push('Relay authentication token is required.');
    }

    if (normalized.caError) {
      errors.push(normalized.caError);
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    config: normalized
  };
}

function isRelayConfigured(config = {}) {
  const validation = validateRelayConfig(config);
  const normalized = validation.config;

  return (
    normalized.enabled &&
    validation.valid
  );
}

module.exports = {
  DEFAULT_RELAY_CONFIG,
  configFromEnvironment,
  normalizeRelayConfig,
  validateRelayConfig,
  isRelayConfigured
};
