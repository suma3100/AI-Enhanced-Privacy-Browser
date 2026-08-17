const DEFAULT_RELAY_CONFIG = Object.freeze({
  host: '',
  port: null,
  localHost: '127.0.0.1',
  localPort: 1088,
  connectionTimeoutMs: 3000,
  enabled: false
});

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
    enabled: Boolean(merged.enabled)
  };
}

function isRelayConfigured(config = {}) {
  const normalized = normalizeRelayConfig(config);

  return (
    normalized.enabled &&
    normalized.host.length > 0 &&
    Number.isInteger(normalized.port) &&
    normalized.port > 0 &&
    normalized.port <= 65535
  );
}

module.exports = {
  DEFAULT_RELAY_CONFIG,
  normalizeRelayConfig,
  isRelayConfigured
};