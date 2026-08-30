const fs = require('fs');

const {
  configFromEnvironment
} = require('./relayConfig');

function readCaCertificate(caPath) {
  if (!caPath) {
    return {
      ca: '',
      caError: 'Relay CA certificate path is unavailable.'
    };
  }

  try {
    return {
      ca: fs.readFileSync(caPath, 'utf8'),
      caError: ''
    };
  } catch (error) {
    return {
      ca: '',
      caError:
        `Could not read relay CA certificate: ${error.message}`
    };
  }
}

function resolveRelayStartupConfig({
  env = process.env,
  credentialStore,
  bundledCaPath
}) {
  const environmentConfig =
    configFromEnvironment(env);

  const environmentToken =
    String(
      env.SECURESPHERE_RELAY_AUTH_TOKEN || ''
    ).trim();

  const environmentHost =
    String(
      env.SECURESPHERE_RELAY_HOST || ''
    ).trim();

  const environmentPort =
    Number(env.SECURESPHERE_RELAY_PORT) || null;

  const environmentTlsServerName =
    String(
      env.SECURESPHERE_RELAY_TLS_SERVER_NAME || ''
    ).trim();

  const canProvision =
    Boolean(
      environmentToken &&
      environmentHost &&
      environmentPort &&
      environmentTlsServerName
    );

  if (canProvision && credentialStore) {
    try {
      credentialStore.saveAuthToken(
        environmentToken
      );

      credentialStore.savePublicConfig({
        enabled: environmentConfig.enabled,
        host: environmentHost,
        port: environmentPort,
        tlsServerName:
          environmentTlsServerName,
        connectionTimeoutMs:
          environmentConfig.connectionTimeoutMs
      });
    } catch (error) {
      console.warn(
        '[relay] Secure credential provisioning failed:',
        error.message
      );
    }
  }

  // A complete environment token means this launch is an
  // explicit development/provisioning launch. Preserve the
  // existing environment-driven behavior.
  if (environmentToken) {
    return environmentConfig;
  }

  const storedConfig =
    credentialStore?.loadPublicConfig?.();

  const storedToken =
    credentialStore?.loadAuthToken?.() || '';

  if (
    !storedConfig ||
    !storedToken
  ) {
    return environmentConfig;
  }

  const bundledCa =
    readCaCertificate(bundledCaPath);

  return {
    enabled: storedConfig.enabled,
    host: storedConfig.host,
    port: storedConfig.port,
    localHost:
      environmentConfig.localHost || '127.0.0.1',
    localPort:
      environmentConfig.localPort || 1088,
    connectionTimeoutMs:
      storedConfig.connectionTimeoutMs || 8000,
    authToken: storedToken,
    tlsServerName:
      storedConfig.tlsServerName,
    ca: bundledCa.ca,
    caError: bundledCa.caError,
    rejectUnauthorized: true
  };
}

module.exports = {
  resolveRelayStartupConfig
};
