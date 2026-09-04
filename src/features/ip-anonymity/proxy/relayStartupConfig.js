const fs = require('fs');
const path = require('path');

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

function readBootstrapConfig(bootstrapPath) {
  if (
    !bootstrapPath ||
    !fs.existsSync(bootstrapPath)
  ) {
    return null;
  }

  try {
    const parsed = JSON.parse(
      fs.readFileSync(bootstrapPath, 'utf8')
    );

    const token =
      String(parsed.authToken || '').trim();

    const host =
      String(parsed.host || '').trim();

    const port =
      Number(parsed.port) || null;

    const tlsServerName =
      String(parsed.tlsServerName || '').trim();

    const connectionTimeoutMs =
      Number(parsed.connectionTimeoutMs) || 8000;

    if (
      !token ||
      token.length < 24 ||
      !host ||
      !Number.isInteger(port) ||
      port < 1 ||
      port > 65535 ||
      !tlsServerName
    ) {
      console.warn(
        '[relay] Ignoring incomplete relay bootstrap configuration.'
      );

      return null;
    }

    return {
      enabled: parsed.enabled !== false,
      host,
      port,
      tlsServerName,
      connectionTimeoutMs,
      authToken: token
    };
  } catch (error) {
    console.warn(
      '[relay] Could not read relay bootstrap configuration:',
      error.message
    );

    return null;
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

  // Explicit environment configuration remains the highest-priority
  // development/provisioning mechanism.
  if (environmentToken) {
    return environmentConfig;
  }

  const storedConfig =
    credentialStore?.loadPublicConfig?.();

  const storedToken =
    credentialStore?.loadAuthToken?.() || '';

  // Existing encrypted credentials always take priority over the
  // bundled academic bootstrap.
  if (
    storedConfig &&
    storedToken
  ) {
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

  // Private academic installers may contain relay-bootstrap.json
  // beside the bundled CA certificate. This is used only when the
  // installation has no existing relay credential.
  const bootstrapPath =
    bundledCaPath
      ? path.join(
          path.dirname(bundledCaPath),
          'relay-bootstrap.json'
        )
      : '';

  const bootstrapConfig =
    readBootstrapConfig(bootstrapPath);

  if (
    bootstrapConfig &&
    credentialStore
  ) {
    try {
      credentialStore.saveAuthToken(
        bootstrapConfig.authToken
      );

      credentialStore.savePublicConfig({
        enabled: bootstrapConfig.enabled,
        host: bootstrapConfig.host,
        port: bootstrapConfig.port,
        tlsServerName:
          bootstrapConfig.tlsServerName,
        connectionTimeoutMs:
          bootstrapConfig.connectionTimeoutMs
      });

      const bundledCa =
        readCaCertificate(bundledCaPath);

      return {
        enabled: bootstrapConfig.enabled,
        host: bootstrapConfig.host,
        port: bootstrapConfig.port,
        localHost:
          environmentConfig.localHost || '127.0.0.1',
        localPort:
          environmentConfig.localPort || 1088,
        connectionTimeoutMs:
          bootstrapConfig.connectionTimeoutMs,
        authToken:
          bootstrapConfig.authToken,
        tlsServerName:
          bootstrapConfig.tlsServerName,
        ca: bundledCa.ca,
        caError: bundledCa.caError,
        rejectUnauthorized: true
      };
    } catch (error) {
      console.warn(
        '[relay] Relay bootstrap provisioning failed:',
        error.message
      );
    }
  }

  // No environment credential, encrypted stored credential, or
  // valid bootstrap: Standard Privacy remains unavailable/fail-closed.
  return environmentConfig;
}

module.exports = {
  resolveRelayStartupConfig
};
