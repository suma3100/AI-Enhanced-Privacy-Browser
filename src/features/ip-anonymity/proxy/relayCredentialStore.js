const fs = require('fs');
const path = require('path');

function atomicWrite(filePath, data) {
  const directory = path.dirname(filePath);
  fs.mkdirSync(directory, { recursive: true });

  const temporaryPath =
    `${filePath}.tmp-${process.pid}-${Date.now()}`;

  fs.writeFileSync(temporaryPath, data);
  fs.renameSync(temporaryPath, filePath);
}

function createRelayCredentialStore({
  userDataPath,
  safeStorage
}) {
  if (!userDataPath) {
    throw new Error(
      'Relay credential store requires an application userData path.'
    );
  }

  const storageDirectory = path.join(
    userDataPath,
    'ip-privacy'
  );

  const tokenPath = path.join(
    storageDirectory,
    'relay-auth-token.bin'
  );

  const configPath = path.join(
    storageDirectory,
    'relay-config.json'
  );

  function encryptionAvailable() {
    return Boolean(
      safeStorage?.isEncryptionAvailable?.()
    );
  }

  function saveAuthToken(token) {
    const normalizedToken =
      String(token || '').trim();

    if (!normalizedToken) {
      throw new Error(
        'Relay authentication token must not be empty.'
      );
    }

    if (!encryptionAvailable()) {
      throw new Error(
        'OS encryption is unavailable. Relay authentication token was not stored.'
      );
    }

    const encryptedToken =
      safeStorage.encryptString(normalizedToken);

    atomicWrite(
      tokenPath,
      encryptedToken
    );

    return true;
  }

  function loadAuthToken() {
    if (!fs.existsSync(tokenPath)) {
      return '';
    }

    if (!encryptionAvailable()) {
      return '';
    }

    try {
      const encryptedToken =
        fs.readFileSync(tokenPath);

      return String(
        safeStorage.decryptString(encryptedToken) || ''
      ).trim();
    } catch {
      return '';
    }
  }

  function savePublicConfig(config = {}) {
    const normalized = {
      version: 1,
      enabled: Boolean(config.enabled),
      host: String(config.host || '').trim(),
      port: Number(config.port) || null,
      tlsServerName:
        String(config.tlsServerName || '').trim(),
      connectionTimeoutMs:
        Number(config.connectionTimeoutMs) || 8000
    };

    atomicWrite(
      configPath,
      Buffer.from(
        JSON.stringify(normalized, null, 2),
        'utf8'
      )
    );

    return normalized;
  }

  function loadPublicConfig() {
    if (!fs.existsSync(configPath)) {
      return null;
    }

    try {
      const parsed = JSON.parse(
        fs.readFileSync(configPath, 'utf8')
      );

      return {
        version: Number(parsed.version) || 1,
        enabled: Boolean(parsed.enabled),
        host: String(parsed.host || '').trim(),
        port: Number(parsed.port) || null,
        tlsServerName:
          String(parsed.tlsServerName || '').trim(),
        connectionTimeoutMs:
          Number(parsed.connectionTimeoutMs) || 8000
      };
    } catch {
      return null;
    }
  }

  function hasEncryptedCredential() {
    return fs.existsSync(tokenPath);
  }

  return {
    encryptionAvailable,
    saveAuthToken,
    loadAuthToken,
    savePublicConfig,
    loadPublicConfig,
    hasEncryptedCredential
  };
}

module.exports = {
  createRelayCredentialStore
};
