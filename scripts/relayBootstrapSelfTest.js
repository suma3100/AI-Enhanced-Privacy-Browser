const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const {
  resolveRelayStartupConfig
} = require('../src/features/ip-anonymity/proxy/relayStartupConfig');

const TEST_TOKEN =
  'academic-bootstrap-test-token-00000001';

function createMemoryCredentialStore() {
  let token = '';
  let publicConfig = null;

  return {
    saveAuthToken(value) {
      token = String(value || '');
    },

    loadAuthToken() {
      return token;
    },

    savePublicConfig(config) {
      publicConfig = { ...config };
      return publicConfig;
    },

    loadPublicConfig() {
      return publicConfig
        ? { ...publicConfig }
        : null;
    },

    getSavedToken() {
      return token;
    },

    getSavedConfig() {
      return publicConfig;
    }
  };
}

function createEmptyEnv() {
  return {
    SECURESPHERE_RELAY_ENABLED: '',
    SECURESPHERE_RELAY_HOST: '',
    SECURESPHERE_RELAY_PORT: '',
    SECURESPHERE_RELAY_AUTH_TOKEN: '',
    SECURESPHERE_RELAY_TLS_SERVER_NAME: ''
  };
}

function run() {
  const tempDirectory =
    fs.mkdtempSync(
      path.join(
        os.tmpdir(),
        'securesphere-relay-bootstrap-'
      )
    );

  try {
    const caPath =
      path.join(
        tempDirectory,
        'securesphere-ca.crt'
      );

    const bootstrapPath =
      path.join(
        tempDirectory,
        'relay-bootstrap.json'
      );

    fs.writeFileSync(
      caPath,
      '-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n'
    );

    fs.writeFileSync(
      bootstrapPath,
      JSON.stringify(
        {
          version: 1,
          enabled: true,
          host: 'relay.example.test',
          port: 9443,
          tlsServerName:
            'relay.securesphere.test',
          connectionTimeoutMs: 8000,
          authToken: TEST_TOKEN
        },
        null,
        2
      )
    );

    const store =
      createMemoryCredentialStore();

    const firstLaunch =
      resolveRelayStartupConfig({
        env: createEmptyEnv(),
        credentialStore: store,
        bundledCaPath: caPath
      });

    assert.strictEqual(
      firstLaunch.enabled,
      true
    );

    assert.strictEqual(
      firstLaunch.host,
      'relay.example.test'
    );

    assert.strictEqual(
      firstLaunch.port,
      9443
    );

    assert.strictEqual(
      firstLaunch.authToken,
      TEST_TOKEN
    );

    assert.strictEqual(
      firstLaunch.tlsServerName,
      'relay.securesphere.test'
    );

    assert.strictEqual(
      firstLaunch.rejectUnauthorized,
      true
    );

    assert.strictEqual(
      store.getSavedToken(),
      TEST_TOKEN
    );

    assert.strictEqual(
      store.getSavedConfig().host,
      'relay.example.test'
    );

    console.log(
      'PASS: fresh installation loaded bootstrap configuration.'
    );

    console.log(
      'PASS: bootstrap credential was persisted through credential store.'
    );

    // Change the bootstrap after provisioning.
    // Stored credentials must still win on later launches.
    fs.writeFileSync(
      bootstrapPath,
      JSON.stringify(
        {
          enabled: true,
          host: 'changed-bootstrap.example.test',
          port: 9555,
          tlsServerName:
            'changed.example.test',
          authToken:
            'different-bootstrap-token-00000002'
        },
        null,
        2
      )
    );

    const secondLaunch =
      resolveRelayStartupConfig({
        env: createEmptyEnv(),
        credentialStore: store,
        bundledCaPath: caPath
      });

    assert.strictEqual(
      secondLaunch.host,
      'relay.example.test'
    );

    assert.strictEqual(
      secondLaunch.port,
      9443
    );

    assert.strictEqual(
      secondLaunch.authToken,
      TEST_TOKEN
    );

    console.log(
      'PASS: stored encrypted credential takes priority after first provisioning.'
    );

    const noBootstrapStore =
      createMemoryCredentialStore();

    fs.unlinkSync(bootstrapPath);

    const unavailable =
      resolveRelayStartupConfig({
        env: createEmptyEnv(),
        credentialStore:
          noBootstrapStore,
        bundledCaPath: caPath
      });

    assert.strictEqual(
      unavailable.enabled,
      false
    );

    assert.strictEqual(
      unavailable.authToken,
      ''
    );

    console.log(
      'PASS: missing bootstrap leaves Standard Privacy unavailable/fail-closed.'
    );

    const environmentStore =
      createMemoryCredentialStore();

    const environmentOverride =
      resolveRelayStartupConfig({
        env: {
          SECURESPHERE_RELAY_ENABLED:
            'true',
          SECURESPHERE_RELAY_HOST:
            'environment.example.test',
          SECURESPHERE_RELAY_PORT:
            '9443',
          SECURESPHERE_RELAY_AUTH_TOKEN:
            'environment-override-token-00000003',
          SECURESPHERE_RELAY_TLS_SERVER_NAME:
            'environment.example.test'
        },
        credentialStore:
          environmentStore,
        bundledCaPath: caPath
      });

    assert.strictEqual(
      environmentOverride.host,
      'environment.example.test'
    );

    assert.strictEqual(
      environmentOverride.authToken,
      'environment-override-token-00000003'
    );

    console.log(
      'PASS: explicit environment provisioning remains highest priority.'
    );

    console.log('');
    console.log(
      'SecureSphere relay bootstrap self-test passed.'
    );
  } finally {
    fs.rmSync(
      tempDirectory,
      {
        recursive: true,
        force: true
      }
    );
  }
}

try {
  run();
} catch (error) {
  console.error(
    'SecureSphere relay bootstrap self-test failed:',
    error
  );

  process.exitCode = 1;
}