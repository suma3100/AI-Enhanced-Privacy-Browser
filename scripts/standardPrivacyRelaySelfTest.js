const assert = require('assert');
const childProcess = require('child_process');
const net = require('net');
const fs = require('fs');
const path = require('path');

const {
  createRelayServer,
  resolveDestination
} = require('../services/ip-relay/server');
const {
  checkRemoteRelay,
  connectRemoteRelay,
  createLocalRelayClient,
  fetchJsonThroughRelay
} = require('../src/features/ip-anonymity/proxy/localRelayClient');
const {
  createSocks5RelayService
} = require('../src/features/ip-anonymity/proxy/socks5RelayService');

const TEST_TOKEN = 'standard-privacy-test-token-0001';
const LOCAL_HOST = '127.0.0.1';

function generateTlsMaterial() {
  const script = [
    "$ErrorActionPreference = 'Stop'",
    '$rsa = [System.Security.Cryptography.RSA]::Create(2048)',
    "$dn = [System.Security.Cryptography.X509Certificates.X500DistinguishedName]::new('CN=localhost')",
    '$req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new($dn, $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)',
    '$san = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()',
    "$san.AddDnsName('localhost')",
    "$san.AddIpAddress([System.Net.IPAddress]::Parse('127.0.0.1'))",
    '$req.CertificateExtensions.Add($san.Build())',
    '$cert = $req.CreateSelfSigned([System.DateTimeOffset]::UtcNow.AddDays(-1), [System.DateTimeOffset]::UtcNow.AddDays(1))',
    "$pfx = [Convert]::ToBase64String($cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, ''), [System.Base64FormattingOptions]::InsertLineBreaks)",
    '$crt = [Convert]::ToBase64String($cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert), [System.Base64FormattingOptions]::InsertLineBreaks)',
    "$out = @{ pfx = $pfx; cert = \"-----BEGIN CERTIFICATE-----`n$crt`n-----END CERTIFICATE-----\" }",
    '$out | ConvertTo-Json -Compress'
  ].join('; ');

  try {
    return JSON.parse(
      childProcess.execFileSync(
        'powershell',
        ['-NoProfile', '-Command', script],
        { encoding: 'utf8' }
      )
    );
  } catch (error) {
    throw new Error(
      `Could not generate temporary TLS material for relay test: ${error.message}`
    );
  }
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();

    server.once('error', reject);
    server.listen(0, LOCAL_HOST, () => {
      const port = server.address().port;
      server.close(() => resolve(port));
    });
  });
}

function waitForServer(server) {
  return new Promise((resolve, reject) => {
    server.once('listening', resolve);
    server.once('error', reject);
  });
}

function closeServer(server) {
  return new Promise((resolve) => {
    if (!server?.listening) {
      resolve();
      return;
    }

    server.close(resolve);
  });
}

async function createEchoServer() {
  const server = net.createServer((socket) => {
    socket.on('data', (chunk) => {
      socket.write(Buffer.concat([Buffer.from('relay:'), chunk]));
    });
  });

  server.listen(0, LOCAL_HOST);
  await waitForServer(server);

  return {
    server,
    port: server.address().port
  };
}

function readOnce(socket, label = 'socket data') {
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      cleanup();
      socket.destroy();
      reject(new Error(`Timed out waiting for ${label}.`));
    }, 3000);

    function cleanup() {
      clearTimeout(timeout);
      socket.off('data', onData);
      socket.off('error', onError);
    }

    function onData(chunk) {
      cleanup();
      resolve(chunk);
    }

    function onError(error) {
      cleanup();
      reject(error);
    }

    socket.once('data', onData);
    socket.once('error', onError);
  });
}

async function socksConnect(localPort, destinationPort) {
  const socket = net.connect(localPort, LOCAL_HOST);

  await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      cleanup();
      socket.destroy();
      reject(new Error('Timed out connecting to local SOCKS relay.'));
    }, 3000);

    function cleanup() {
      clearTimeout(timeout);
      socket.off('connect', onConnect);
      socket.off('error', onError);
    }

    function onConnect() {
      cleanup();
      resolve();
    }

    function onError(error) {
      cleanup();
      reject(error);
    }

    socket.once('connect', onConnect);
    socket.once('error', onError);
  });

  socket.write(Buffer.from([0x05, 0x01, 0x00]));
  assert.deepStrictEqual(
    await readOnce(socket, 'SOCKS greeting response'),
    Buffer.from([0x05, 0x00])
  );

  const request = Buffer.from([
    0x05,
    0x01,
    0x00,
    0x01,
    127,
    0,
    0,
    1,
    destinationPort >> 8,
    destinationPort & 0xff
  ]);

  socket.write(request);
  const reply = await readOnce(socket, 'SOCKS CONNECT response');
  assert.strictEqual(reply[0], 0x05);
  assert.strictEqual(reply[1], 0x00);

  return socket;
}

function createSessionMock(localPort) {
  return {
    proxyConfigs: [],
    async setProxy(config) {
      this.proxyConfigs.push(config);
    },
    async forceReloadProxyConfig() {},
    async closeAllConnections() {},
    async resolveProxy() {
      const lastConfig = this.proxyConfigs.at(-1) || {};

      if (String(lastConfig.proxyRules || '').includes(`:${localPort}`)) {
        return `SOCKS5 127.0.0.1:${localPort}`;
      }

      return 'DIRECT';
    }
  };
}

async function run() {
  const relayClientSource = fs.readFileSync(
  path.resolve(
    __dirname,
    '../src/features/ip-anonymity/proxy/localRelayClient.js'
  ),
  'utf8'
);

assert.strictEqual(
  typeof fetchJsonThroughRelay,
  'function',
  'fetchJsonThroughRelay must remain exported.'
);

const fetchImplementations =
  relayClientSource.match(
    /async function fetchJsonThroughRelay\s*\(/g
  ) || [];

assert.strictEqual(
  fetchImplementations.length,
  1,
  'fetchJsonThroughRelay must have exactly one implementation.'
);

assert.strictEqual(
  relayClientSource.includes('parseHttpJsonResponse'),
  false,
  'Legacy parseHttpJsonResponse code must not return.'
);
  const tlsMaterial = generateTlsMaterial();
  const echo = await createEchoServer();
  const relayPort = await getFreePort();
  await assert.rejects(
  () =>
    resolveDestination(
      {
        host: '127.0.0.1',
        port: 443
      },
      false
    ),
  /Private or local relay destinations are not allowed/
);

const testOnlyLocalDestination = await resolveDestination(
  {
    host: '127.0.0.1',
    port: 443
  },
  true
);

assert.strictEqual(
  testOnlyLocalDestination.address,
  '127.0.0.1'
);
  const relayServer = createRelayServer({
    host: LOCAL_HOST,
    port: relayPort,
    authToken: TEST_TOKEN,
    allowPrivateDestinations: true,
    tls: {
      pfx: Buffer.from(tlsMaterial.pfx, 'base64'),
      passphrase: ''
    },
    connectTimeoutMs: 1500
  });

  const server = relayServer.listen();

  await waitForServer(server);

  const relayConfig = {
    enabled: true,
    host: 'localhost',
    port: relayPort,
    localHost: LOCAL_HOST,
    localPort: await getFreePort(),
    connectionTimeoutMs: 1500,
    authToken: TEST_TOKEN,
    tlsServerName: 'localhost',
    ca: tlsMaterial.cert,
    rejectUnauthorized: true
  };

  try {
    const health = await checkRemoteRelay(relayConfig);
    assert.strictEqual(health.available, true);

    const invalidHealth = await checkRemoteRelay({
      ...relayConfig,
      authToken: 'wrong-standard-privacy-test-token'
    });
    assert.strictEqual(invalidHealth.available, false);

    const tunnel = await connectRemoteRelay(relayConfig, {
      host: LOCAL_HOST,
      port: echo.port
    });
    tunnel.write('hello');
    assert.strictEqual(
      (await readOnce(tunnel, 'direct relay tunnel echo')).toString(),
      'relay:hello'
    );
    tunnel.destroy();

    await assert.rejects(
      () => connectRemoteRelay({
        ...relayConfig,
        authToken: 'wrong-standard-privacy-test-token'
      }, {
        host: LOCAL_HOST,
        port: echo.port
      }),
      /authentication|rejected|Malformed/
    );

    const localRelayClient = createLocalRelayClient(relayConfig);
    await localRelayClient.start();
    const socks = await socksConnect(relayConfig.localPort, echo.port);

    socks.write('socks');
    assert.strictEqual(
      (await readOnce(socks, 'SOCKS relay tunnel echo')).toString(),
      'relay:socks'
    );
    socks.destroy();
    await localRelayClient.stop();

    const session = createSessionMock(relayConfig.localPort);
    const relayService = createSocks5RelayService(session, relayConfig);
    const applied = await relayService.apply(true);
    assert.strictEqual(applied.connected, true);
    assert.strictEqual(applied.failClosed, false);
    assert.match(session.proxyConfigs.at(-1).proxyRules, /socks5:\/\/127\.0\.0\.1:/);
    await relayService.stopClient();

    const missingConfigService = createSocks5RelayService(
      createSessionMock(relayConfig.localPort),
      {
        enabled: true,
        host: '',
        port: relayPort,
        authToken: ''
      }
    );
    const missingResult = await missingConfigService.apply(true);
    assert.strictEqual(missingResult.connected, false);
    assert.strictEqual(missingResult.failClosed, true);
    assert.strictEqual(
      missingConfigService.getStatus().proxyUrl,
      ''
    );

    const refusedPort = await getFreePort();
    const refusedSession = createSessionMock(relayConfig.localPort);
    const refusedService = createSocks5RelayService(refusedSession, {
      ...relayConfig,
      port: refusedPort
    });
    const refusedResult = await refusedService.apply(true);
    assert.strictEqual(refusedResult.connected, false);
    assert.strictEqual(refusedResult.failClosed, true);
    assert.strictEqual(
      refusedSession.proxyConfigs.at(-1).proxyRules,
      'socks5://127.0.0.1:9'
    );

    console.log('Standard Privacy relay self-test passed.');
    console.log('TLS-authenticated relay health check passed.');
    console.log('TCP traffic through remote relay passed.');
    console.log('SOCKS5 local relay CONNECT passed.');
    console.log('Invalid credentials and unavailable relay fail closed.');
  } finally {
  await new Promise((resolve) => {
    relayServer.close(resolve);
  });

  await closeServer(echo.server);
}
}

run().catch((error) => {
  console.error('Standard Privacy relay self-test failed:', error);
  process.exitCode = 1;
});
