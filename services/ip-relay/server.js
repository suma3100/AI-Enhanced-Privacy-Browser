const net = require('net');
const tls = require('tls');
const crypto = require('crypto');
const { loadRelayServerConfig } = require('./config');

function safeEqual(left, right) {
  const leftBuffer = Buffer.from(String(left || ''));
  const rightBuffer = Buffer.from(String(right || ''));

  return (
    leftBuffer.length === rightBuffer.length &&
    crypto.timingSafeEqual(leftBuffer, rightBuffer)
  );
}

function readHandshake(socket, maxBytes = 4096) {
  return new Promise((resolve, reject) => {
    let buffer = Buffer.alloc(0);

    function cleanup() {
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('end', onEnd);
    }

    function onData(chunk) {
      buffer = Buffer.concat([buffer, chunk]);

      if (buffer.length > maxBytes) {
        cleanup();
        reject(new Error('Handshake too large.'));
        return;
      }

      const newlineIndex = buffer.indexOf(0x0a);

      if (newlineIndex !== -1) {
        cleanup();
        const line = buffer.subarray(0, newlineIndex).toString('utf8');
        const rest = buffer.subarray(newlineIndex + 1);

        if (rest.length > 0) {
          socket.unshift(rest);
        }

        resolve(JSON.parse(line));
      }
    }

    function onError(error) {
      cleanup();
      reject(error);
    }

    function onEnd() {
      cleanup();
      reject(new Error('Client disconnected during handshake.'));
    }

    socket.on('data', onData);
    socket.once('error', onError);
    socket.once('end', onEnd);
  });
}

function validateDestination(destination) {
  const host = String(destination?.host || '').trim();
  const port = Number(destination?.port);

  if (!host || host.length > 253 || /[\s/]/.test(host)) {
    throw new Error('Invalid destination host.');
  }

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('Invalid destination port.');
  }

  return { host, port };
}

function createRelayServer(config) {
  let activeConnections = 0;

  const server = tls.createServer(config.tls, async (clientSocket) => {
    activeConnections += 1;
    clientSocket.setTimeout(config.connectTimeoutMs);

    function close() {
      activeConnections -= 1;
    }

    clientSocket.once('close', close);

    try {
      const handshake = await readHandshake(clientSocket);

      if (
        !safeEqual(handshake.token, config.authToken)
      ) {
        throw new Error('Relay authentication failed.');
      }

      if (handshake.type === 'health') {
        clientSocket.end(`${JSON.stringify({ ok: true })}\n`);
        return;
      }

      if (handshake.type !== 'connect') {
        throw new Error('Unsupported relay command.');
      }

      const destination = validateDestination(handshake.destination);
      const upstream = net.connect(destination.port, destination.host);

      upstream.setTimeout(config.connectTimeoutMs);
      upstream.once('connect', () => {
        clientSocket.pipe(upstream);
        upstream.pipe(clientSocket);
      });

      upstream.once('timeout', () => upstream.destroy());
      upstream.once('error', () => clientSocket.destroy());
      upstream.once('close', () => clientSocket.destroy());
      clientSocket.once('error', () => upstream.destroy());
    } catch (error) {
      clientSocket.destroy();
    }
  });

  return {
    listen() {
      server.listen(config.port, config.host);
      return server;
    },
    close(callback) {
      server.close(callback);
    },
    getStatus() {
      return {
        listening: server.listening,
        host: config.host,
        port: config.port,
        activeConnections
      };
    }
  };
}

if (require.main === module) {
  const config = loadRelayServerConfig();
  const relayServer = createRelayServer(config);

  relayServer.listen();
  console.log(
    `[ip-relay] SecureSphere relay listening on ${config.host}:${config.port}`
  );

  process.on('SIGINT', () => relayServer.close(() => process.exit(0)));
  process.on('SIGTERM', () => relayServer.close(() => process.exit(0)));
}

module.exports = {
  createRelayServer,
  readHandshake,
  validateDestination
};
