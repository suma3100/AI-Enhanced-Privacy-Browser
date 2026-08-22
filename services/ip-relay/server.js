const net = require('net');
const tls = require('tls');
const crypto = require('crypto');
const dns = require('dns').promises;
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

      if (newlineIndex === -1) {
        return;
      }

      cleanup();

      const line = buffer
        .subarray(0, newlineIndex)
        .toString('utf8');

      const rest = buffer.subarray(newlineIndex + 1);

      socket.pause();

      if (rest.length > 0) {
        socket.unshift(rest);
      }

      try {
        resolve(JSON.parse(line));
      } catch {
        reject(new Error('Malformed relay handshake.'));
      }
    }

    function onError(error) {
      cleanup();
      reject(error);
    }

    function onEnd() {
      cleanup();
      reject(
        new Error('Client disconnected during handshake.')
      );
    }

    socket.on('data', onData);
    socket.once('error', onError);
    socket.once('end', onEnd);
    socket.resume();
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

function isPrivateOrLocalIp(address) {
  const family = net.isIP(address);

  if (family === 4) {
    const parts = address.split('.').map(Number);
    const [a, b] = parts;

    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 198 && (b === 18 || b === 19)) ||
      a >= 224
    );
  }

  if (family === 6) {
    const normalized = address.toLowerCase();

    if (
      normalized === '::' ||
      normalized === '::1' ||
      normalized.startsWith('::ffff:')
    ) {
      return true;
    }

    const firstHextet = Number.parseInt(
      normalized.split(':')[0] || '0',
      16
    );

    return (
      (firstHextet & 0xfe00) === 0xfc00 || // fc00::/7
      (firstHextet & 0xffc0) === 0xfe80 || // fe80::/10
      (firstHextet & 0xff00) === 0xff00    // multicast
    );
  }

  return true;
}

async function resolveDestination(
  destination,
  allowPrivateDestinations = false
) {
  const validated = validateDestination(destination);
  const literalFamily = net.isIP(validated.host);

  const addresses = literalFamily
    ? [
        {
          address: validated.host,
          family: literalFamily
        }
      ]
    : await dns.lookup(validated.host, {
        all: true,
        verbatim: true
      });

  if (!addresses.length) {
    throw new Error('Destination could not be resolved.');
  }

  if (!allowPrivateDestinations) {
    const blockedAddress = addresses.find((entry) =>
      isPrivateOrLocalIp(entry.address)
    );

    if (blockedAddress) {
      throw new Error(
        'Private or local relay destinations are not allowed.'
      );
    }
  }

  const selected = addresses[0];

  return {
    host: validated.host,
    port: validated.port,
    address: selected.address,
    family: selected.family
  };
}

function createRelayServer(config) {
  let activeConnections = 0;
  const clientSockets = new Set();
  const server = tls.createServer(config.tls, async (clientSocket) => {
    activeConnections += 1;
    clientSockets.add(clientSocket);
    function close() {
      clientSockets.delete(clientSocket);
      activeConnections = Math.max(0, activeConnections - 1);
    }
    clientSocket.once('close', close);
    clientSocket.once('timeout', () => clientSocket.destroy());

    function sendResponse(payload) {
      if (!clientSocket.destroyed) {
        clientSocket.write(`${JSON.stringify(payload)}\n`);
      }
    }

    function endResponse(payload) {
      if (!clientSocket.destroyed && clientSocket.writable) {
        clientSocket.resume();
        clientSocket.end(`${JSON.stringify(payload)}\n`);
      }
    }
    try {
      const handshake = await readHandshake(clientSocket);
      if (
        !safeEqual(handshake.token, config.authToken)
      ) {
        endResponse({
  ok: false,
  error: 'authentication failed'
});
return;
      }

      if (handshake.type === 'health') {
  endResponse({ ok: true });
  return;
}

      if (handshake.type !== 'connect') {
        throw new Error('Unsupported relay command.');
      }

      const destination = await resolveDestination(
  handshake.destination,
  Boolean(config.allowPrivateDestinations)
);

const upstream = net.connect({
  host: destination.address,
  port: destination.port,
  family: destination.family
});
      let tunnelEstablished = false;

      upstream.setTimeout(config.connectTimeoutMs);
      upstream.once('connect', () => {
        tunnelEstablished = true;

        clientSocket.setTimeout(0);
        upstream.setTimeout(0);

        sendResponse({ ok: true, type: 'connected' });

        clientSocket.pipe(upstream);
        upstream.pipe(clientSocket);

        clientSocket.resume();
      });

      upstream.once('timeout', () => {
  if (!tunnelEstablished) {
    endResponse({
      ok: false,
      error: 'upstream timeout'
    });

    upstream.destroy();
    return;
  }

  upstream.destroy();
  clientSocket.destroy();
});

      upstream.once('error', () => {
  if (!tunnelEstablished) {
    endResponse({
      ok: false,
      error: 'upstream connection failed'
    });

    return;
  }

  clientSocket.destroy();
});

  upstream.once('close', () => {
    if (tunnelEstablished && !clientSocket.destroyed) {
      clientSocket.destroy();
    }
  });
  clientSocket.once('error', () => {
    upstream.destroy();
  });
  clientSocket.once('close', () => {
    if (!upstream.destroyed) {
      upstream.destroy();
    }
  });
} catch (error) {
  endResponse({
    ok: false,
    error: 'bad request'
  });
}
  });

  return {
    listen() {
      server.listen(config.port, config.host);
      return server;
    },
    close(callback) {
  server.close(callback);

  for (const socket of clientSockets) {
    socket.destroy();
  }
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
  validateDestination,
  resolveDestination,
  isPrivateOrLocalIp
};
