const net = require('net');
const tls = require('tls');

const SOCKS_VERSION = 0x05;
const SOCKS_NO_AUTH = 0x00;
const SOCKS_NO_ACCEPTABLE_METHODS = 0xff;
const SOCKS_COMMAND_CONNECT = 0x01;
const SOCKS_ADDRESS_IPV4 = 0x01;
const SOCKS_ADDRESS_DOMAIN = 0x03;
const SOCKS_ADDRESS_IPV6 = 0x04;

function onceEvent(emitter, event) {
  return new Promise((resolve) => emitter.once(event, resolve));
}

function readExactly(socket, size) {
  return new Promise((resolve, reject) => {
    let buffer = Buffer.alloc(0);

    function cleanup() {
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('end', onEnd);
    }

    function onData(chunk) {
      buffer = Buffer.concat([buffer, chunk]);

      if (buffer.length >= size) {
        cleanup();
        const head = buffer.subarray(0, size);
        const rest = buffer.subarray(size);

        if (rest.length > 0) {
          socket.unshift(rest);
        }

        resolve(head);
      }
    }

    function onError(error) {
      cleanup();
      reject(error);
    }

    function onEnd() {
      cleanup();
      reject(new Error('SOCKS client disconnected.'));
    }

    socket.on('data', onData);
    socket.once('error', onError);
    socket.once('end', onEnd);
  });
}

async function readSocksDestination(socket) {
  const header = await readExactly(socket, 4);

  if (header[0] !== SOCKS_VERSION) {
    throw new Error('Unsupported SOCKS version.');
  }

  if (header[1] !== SOCKS_COMMAND_CONNECT) {
    throw new Error('Only SOCKS CONNECT is supported.');
  }

  const addressType = header[3];
  let host;

  if (addressType === SOCKS_ADDRESS_IPV4) {
    const address = await readExactly(socket, 4);
    host = [...address].join('.');
  } else if (addressType === SOCKS_ADDRESS_DOMAIN) {
    const length = (await readExactly(socket, 1))[0];
    host = (await readExactly(socket, length)).toString('utf8');
  } else if (addressType === SOCKS_ADDRESS_IPV6) {
    const address = await readExactly(socket, 16);
    const parts = [];

    for (let index = 0; index < 16; index += 2) {
      parts.push(address.readUInt16BE(index).toString(16));
    }

    host = parts.join(':');
  } else {
    throw new Error('Unsupported SOCKS address type.');
  }

  const port = (await readExactly(socket, 2)).readUInt16BE(0);

  return { host, port };
}

function writeSocksReply(socket, replyCode) {
  socket.write(
    Buffer.from([
      SOCKS_VERSION,
      replyCode,
      0x00,
      SOCKS_ADDRESS_IPV4,
      0x00,
      0x00,
      0x00,
      0x00,
      0x00,
      0x00
    ])
  );
}

function sanitizeDestination(destination) {
  return {
    host: String(destination.host || '').slice(0, 253),
    port: destination.port
  };
}

function connectRemoteRelay(config, destination) {
  return new Promise((resolve, reject) => {
    const remote = tls.connect({
      host: config.host,
      port: config.port,
      servername: config.tlsServerName || config.host,
      rejectUnauthorized: config.rejectUnauthorized,
      timeout: config.connectionTimeoutMs
    });

    function fail(error) {
      remote.destroy();
      reject(error);
    }

    remote.once('secureConnect', () => {
      remote.write(
        `${JSON.stringify({
          type: 'connect',
          token: config.authToken,
          destination: sanitizeDestination(destination)
        })}\n`
      );
      resolve(remote);
    });

    remote.once('timeout', () => {
      fail(new Error('Timed out connecting to SecureSphere relay.'));
    });

    remote.once('error', fail);
  });
}

function checkRemoteRelay(config) {
  return new Promise((resolve) => {
    const startedAt = Date.now();
    const remote = tls.connect({
      host: config.host,
      port: config.port,
      servername: config.tlsServerName || config.host,
      rejectUnauthorized: config.rejectUnauthorized,
      timeout: config.connectionTimeoutMs
    });
    let buffer = Buffer.alloc(0);
    let settled = false;

    function finish(result) {
      if (settled) {
        return;
      }

      settled = true;
      remote.destroy();
      resolve({
        latencyMs: Date.now() - startedAt,
        ...result
      });
    }

    remote.once('secureConnect', () => {
      remote.write(
        `${JSON.stringify({
          type: 'health',
          token: config.authToken
        })}\n`
      );
    });

    remote.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);

      if (buffer.indexOf(0x0a) === -1) {
        return;
      }

      try {
        const payload = JSON.parse(buffer.toString('utf8').trim());

        finish({
          available: payload.ok === true,
          error: payload.ok === true ? '' : 'health rejected'
        });
      } catch (error) {
        finish({
          available: false,
          error: error.message
        });
      }
    });

    remote.once('timeout', () => {
      finish({
        available: false,
        error: 'timeout'
      });
    });

    remote.once('error', (error) => {
      finish({
        available: false,
        error: error.code || error.message
      });
    });
  });
}

function createLocalRelayClient(config) {
  let server = null;
  let startError = null;
  const sockets = new Set();

  async function handleClient(socket) {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));

    try {
      const greeting = await readExactly(socket, 2);

      if (greeting[0] !== SOCKS_VERSION) {
        throw new Error('Unsupported SOCKS version.');
      }

      const methods = await readExactly(socket, greeting[1]);

      if (!methods.includes(SOCKS_NO_AUTH)) {
        socket.write(Buffer.from([SOCKS_VERSION, SOCKS_NO_ACCEPTABLE_METHODS]));
        socket.end();
        return;
      }

      socket.write(Buffer.from([SOCKS_VERSION, SOCKS_NO_AUTH]));

      const destination = await readSocksDestination(socket);
      const remote = await connectRemoteRelay(config, destination);

      writeSocksReply(socket, 0x00);
      socket.pipe(remote);
      remote.pipe(socket);
      remote.once('error', () => socket.destroy());
      socket.once('error', () => remote.destroy());
      remote.once('close', () => socket.destroy());
    } catch (error) {
      writeSocksReply(socket, 0x01);
      socket.destroy();
    }
  }

  async function start() {
    if (server) {
      return getStatus();
    }

    startError = null;
    server = net.createServer((socket) => {
      handleClient(socket).catch(() => socket.destroy());
    });

    server.on('error', (error) => {
      startError = error;
    });

    await new Promise((resolve, reject) => {
      function cleanup() {
        server.off('listening', onListening);
        server.off('error', onError);
      }

      function onListening() {
        cleanup();
        resolve();
      }

      function onError(error) {
        cleanup();
        startError = error;
        server = null;
        reject(error);
      }

      server.once('listening', onListening);
      server.once('error', onError);
      server.listen(config.localPort, config.localHost);
    });

    return getStatus();
  }

  async function stop() {
    for (const socket of sockets) {
      socket.destroy();
    }

    if (!server) {
      return getStatus();
    }

    const closing = onceEvent(server, 'close');
    server.close();
    await closing;
    server = null;

    return getStatus();
  }

  async function restart() {
    await stop();
    return start();
  }

  function getStatus() {
    return {
      running: Boolean(server?.listening),
      localHost: config.localHost,
      localPort: config.localPort,
      remoteHost: config.host,
      remotePort: config.port,
      activeConnections: sockets.size,
      error: startError ? startError.message : ''
    };
  }

  return {
    start,
    stop,
    restart,
    getStatus
  };
}

module.exports = {
  createLocalRelayClient,
  checkRemoteRelay
};
