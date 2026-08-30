const net = require('net');
const tls = require('tls');
const https = require('https');

const SOCKS_VERSION = 0x05;
const SOCKS_NO_AUTH = 0x00;
const SOCKS_NO_ACCEPTABLE_METHODS = 0xff;
const SOCKS_COMMAND_CONNECT = 0x01;
const SOCKS_ADDRESS_IPV4 = 0x01;
const SOCKS_ADDRESS_DOMAIN = 0x03;
const SOCKS_ADDRESS_IPV6 = 0x04;
const RELAY_HANDSHAKE_MAX_BYTES = 4096;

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

     socket.pause();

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
    socket.resume();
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
  if (!socket.destroyed && socket.writable) {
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
}

function sanitizeDestination(destination) {
  return {
    host: String(destination.host || '').slice(0, 253),
    port: destination.port
  };
}

function tlsOptionsForRelay(config) {
  return {
    host: config.host,
    port: config.port,
    servername: config.tlsServerName || config.host,
    rejectUnauthorized: config.rejectUnauthorized,
    ca: config.ca || undefined,
    timeout: config.connectionTimeoutMs
  };
}

function readLine(socket, maxBytes = RELAY_HANDSHAKE_MAX_BYTES) {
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
        reject(new Error('Relay response too large.'));
        return;
      }

      const newlineIndex = buffer.indexOf(0x0a);

      if (newlineIndex === -1) {
        return;
      }

      cleanup();
      const line = buffer.subarray(0, newlineIndex).toString('utf8');
      const rest = buffer.subarray(newlineIndex + 1);

      socket.pause();

      if (rest.length > 0) {
        socket.unshift(rest);
      }

      resolve(line);
    }

    function onError(error) {
      cleanup();
      reject(error);
    }

    function onEnd() {
      cleanup();
      reject(new Error('Relay closed before response.'));
    }

    socket.on('data', onData);
    socket.once('error', onError);
    socket.once('end', onEnd);
    socket.resume();
  });
}

async function readRelayResponse(socket) {
  try {
    return JSON.parse(await readLine(socket));
  } catch (error) {
    throw new Error('Malformed SecureSphere relay response.');
  }
}

function connectRemoteRelay(config, destination) {
  return new Promise((resolve, reject) => {
    const remote = tls.connect(tlsOptionsForRelay(config));
    let settled = false;

    function fail(error) {
      if (settled) {
        return;
      }

      settled = true;
      remote.destroy();
      reject(error);
    }

    function onTimeout() {
      fail(new Error('Timed out connecting to SecureSphere relay.'));
    }

    remote.once('secureConnect', async () => {
      try {
        remote.write(
          `${JSON.stringify({
            type: 'connect',
            token: config.authToken,
            destination: sanitizeDestination(destination)
          })}\n`
        );

        const response = await readRelayResponse(remote);

        if (response.ok !== true) {
          throw new Error(response.error || 'SecureSphere relay rejected connection.');
        }
settled = true;
remote.setTimeout(0);
remote.off('timeout', onTimeout);
remote.off('error', fail);

resolve(remote);

// readRelayResponse() intentionally leaves the socket paused so that
// destination bytes cannot be lost between the relay handshake and the
// tunnel consumer attaching. Resume on the next event-loop turn, after
// the resolved Promise has given the caller a chance to attach its
// data listener / pipe / TLS wrapper.
setImmediate(() => {
  if (!remote.destroyed) {
    remote.resume();
  }
});
      } catch (error) {
        fail(error);
      }
    });

    remote.once('timeout', onTimeout);
    remote.once('error', fail);
  });
}

function checkRemoteRelay(config) {
  return new Promise((resolve) => {
    const startedAt = Date.now();
    const remote = tls.connect(tlsOptionsForRelay(config));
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

    remote.once('secureConnect', async () => {
      try {
        remote.write(
          `${JSON.stringify({
            type: 'health',
            token: config.authToken
          })}\n`
        );

        const payload = await readRelayResponse(remote);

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

function connectTlsOverRelay(config, url) {
  return new Promise((resolve, reject) => {
    const target = new URL(url);

    if (target.protocol !== 'https:') {
      reject(new Error('IP check endpoints must use HTTPS.'));
      return;
    }

    connectRemoteRelay(config, {
      host: target.hostname,
      port: Number(target.port) || 443
    })
      .then((relaySocket) => {
        const secureSocket = tls.connect({
          socket: relaySocket,
          servername: target.hostname,
          rejectUnauthorized: true,
          timeout: config.connectionTimeoutMs
        });

        function fail(error) {
          secureSocket.destroy();
          reject(error);
        }

        function onTimeout() {
          fail(new Error('Timed out connecting through SecureSphere relay.'));
        }

        secureSocket.once('secureConnect', () => {
          secureSocket.setTimeout(0);
          secureSocket.off('timeout', onTimeout);
          secureSocket.off('error', fail);
          resolve({ target, secureSocket });
        });

        secureSocket.once('timeout', onTimeout);
        secureSocket.once('error', fail);
      })
      .catch(reject);
  });
}

async function fetchJsonThroughRelay(config, url, timeoutMs) {
  const startedAt = Date.now();
  const { target, secureSocket } = await connectTlsOverRelay(config, url);
  const effectiveTimeout =
    Number(timeoutMs) || config.connectionTimeoutMs;

  return new Promise((resolve, reject) => {
    let settled = false;
    let bodySize = 0;
    const chunks = [];
    const maxBodyBytes = 64 * 1024;

    function finish(error, result) {
      if (settled) {
        return;
      }

      settled = true;
      clearTimeout(timeout);

      if (error) {
        secureSocket.destroy();
        reject(error);
        return;
      }

      resolve(result);
    }

    const timeout = setTimeout(() => {
      finish(
        new Error(
          'Timed out waiting for Standard Privacy IP verification response.'
        )
      );
    }, effectiveTimeout);

    const requestPath =
      `${target.pathname || '/'}${target.search || ''}`;

    const relayAgent = new https.Agent({
      keepAlive: false
    });

    relayAgent.createConnection = () => secureSocket;

    const request = https.request(
      {
        protocol: 'https:',
        hostname: target.hostname,
        port: Number(target.port) || 443,
        method: 'GET',
        path: requestPath,
        // Force this HTTP request to reuse the TLS socket that was
        // established through the authenticated SecureSphere relay.
        agent: relayAgent,

        headers: {
          Accept: 'application/json',
          Connection: 'close'
        }
      },
      (response) => {
        const statusCode = Number(response.statusCode) || 0;

        if (statusCode < 200 || statusCode >= 300) {
          response.resume();

          finish(
            new Error(`HTTP ${statusCode || 'error'}`)
          );

          return;
        }

        response.on('data', (chunk) => {
          if (settled) {
            return;
          }

          bodySize += chunk.length;

          if (bodySize > maxBodyBytes) {
            request.destroy();

            finish(
              new Error(
                'IP verification response exceeded the allowed size.'
              )
            );

            return;
          }

          chunks.push(chunk);
        });

        response.once('error', (error) => {
          finish(error);
        });

        response.once('end', () => {
          if (settled) {
            return;
          }

          try {
            const payload = JSON.parse(
              Buffer.concat(chunks).toString('utf8')
            );

            finish(null, {
              payload,
              latencyMs: Date.now() - startedAt
            });
          } catch {
            finish(
              new Error(
                'Invalid JSON response from IP verification endpoint.'
              )
            );
          }
        });
      }
    );

    request.once('error', (error) => {
      finish(error);
    });

    request.end();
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

      socket.once('close', () => {
      if (!remote.destroyed) {
        remote.destroy();
      }
    });
  } catch (error) {
    if (!socket.destroyed && socket.writable) {
      writeSocksReply(socket, 0x01);
      socket.end();
    } else {
      socket.destroy();
    }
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
  checkRemoteRelay,
  connectRemoteRelay,
  fetchJsonThroughRelay
};
