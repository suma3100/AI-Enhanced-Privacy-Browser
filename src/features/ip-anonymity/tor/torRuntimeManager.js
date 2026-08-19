const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const { checkTorPort, TOR_HOST } = require('../torService');

const DEFAULT_SOCKS_PORT = 9050;
const RUNTIME_STATES = Object.freeze({
  STOPPED: 'STOPPED',
  STARTING: 'STARTING',
  READY: 'READY',
  FAILED: 'FAILED'
});

function defaultRuntimePaths(appRoot = path.resolve(__dirname, '../../../..')) {
  const executable = process.platform === 'win32' ? 'tor.exe' : 'tor';
  const resourcesPath = process.resourcesPath || '';
  const paths = [
    path.join(appRoot, 'vendor', 'tor', process.platform, executable),
    path.join(appRoot, 'resources', 'tor', executable)
  ];

  if (resourcesPath) {
    paths.push(
      path.join(resourcesPath, 'tor', executable),
      path.join(resourcesPath, 'vendor', 'tor', process.platform, executable)
    );
  }

  return paths;
}

function createTorRuntimeManager({
  appRoot,
  dataDirectory,
  torPath = process.env.SECURESPHERE_TOR_PATH || '',
  socksHost = TOR_HOST,
  socksPort = Number(process.env.SECURESPHERE_TOR_SOCKS_PORT) || DEFAULT_SOCKS_PORT,
  extraArgs = []
} = {}) {
  const candidatePaths = torPath
    ? [torPath]
    : defaultRuntimePaths(appRoot);
  let child = null;
  let lastError = '';
  let state = RUNTIME_STATES.STOPPED;
  let startPromise = null;

  function detectRuntime() {
    const runtimePath = candidatePaths.find((candidate) => {
      try {
        return fs.existsSync(candidate);
      } catch {
        return false;
      }
    });

    return {
      available: Boolean(runtimePath),
      path: runtimePath || '',
      candidates: [...candidatePaths]
    };
  }

  async function waitUntilReady(timeoutMs = 12000) {
    const deadline = Date.now() + timeoutMs;

    while (Date.now() < deadline) {
      const check = await checkTorPort(socksPort, 500);

      if (check.available) {
        return check;
      }

      await new Promise((resolve) => setTimeout(resolve, 300));
    }

    throw new Error('Managed Tor did not expose its SOCKS endpoint in time.');
  }

  async function start() {
    if (child && !child.killed) {
      return getStatus();
    }

    if (startPromise) {
      return startPromise;
    }

    startPromise = startManagedRuntime().finally(() => {
      startPromise = null;
    });

    return startPromise;
  }

  async function startManagedRuntime() {
    state = RUNTIME_STATES.STARTING;
    const runtime = detectRuntime();

    if (!runtime.available) {
      lastError = 'No bundled Tor runtime configured.';
      state = RUNTIME_STATES.FAILED;
      return getStatus();
    }

    const torDataDirectory =
      dataDirectory || path.join(process.cwd(), '.securesphere-tor-data');
    fs.mkdirSync(torDataDirectory, { recursive: true });

    const args = [
      '--SocksPort',
      `${socksHost}:${socksPort}`,
      '--DataDirectory',
      torDataDirectory,
      ...extraArgs
    ];

    child = spawn(runtime.path, args, {
      stdio: ['ignore', 'ignore', 'pipe'],
      windowsHide: true
    });

    child.stderr.on('data', (chunk) => {
      const text = String(chunk).trim();

      if (text) {
        lastError = text.slice(0, 500);
      }
    });

    child.once('exit', (code, signal) => {
      if (code || signal) {
        lastError = `Managed Tor exited (${code || signal}).`;
        state = RUNTIME_STATES.FAILED;
      } else {
        state = RUNTIME_STATES.STOPPED;
      }

      child = null;
    });

    try {
      await waitUntilReady();
      lastError = '';
      state = RUNTIME_STATES.READY;
    } catch (error) {
      lastError = error.message;
      state = RUNTIME_STATES.FAILED;
    }

    return getStatus();
  }

  async function stop() {
    if (!child) {
      state = RUNTIME_STATES.STOPPED;
      return getStatus();
    }

    const processToStop = child;
    child = null;
    state = RUNTIME_STATES.STOPPED;

    await new Promise((resolve) => {
      processToStop.once('exit', resolve);
      processToStop.kill('SIGTERM');
      setTimeout(() => {
        if (!processToStop.killed) {
          processToStop.kill('SIGKILL');
        }
        resolve();
      }, 4000);
    });

    return getStatus();
  }

  async function restart() {
    await stop();
    return start();
  }

  function getStatus() {
    const runtime = detectRuntime();

    return {
      managed: true,
      state,
      runtimeAvailable: runtime.available,
      runtimePath: runtime.path,
      running: Boolean(child && !child.killed),
      starting: Boolean(startPromise),
      socksHost,
      socksPort,
      error: lastError
    };
  }

  return {
    detectRuntime,
    start,
    stop,
    restart,
    getStatus
  };
}

module.exports = {
  createTorRuntimeManager,
  defaultRuntimePaths,
  RUNTIME_STATES
};
