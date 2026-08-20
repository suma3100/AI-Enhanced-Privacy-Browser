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
const DEFAULT_BOOTSTRAP_TIMEOUT_MS = 600000;

function parseBootstrapProgress(text) {
  const match = String(text || '').match(/Bootstrapped\s+(\d{1,3})%/i);

  if (!match) {
    return null;
  }

  return Math.max(0, Math.min(100, Number(match[1])));
}

function defaultRuntimePaths(appRoot = path.resolve(__dirname, '../../../..')) {
  const executable = process.platform === 'win32' ? 'tor.exe' : 'tor';
  const resourcesPath = process.resourcesPath || '';
 const paths = [
  // Official Tor Expert Bundle layout used during development.
  path.join(
    appRoot,
    'vendor',
    'tor',
    process.platform,
    'tor',
    executable
  ),

  // Legacy/development layout retained for compatibility.
  path.join(
    appRoot,
    'vendor',
    'tor',
    process.platform,
    executable
  ),

  // Packaged SecureSphere resource layouts.
  path.join(appRoot, 'resources', 'tor', 'tor', executable),
  path.join(appRoot, 'resources', 'tor', executable)
];

  if (resourcesPath) {
    paths.push(
  path.join(resourcesPath, 'tor', 'tor', executable),
  path.join(resourcesPath, 'tor', executable),

  path.join(
    resourcesPath,
    'vendor',
    'tor',
    process.platform,
    'tor',
    executable
  ),

  path.join(
    resourcesPath,
    'vendor',
    'tor',
    process.platform,
    executable
  )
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
  bootstrapTimeoutMs = Number(process.env.SECURESPHERE_TOR_BOOTSTRAP_TIMEOUT_MS) ||
    DEFAULT_BOOTSTRAP_TIMEOUT_MS,
  extraArgs = [],
  spawnImpl = spawn,
  checkTorPortImpl = checkTorPort
} = {}) {
  const candidatePaths = torPath
    ? [torPath]
    : defaultRuntimePaths(appRoot);
  let child = null;
  let lastError = '';
  let state = RUNTIME_STATES.STOPPED;
  let startPromise = null;
  let bootstrapProgress = 0;
  let bootstrapMessage = '';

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

  function supportFilesForRuntime(runtimePath) {
    const runtimeDirectory = path.dirname(runtimePath || '');
    const bundleRoot = path.dirname(runtimeDirectory);
    const dataDirectoryPath = path.join(bundleRoot, 'data');
    const defaultsTorrc = path.join(dataDirectoryPath, 'torrc-defaults');
    const geoIpFile = path.join(dataDirectoryPath, 'geoip');
    const geoIpv6File = path.join(dataDirectoryPath, 'geoip6');
    const args = [];

    if (fs.existsSync(defaultsTorrc)) {
      args.push('--defaults-torrc', defaultsTorrc);
    }

    if (fs.existsSync(geoIpFile)) {
      args.push('--GeoIPFile', geoIpFile);
    }

    if (fs.existsSync(geoIpv6File)) {
      args.push('--GeoIPv6File', geoIpv6File);
    }

    return args;
  }

  function handleTorOutput(streamName, chunk, notifyBootstrapComplete = () => {}) {
    const lines = String(chunk)
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);

    for (const line of lines) {
      const progress = parseBootstrapProgress(line);

      if (progress !== null) {
        bootstrapProgress = progress;
        bootstrapMessage = line.slice(0, 500);
        console.log(`[tor-managed] bootstrap ${progress}%`);

        if (progress >= 100) {
          notifyBootstrapComplete();
        }

        continue;
      }

      if (streamName === 'stderr') {
        lastError = line.slice(0, 500);
      }
    }
  }

  async function waitUntilBootstrapped(timeoutMs = bootstrapTimeoutMs) {
    let resolveBootstrap;
    const bootstrapComplete = new Promise((resolve) => {
      resolveBootstrap = resolve;
    });
    let timeout = null;

    const onBootstrapComplete = () => {
      resolveBootstrap();
    };

    const exitPromise = new Promise((resolve, reject) => {
      child.once('exit', (code, signal) => {
        reject(new Error(`Managed Tor exited before bootstrap (${code || signal || 'exit'}).`));
      });
    });

    child.stdout.on('data', (chunk) => {
      handleTorOutput('stdout', chunk, onBootstrapComplete);
    });
    child.stderr.on('data', (chunk) => {
      handleTorOutput('stderr', chunk, onBootstrapComplete);
    });

    try {
      await Promise.race([
        bootstrapComplete,
        exitPromise,
        new Promise((resolve, reject) => {
          timeout = setTimeout(
            () => reject(new Error('Managed Tor bootstrap timed out.')),
            timeoutMs
          );
        })
      ]);
    } finally {
      if (timeout) {
        clearTimeout(timeout);
      }
    }

    const check = await checkTorPortImpl(socksPort, 2000);

    if (!check.available) {
      throw new Error('Managed Tor bootstrapped, but SOCKS endpoint is unavailable.');
    }

    console.log(`[tor-managed] SOCKS ready ${socksHost}:${socksPort}`);
    return check;
  }

  async function start() {
    if (startPromise) {
      return startPromise;
    }

    if (child && !child.killed) {
      return getStatus();
    }

    startPromise = startManagedRuntime().finally(() => {
      startPromise = null;
    });

    return startPromise;
  }

  async function startManagedRuntime() {
    state = RUNTIME_STATES.STARTING;
    bootstrapProgress = 0;
    bootstrapMessage = '';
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
      ...supportFilesForRuntime(runtime.path),
      '--SocksPort',
      `${socksHost}:${socksPort}`,
      '--DataDirectory',
      torDataDirectory,
      ...extraArgs
    ];

    console.log('[tor-managed] process starting');
    child = spawnImpl(runtime.path, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true
    });
    console.log('[tor-managed] process started');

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
      await waitUntilBootstrapped();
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
      bootstrapProgress,
      bootstrapMessage,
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
  RUNTIME_STATES,
  parseBootstrapProgress
};
