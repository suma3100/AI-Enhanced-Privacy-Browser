const DEFAULT_IP_CHECK_ENDPOINTS = Object.freeze([
  'https://api.ipify.org?format=json',
  'https://ifconfig.me/all.json'
]);

async function fetchJson(fetchImpl, url, timeoutMs) {
  const controller =
    typeof AbortController !== 'undefined'
      ? new AbortController()
      : null;
  const timeout = controller
    ? setTimeout(() => controller.abort(), timeoutMs)
    : null;

  try {
    const response = await fetchImpl(url, {
      signal: controller?.signal
    });

    if (!response || !response.ok) {
      throw new Error(`HTTP ${response?.status || 'error'}`);
    }

    return await Promise.race([
      response.json(),
      new Promise((resolve, reject) => {
        setTimeout(
          () => reject(new Error('response body timeout')),
          timeoutMs
        );
      })
    ]);
  } finally {
    if (timeout) {
      clearTimeout(timeout);
    }
  }
}

function extractIp(payload) {
  if (!payload || typeof payload !== 'object') {
    return '';
  }

  return (
    payload.ip ||
    payload.ip_addr ||
    payload.remote_addr ||
    ''
  );
}

function proxyActiveForStatus(status) {
  if (!status || status.mode === 'direct') {
    return false;
  }

  if (status.backend === 'tor') {
    return Boolean(status.tor?.connected || status.active);
  }

  if (status.backend === 'relay') {
    return Boolean(status.relay?.connected || status.active);
  }

  return Boolean(status.active);
}

function createIpCheckService({
  getStatus,
  fetchImpl = globalThis.fetch,
  endpoints = DEFAULT_IP_CHECK_ENDPOINTS,
  timeoutMs = 3000
}) {
  async function getPublicIp() {
    if (typeof fetchImpl !== 'function') {
      return {
        ok: false,
        ip: '',
        endpoint: '',
        error: 'No fetch implementation available.'
      };
    }

    const errors = [];

    for (const endpoint of endpoints) {
      try {
        const payload = await fetchJson(fetchImpl, endpoint, timeoutMs);
        const ip = extractIp(payload);

        if (ip) {
          return {
            ok: true,
            ip,
            endpoint
          };
        }

        errors.push(`${endpoint}: missing IP field`);
      } catch (error) {
        errors.push(`${endpoint}: ${error.message}`);
      }
    }

    return {
      ok: false,
      ip: '',
      endpoint: '',
      error: errors.join('; ')
    };
  }

  async function verify() {
    const status = getStatus();
    const ipResult = await getPublicIp();
    const proxyActive = proxyActiveForStatus(status);

    return {
      mode: status.mode,
      backend: status.backend,
      active: Boolean(status.active),
      proxyActive,
      publicIp: ipResult.ip,
      ipCheckEndpoint: ipResult.endpoint,
      errors: ipResult.ok ? [] : [ipResult.error],
      message: ipResult.ok
        ? `${status.message}. Public IP check completed.`
        : `${status.message}. Public IP check unavailable.`
    };
  }

  return {
    verify,
    getPublicIp
  };
}

module.exports = {
  createIpCheckService,
  DEFAULT_IP_CHECK_ENDPOINTS
};
