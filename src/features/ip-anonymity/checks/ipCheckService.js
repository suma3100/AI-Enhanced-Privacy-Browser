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

    let bodyTimeout = null;
    const bodyTimeoutPromise = new Promise((resolve, reject) => {
      bodyTimeout = setTimeout(
        () => reject(new Error('response body timeout')),
        timeoutMs
      );
    });

    try {
      return await Promise.race([
        response.json(),
        bodyTimeoutPromise
      ]);
    } finally {
      if (bodyTimeout) {
        clearTimeout(bodyTimeout);
      }
    }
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
  fetchJsonForStatus = null,
  endpoints = DEFAULT_IP_CHECK_ENDPOINTS,
  timeoutMs = 3000
}) {
  async function getPublicIp(status = getStatus()) {
    const startedAt = Date.now();

    if (
      typeof fetchImpl !== 'function' &&
      typeof fetchJsonForStatus !== 'function'
    ) {
      return {
        ok: false,
        ip: '',
        endpoint: '',
        latencyMs: Date.now() - startedAt,
        error: 'No fetch implementation available.'
      };
    }

    const errors = [];

    for (const endpoint of endpoints) {
      try {
        const routedResult = typeof fetchJsonForStatus === 'function'
          ? await fetchJsonForStatus(status, endpoint, timeoutMs)
          : null;
        const payload = routedResult
          ? routedResult.payload
          : await fetchJson(fetchImpl, endpoint, timeoutMs);
        const ip = extractIp(payload);

        if (ip) {
          return {
            ok: true,
            ip,
            endpoint,
            latencyMs: routedResult?.latencyMs || Date.now() - startedAt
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
      latencyMs: Date.now() - startedAt,
      error: errors.join('; ')
    };
  }

  async function verify() {
    const status = getStatus();
    const proxyActive = proxyActiveForStatus(status);

    if (status.mode === 'relay' && !status.active) {
      const message =
        status.message ||
        'Standard Privacy unavailable. Protected navigation is blocked.';

      return {
        ok: false,
        mode: status.mode,
        backend: status.backend,
        active: false,
        verified: false,
        proxyActive: false,
        publicIp: '',
        ipCheckEndpoint: '',
        latencyMs: 0,
        errors: [message],
        message: `${message} Public IP check skipped while fail-closed.`
      };
    }

    const ipResult = await getPublicIp(status);
    const verified = Boolean(ipResult.ok && (status.mode === 'direct' || proxyActive));
    const ok = Boolean(ipResult.ok);

    return {
      ok,
      mode: status.mode,
      backend: status.backend,
      active: Boolean(status.active),
      verified,
      proxyActive,
      publicIp: ipResult.ip,
      ipCheckEndpoint: ipResult.endpoint,
      latencyMs: ipResult.latencyMs,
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
