const IP_PRIVACY_MODES = Object.freeze({
  DIRECT: 'direct',
  RELAY: 'relay'
});

function isValidMode(mode) {
  return Object.values(IP_PRIVACY_MODES).includes(mode);
}

function createIpPrivacyManager({
  targetSession,
  settingsStore,
  relayService = null,
  ipCheckService = null
}) {
  let verificationService = ipCheckService;
  const initialMode = settingsStore.get('ipPrivacyMode') || IP_PRIVACY_MODES.RELAY;
  let status = {
    mode: isValidMode(initialMode) ? initialMode : IP_PRIVACY_MODES.DIRECT,
    active: false,
    backend: 'direct',
    message: 'IP Privacy: Direct connection'
  };

  async function applyDirectToSession(sessionToUpdate) {
    await sessionToUpdate.setProxy({
      mode: 'direct'
    });

    await sessionToUpdate.forceReloadProxyConfig();

    if (typeof sessionToUpdate.closeAllConnections === 'function') {
      await sessionToUpdate.closeAllConnections();
    }
  }

  async function setDirect() {
    if (relayService) {
      await relayService.apply(false);
    }

    await applyDirectToSession(targetSession);

    settingsStore.set('torMode', false);
    settingsStore.set('ipPrivacyMode', IP_PRIVACY_MODES.DIRECT);

    status = {
      mode: IP_PRIVACY_MODES.DIRECT,
      active: false,
      backend: 'direct',
      failClosed: false,
      message: 'IP Privacy: Direct connection'
    };

    return { ...status };
  }

  async function setRelay() {
    if (!relayService) {
      settingsStore.set('torMode', false);
      settingsStore.set('ipPrivacyMode', IP_PRIVACY_MODES.RELAY);

      status = {
        mode: IP_PRIVACY_MODES.RELAY,
        active: false,
        backend: 'relay',
        failClosed: true,
        message: 'Standard Privacy unavailable. Protected navigation is blocked.'
      };

      return {
        ...status,
        relayAvailable: false
      };
    }

    settingsStore.set('torMode', false);
    const relayStatus = await relayService.apply(true);

    if (!relayStatus.connected) {
      settingsStore.set('ipPrivacyMode', IP_PRIVACY_MODES.RELAY);

      status = {
        mode: IP_PRIVACY_MODES.RELAY,
        active: false,
        backend: 'relay',
        failClosed: true,
        message:
          relayStatus.message ||
          'Standard Privacy unavailable. Protected navigation is blocked.',
        relay: relayStatus
      };

      return { ...status };
    }

    settingsStore.set('ipPrivacyMode', IP_PRIVACY_MODES.RELAY);

    status = {
      mode: IP_PRIVACY_MODES.RELAY,
      active: true,
      backend: 'relay',
      failClosed: false,
      message: relayStatus.message,
      relay: relayStatus
    };

    return { ...status };
  }
  async function applyMode(mode) {
    const requestedMode = String(mode || '').toLowerCase();

    if (!isValidMode(requestedMode)) {
      throw new Error(`Unsupported IP privacy mode: ${mode}`);
    }

    if (requestedMode === IP_PRIVACY_MODES.DIRECT) {
      return setDirect();
    }

    return setRelay();
  }
  
  async function applyToSession(sessionToUpdate) {
    if (
      status.mode === IP_PRIVACY_MODES.RELAY &&
      relayService
    ) {
      await relayService.applyToSession(sessionToUpdate);
      return { ...status };
    }

    await applyDirectToSession(sessionToUpdate);

    return { ...status };
  }

  async function checkAvailability() {
    if (status.mode === IP_PRIVACY_MODES.RELAY && relayService) {
      return relayService.checkAvailability();
    }

    return {
      available: true,
      connected: false,
      message: 'Direct mode does not use an IP privacy backend.'
    };
  }

  async function verifyRouting() {
    let backendVerification;

    if (status.mode === IP_PRIVACY_MODES.RELAY && relayService) {
      backendVerification = await relayService.verifyRouting();
    } else {
      backendVerification = {
        active: false,
        message: 'Direct connection. IP masking is off.'
      };
    }

    const genericVerification = verificationService
      ? await verificationService.verify()
      : null;

    return {
      ok: genericVerification?.ok ?? Boolean(backendVerification.active),
      active: Boolean(backendVerification.active),
      mode: status.mode,
      backend: status.backend,
      verified: genericVerification?.verified ?? Boolean(backendVerification.active),
      proxyActive:
  genericVerification?.proxyActive ??
  Boolean(backendVerification.active),
      publicIp: genericVerification?.publicIp || '',
      ipCheckEndpoint: genericVerification?.ipCheckEndpoint || '',
      latencyMs: genericVerification?.latencyMs || 0,
      errors: genericVerification?.errors || [],
      message: backendVerification.message,
      backendVerification,
      ip: genericVerification
    };
  }

  async function retry() {
    return applyMode(settingsStore.get('ipPrivacyMode') || status.mode);
  }

  function getStatus() {
    return {
      ...status,
      relay: relayService ? relayService.getStatus() : status.relay
    };
  }

  function setIpCheckService(service) {
    verificationService = service;
  }

  return {
    applyMode,
    applyToSession,
    checkAvailability,
    verifyRouting,
    retry,
    setIpCheckService,
    getStatus,
    setDirect,
    setRelay
  };
}

module.exports = {
  createIpPrivacyManager,
  IP_PRIVACY_MODES,
  isValidMode
};
