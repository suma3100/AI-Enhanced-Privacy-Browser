const IP_PRIVACY_MODES = Object.freeze({
  DIRECT: 'direct',
  RELAY: 'relay',
  TOR: 'tor'
});

function isValidMode(mode) {
  return Object.values(IP_PRIVACY_MODES).includes(mode);
}

function createIpPrivacyManager({
  targetSession,
  settingsStore,
  torService,
  relayService = null,
  ipCheckService = null
}) {
  let verificationService = ipCheckService;
  const initialMode = settingsStore.get('torMode')
    ? IP_PRIVACY_MODES.TOR
    : settingsStore.get('ipPrivacyMode') || IP_PRIVACY_MODES.DIRECT;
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

    if (torService) {
      await torService.apply(false);
    } else {
      await applyDirectToSession(targetSession);
    }

    settingsStore.set('torMode', false);
    settingsStore.set('ipPrivacyMode', IP_PRIVACY_MODES.DIRECT);

    status = {
      mode: IP_PRIVACY_MODES.DIRECT,
      active: false,
      backend: 'direct',
      message: 'IP Privacy: Direct connection'
    };

    return { ...status };
  }

  async function setTor() {
    if (!torService) {
      return {
        ...status,
        error: 'Tor service is unavailable.'
      };
    }
    if (relayService) {
      await relayService.apply(false);
    }

    const torStatus = await torService.apply(true);

    if (!torStatus.connected) {
      settingsStore.set('ipPrivacyMode', IP_PRIVACY_MODES.DIRECT);
      settingsStore.set('torMode', false);

      status = {
        mode: IP_PRIVACY_MODES.DIRECT,
        active: false,
        backend: 'direct',
        message: torStatus.message,
        tor: torStatus
      };

      return { ...status };
    }

    settingsStore.set('ipPrivacyMode', IP_PRIVACY_MODES.TOR);
    settingsStore.set('torMode', true);

    status = {
      mode: IP_PRIVACY_MODES.TOR,
      active: true,
      backend: 'tor',
      message: torStatus.message,
      tor: torStatus
    };

    return { ...status };
  }

  async function setRelay() {
    if (!relayService) {
      settingsStore.set('ipPrivacyMode', IP_PRIVACY_MODES.DIRECT);
      settingsStore.set('torMode', false);

      status = {
        mode: IP_PRIVACY_MODES.DIRECT,
        active: false,
        backend: 'direct',
        message: 'IP privacy relay service is unavailable.'
      };

      return {
        ...status,
        relayAvailable: false
      };
    }

    if (torService) {
      await torService.apply(false);
    }

    settingsStore.set('torMode', false);
    const relayStatus = await relayService.apply(true);

    if (!relayStatus.connected) {
      settingsStore.set('ipPrivacyMode', IP_PRIVACY_MODES.DIRECT);

      status = {
        mode: IP_PRIVACY_MODES.DIRECT,
        active: false,
        backend: 'direct',
        message: relayStatus.message,
        relay: relayStatus
      };

      return { ...status };
    }

    settingsStore.set('ipPrivacyMode', IP_PRIVACY_MODES.RELAY);

    status = {
      mode: IP_PRIVACY_MODES.RELAY,
      active: true,
      backend: 'relay',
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

    if (requestedMode === IP_PRIVACY_MODES.TOR) {
      return setTor();
    }

    return setRelay();
  }
  
  async function applyToSession(sessionToUpdate) {
    if (
      status.mode === IP_PRIVACY_MODES.RELAY &&
      status.active &&
      relayService
    ) {
      await relayService.applyToSession(sessionToUpdate);
      return { ...status };
    }

    if (
      status.mode === IP_PRIVACY_MODES.TOR &&
      status.active &&
      torService
    ) {
      await torService.applyToSession(sessionToUpdate);
      return { ...status };
    }

    await applyDirectToSession(sessionToUpdate);

    return { ...status };
  }

  async function checkAvailability() {
    if (status.mode === IP_PRIVACY_MODES.RELAY && relayService) {
      return relayService.checkAvailability();
    }

    if (status.mode === IP_PRIVACY_MODES.TOR && torService) {
      return torService.checkAvailability();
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
    } else if (status.mode === IP_PRIVACY_MODES.TOR && torService) {
      backendVerification = await torService.verifyRouting();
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
      active: Boolean(backendVerification.active),
      mode: status.mode,
      backend: status.backend,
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
      relay: relayService ? relayService.getStatus() : status.relay,
      tor: torService ? torService.getStatus() : status.tor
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
    setRelay,
    setTor
  };
}

module.exports = {
  createIpPrivacyManager,
  IP_PRIVACY_MODES,
  isValidMode
};
