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
  relayService = null
}) {
  let status = {
    mode: settingsStore.get('ipPrivacyMode') || IP_PRIVACY_MODES.DIRECT,
    active: false,
    backend: 'direct',
    message: 'IP Privacy: Direct connection'
  };

  async function setDirect() {
  if (relayService) {
    await relayService.apply(false);
  }

  if (torService) {
    await torService.apply(false);
  } else {
    await targetSession.setProxy({
      mode: 'direct'
    });

    await targetSession.forceReloadProxyConfig();

    if (
      typeof targetSession.closeAllConnections === 'function'
    ) {
      await targetSession.closeAllConnections();
    }
  }

  settingsStore.set(
    'ipPrivacyMode',
    IP_PRIVACY_MODES.DIRECT
  );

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
    settingsStore.set(
      'ipPrivacyMode',
      IP_PRIVACY_MODES.DIRECT
    );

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

  // Make sure Tor is disabled before enabling relay mode.
  if (torService) {
    await torService.apply(false);
  }

  const relayStatus = await relayService.apply(true);

  if (!relayStatus.connected) {
    settingsStore.set(
      'ipPrivacyMode',
      IP_PRIVACY_MODES.DIRECT
    );

    status = {
      mode: IP_PRIVACY_MODES.DIRECT,
      active: false,
      backend: 'direct',
      message: relayStatus.message,
      relay: relayStatus
    };

    return { ...status };
  }

  settingsStore.set(
    'ipPrivacyMode',
    IP_PRIVACY_MODES.RELAY
  );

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

  function getStatus() {
    return { ...status };
  }

  return {
    applyMode,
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