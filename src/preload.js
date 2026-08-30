const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('secureBrowser', {
  normalizeUrl(input) {
    return ipcRenderer.invoke('browser:normalize-url', input);
  },
  getPrivacyState() {
    return ipcRenderer.invoke('privacy:get-state');
  },
  updateSetting(key, value) {
    return ipcRenderer.invoke('privacy:update-setting', key, value);
  },
  addAllowlistHost(host) {
    return ipcRenderer.invoke('privacy:add-allowlist-host', host);
  },
  removeAllowlistHost(host) {
    return ipcRenderer.invoke('privacy:remove-allowlist-host', host);
  },
  pauseSite(url) {
    return ipcRenderer.invoke('privacy:pause-site', url);
  },
  resumeSite(url) {
    return ipcRenderer.invoke('privacy:resume-site', url);
  },
  refreshFilters() {
    return ipcRenderer.invoke('privacy:refresh-filters');
  },
  testTrackerBlocking() {
    return ipcRenderer.invoke('privacy:test-tracker-blocking');
  },
  testTorConnection() {
    return ipcRenderer.invoke('privacy:test-tor');
  },
  getIpPrivacyState() {
    return ipcRenderer.invoke('privacy:get-ip-privacy-state');
  },
  setIpPrivacyMode(mode) {
    return ipcRenderer.invoke('privacy:set-ip-privacy-mode', mode);
  },
  verifyIpPrivacy() {
    return ipcRenderer.invoke('privacy:verify-ip-privacy');
  },
  retryIpPrivacy() {
    return ipcRenderer.invoke('privacy:retry-ip-privacy');
  },
  prepareAnonymousTab() {
    return ipcRenderer.invoke('privacy:prepare-anonymous-tab');
  },
  releaseAnonymousTab() {
    return ipcRenderer.invoke('privacy:release-anonymous-tab');
  },
  ensureAnonymousRouting() {
    return ipcRenderer.invoke('privacy:ensure-anonymous-routing');
  },
  retryTorDetection() {
    return ipcRenderer.invoke('privacy:retry-tor');
  },
  verifyTorRouting() {
    return ipcRenderer.invoke('privacy:verify-tor-routing');
  },
  clearBrowsingData() {
    return ipcRenderer.invoke('privacy:clear-data');
  },
  createNewWindow() {
    return ipcRenderer.invoke('browser:new-window');
  },
  exitApp() {
    return ipcRenderer.invoke('browser:exit');
  },
  recordHistoryVisit(payload) {
    return ipcRenderer.invoke('history:record', payload);
  },
  recordSearchQuery(payload) {
    return ipcRenderer.invoke('omnibox:record-search-query', payload);
  },
  getOmniboxSuggestions(payload) {
    return ipcRenderer.invoke('omnibox:suggestions', payload);
  },
  getLocalTimeZone() {
    return ipcRenderer.invoke('browser:get-local-time-zone');
  },
  getLocalTimeContext() {
    return ipcRenderer.invoke('browser:get-local-time-context');
  },
  addCurrentBookmark(payload) {
    return ipcRenderer.invoke('bookmarks:add-current', payload);
  },
  getBookmarkByUrl(url) {
    return ipcRenderer.invoke('bookmarks:get-by-url', url);
  },
  getDefaultZoom() {
    return ipcRenderer.invoke('settings:get-default-zoom');
  },
  getPasswordFillSecret(payload) {
    return ipcRenderer.invoke('passwords:get-fill-secret', payload);
  },
  checkPhishingUrl(url, context = {}) {
  return ipcRenderer.invoke(
    'phishing:check-url',
    url,
    {
      anonymous: Boolean(context?.anonymous)
    }
  );
},
  openDemoPhishingWarning() {
    return ipcRenderer.invoke('phishing:demo-warning');
  },
  openExternal(url) {
    return ipcRenderer.invoke('browser:open-external', url);
  },
onManagedTabRequested(listener) {
  const wrapped = (event, payload) => listener(payload);

  ipcRenderer.on('browser:open-managed-tab', wrapped);

  return () => {
    ipcRenderer.removeListener(
      'browser:open-managed-tab',
      wrapped
    );
  };
},
  onPrivacyStateChanged(listener) {
    const wrapped = (event, payload) => listener(payload);
    ipcRenderer.on('privacy:state-changed', wrapped);

    return () => {
      ipcRenderer.removeListener('privacy:state-changed', wrapped);
    };
  }
});
