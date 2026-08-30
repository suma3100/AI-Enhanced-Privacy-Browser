const { contextBridge, ipcRenderer } = require('electron');

window.addEventListener(
  'pointerdown',
  () => {
    ipcRenderer.sendToHost('guest:surface-click');
  },
  {
    capture: true,
    passive: true
  }
);

function host() {
  try {
    return new URL(window.location.href).hostname;
  } catch {
    return '';
  }
}

function expose(name, api, allowedHosts) {
  if (allowedHosts.includes(host())) {
    contextBridge.exposeInMainWorld(name, api);
  }
}

const accountApi = {
  getCurrentUser() {
    return ipcRenderer.invoke('account:get-current-user');
  },
  createAccount(payload) {
    return ipcRenderer.invoke('account:create', payload);
  },
  signIn(payload) {
    return ipcRenderer.invoke('account:sign-in', payload);
  },
  signOut() {
    return ipcRenderer.invoke('account:sign-out');
  },
  updateProfile(payload) {
    return ipcRenderer.invoke('account:update-profile', payload);
  }
};

expose('secureSphereAccount', accountApi, ['account', 'settings']);

expose('secureSphereHistory', {
  list(query) {
    return ipcRenderer.invoke('history:list', { query });
  },
  open(url) {
    ipcRenderer.sendToHost('internal:navigate', { url });
  },
  delete(id) {
    return ipcRenderer.invoke('history:delete', id);
  },
  clear() {
    return ipcRenderer.invoke('history:clear');
  }
}, ['history']);

expose('secureSphereDownloads', {
  list() {
    return ipcRenderer.invoke('downloads:list');
  },
  openFile(id) {
    return ipcRenderer.invoke('downloads:open-file', id);
  },
  showInFolder(id) {
    return ipcRenderer.invoke('downloads:show-in-folder', id);
  },
  clear() {
    return ipcRenderer.invoke('downloads:clear');
  }
}, ['downloads']);

expose('secureSphereBookmarks', {
  list(query) {
    return ipcRenderer.invoke('bookmarks:list', { query });
  },
  add(payload) {
    return ipcRenderer.invoke('bookmarks:add', payload);
  },
  update(payload) {
    return ipcRenderer.invoke('bookmarks:update', payload);
  },
  delete(id) {
    return ipcRenderer.invoke('bookmarks:delete', id);
  },
  open(url) {
    ipcRenderer.sendToHost('internal:navigate', { url });
  }
}, ['bookmarks']);

expose('secureSpherePasswords', {
  encryptionAvailable() {
    return ipcRenderer.invoke('passwords:encryption-available');
  },
  list(query) {
    return ipcRenderer.invoke('passwords:list', { query });
  },
  listForOrigin(origin) {
    return ipcRenderer.invoke('passwords:list-for-origin', origin);
  },
  save(payload) {
    return ipcRenderer.invoke('passwords:save', payload);
  },
  delete(id) {
    return ipcRenderer.invoke('passwords:delete', id);
  },
  requestFill(id) {
    ipcRenderer.sendToHost('passwords:fill-request', { id });
  }
}, ['passwords']);

expose('secureSphereSettings', {
  get() {
    return ipcRenderer.invoke('settings:get-browser-preferences');
  },
  setDefaultZoom(factor) {
    return ipcRenderer.invoke('settings:set-default-zoom', factor);
  },
  openInternal(url) {
    ipcRenderer.sendToHost('internal:navigate', { url });
  }
}, ['settings']);

expose('secureSphereClearData', {
  clear(options) {
    return ipcRenderer.invoke('browser-data:clear', options);
  }
}, ['clear-data']);

expose('secureSphereAbout', {
  getInfo() {
    return ipcRenderer.invoke('browser:get-about-info');
  }
}, ['help', 'about']);

expose('secureSphereLocalTime', {
  getTimeZone() {
    return ipcRenderer.invoke('browser:get-local-time-zone');
  },
  getContext() {
    return ipcRenderer.invoke('browser:get-local-time-context');
  }
}, [
  'account',
  'history',
  'downloads',
  'bookmarks',
  'passwords',
  'clear-data',
  'settings',
  'help',
  'about'
]);
