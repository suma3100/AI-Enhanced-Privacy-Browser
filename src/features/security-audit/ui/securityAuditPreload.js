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

const TRUSTED_SECURITY_AUDIT_ORIGIN = 'privabrowse://security-audit';

function isTrustedSecurityAuditPage() {
  try {
    const current = new URL(window.location.href);
    return current.origin === TRUSTED_SECURITY_AUDIT_ORIGIN &&
      (current.pathname === '/' || current.pathname === '/index.html');
  } catch {
    return false;
  }
}

function requireTrustedSecurityAuditPage() {
  if (!isTrustedSecurityAuditPage()) {
    throw new Error('Security Audit APIs are restricted to the internal audit page');
  }
}

contextBridge.exposeInMainWorld('securityAuditPage', {
  listEvents(limit = 100) {
    requireTrustedSecurityAuditPage();
    return ipcRenderer.invoke('security-audit:list', limit);
  },

  verifyEvent(eventId) {
    requireTrustedSecurityAuditPage();
    return ipcRenderer.invoke('security-audit:verify', eventId);
  }
});

contextBridge.exposeInMainWorld('secureSphereLocalTime', {
  getTimeZone() {
    requireTrustedSecurityAuditPage();
    return ipcRenderer.invoke('browser:get-local-time-zone');
  },

  getContext() {
    requireTrustedSecurityAuditPage();
    return ipcRenderer.invoke('browser:get-local-time-context');
  }
});
