const $ = (selector) => document.querySelector(selector);
const localTimeReady = (
  window.secureSphereLocalTime?.getContext?.() ||
  window.secureSphereLocalTime?.getTimeZone?.() ||
  Promise.resolve('')
)
  .then((context) => {
    if (typeof context === 'string') {
      window.SecureSphereTime.setLocalTimeZone(context);
      return;
    }

    window.SecureSphereTime.setLocalTimeZone(context?.timeZone, context?.offsetMinutes);
  })
  .catch(() => {});

function escapeHtml(value) {
  return String(value || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatDate(value) {
  if (!value) {
    return '-';
  }
  return window.SecureSphereTime.formatLocalDateTime(value, '-');
}

function setStatus(message, error = false) {
  const status = $('#status');
  if (status) {
    status.textContent = message || '';
    status.classList.toggle('error', Boolean(error));
  }
}

function currentHost() {
  return new URL(window.location.href).hostname;
}

function rowActions(actions) {
  return actions.map((action) =>
    `<button type="button" data-action="${escapeHtml(action.action)}" data-id="${escapeHtml(action.id || '')}" data-url="${escapeHtml(action.url || '')}">${escapeHtml(action.label)}</button>`
  ).join(' ');
}

async function renderAccount() {
  const user = await window.secureSphereAccount.getCurrentUser();
  $('#accountState').innerHTML = user
    ? `<span class="pill">${escapeHtml(user.name.slice(0, 1).toUpperCase())}</span> ${escapeHtml(user.name)} - Signed in as ${escapeHtml(user.email)}`
    : 'Not signed in';
}

function wireAccount() {
  $('#createAccountForm')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    const formElement = event.currentTarget;
    const form = new FormData(formElement);
    try {
      await window.secureSphereAccount.createAccount(Object.fromEntries(form));
      formElement.reset();
      setStatus('Account created and signed in.');
      await renderAccount();
    } catch (error) {
      setStatus(error.message, true);
    }
  });

  $('#signInForm')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    const formElement = event.currentTarget;
    const form = new FormData(formElement);
    try {
      await window.secureSphereAccount.signIn(Object.fromEntries(form));
      formElement.reset();
      setStatus('Signed in.');
      await renderAccount();
    } catch (error) {
      setStatus(error.message, true);
    }
  });

  $('#signOutButton')?.addEventListener('click', async () => {
    await window.secureSphereAccount.signOut();
    setStatus('Signed out.');
    await renderAccount();
  });

  renderAccount().catch((error) => setStatus(error.message, true));
}

async function renderHistory(query = '') {
  await localTimeReady;
  const rows = await window.secureSphereHistory.list(query);
  $('#historyRows').innerHTML = rows.map((entry) => `
    <tr>
      <td><strong>${escapeHtml(entry.title)}</strong><br><span class="muted">${escapeHtml(entry.url)}</span></td>
      <td>${escapeHtml(formatDate(entry.visitedAtUtc))}</td>
      <td>${rowActions([
        { label: 'Open', action: 'open', url: entry.url },
        { label: 'Delete', action: 'delete', id: entry.id }
      ])}</td>
    </tr>
  `).join('') || '<tr><td colspan="3" class="muted">No history entries.</td></tr>';
}

function wireHistory() {
  $('#searchInput')?.addEventListener('input', (event) => renderHistory(event.target.value));
  $('#clearHistoryButton')?.addEventListener('click', async () => {
    await window.secureSphereHistory.clear();
    await renderHistory($('#searchInput')?.value || '');
  });
  $('#historyRows')?.addEventListener('click', async (event) => {
    const button = event.target.closest('button');
    if (!button) return;
    if (button.dataset.action === 'open') {
      window.secureSphereHistory.open(button.dataset.url);
    }
    if (button.dataset.action === 'delete') {
      await window.secureSphereHistory.delete(button.dataset.id);
      await renderHistory($('#searchInput')?.value || '');
    }
  });
  renderHistory().catch((error) => setStatus(error.message, true));
}

async function renderDownloads() {
  await localTimeReady;
  const rows = await window.secureSphereDownloads.list();
  $('#downloadRows').innerHTML = rows.map((entry) => {
    const total = entry.totalBytes ? ` / ${entry.totalBytes}` : '';
    return `
      <tr>
        <td><strong>${escapeHtml(entry.filename)}</strong><br><span class="muted">${escapeHtml(entry.sourceUrl)}</span></td>
        <td>${escapeHtml(entry.state)}<br><span class="muted">${entry.receivedBytes}${total} bytes</span></td>
        <td>${escapeHtml(formatDate(entry.startedAtUtc))}</td>
        <td>${rowActions([
          { label: 'Open File', action: 'open-file', id: entry.id },
          { label: 'Show in Folder', action: 'show-folder', id: entry.id }
        ])}</td>
      </tr>`;
  }).join('') || '<tr><td colspan="4" class="muted">No downloads recorded.</td></tr>';
}

function wireDownloads() {
  $('#refreshButton')?.addEventListener('click', renderDownloads);
  $('#clearDownloadsButton')?.addEventListener('click', async () => {
    await window.secureSphereDownloads.clear();
    await renderDownloads();
  });
  $('#downloadRows')?.addEventListener('click', async (event) => {
    const button = event.target.closest('button');
    if (!button) return;
    const api = button.dataset.action === 'open-file'
      ? window.secureSphereDownloads.openFile
      : window.secureSphereDownloads.showInFolder;
    try {
      await api(button.dataset.id);
    } catch (error) {
      setStatus(error.message, true);
    }
  });
  renderDownloads().catch((error) => setStatus(error.message, true));
}

async function renderBookmarks(query = '') {
  await localTimeReady;
  const rows = await window.secureSphereBookmarks.list(query);
  $('#bookmarkRows').innerHTML = rows.map((entry) => `
    <tr>
      <td><input data-edit-title="${escapeHtml(entry.id)}" value="${escapeHtml(entry.title)}"></td>
      <td>${escapeHtml(entry.url)}</td>
      <td><input data-edit-folder="${escapeHtml(entry.id)}" value="${escapeHtml(entry.folder)}" placeholder="Folder"></td>
      <td>${rowActions([
        { label: 'Open', action: 'open', url: entry.url },
        { label: 'Save', action: 'save', id: entry.id },
        { label: 'Delete', action: 'delete', id: entry.id }
      ])}</td>
    </tr>
  `).join('') || '<tr><td colspan="4" class="muted">No bookmarks yet.</td></tr>';
}

function wireBookmarks() {
  $('#searchInput')?.addEventListener('input', (event) => renderBookmarks(event.target.value));
  $('#bookmarkRows')?.addEventListener('click', async (event) => {
    const button = event.target.closest('button');
    if (!button) return;
    if (button.dataset.action === 'open') {
      window.secureSphereBookmarks.open(button.dataset.url);
    }
    if (button.dataset.action === 'delete') {
      await window.secureSphereBookmarks.delete(button.dataset.id);
      await renderBookmarks($('#searchInput')?.value || '');
    }
    if (button.dataset.action === 'save') {
      const id = button.dataset.id;
      await window.secureSphereBookmarks.update({
        id,
        title: document.querySelector(`[data-edit-title="${CSS.escape(id)}"]`)?.value || '',
        folder: document.querySelector(`[data-edit-folder="${CSS.escape(id)}"]`)?.value || ''
      });
      await renderBookmarks($('#searchInput')?.value || '');
    }
  });
  renderBookmarks().catch((error) => setStatus(error.message, true));
}

async function renderPasswords(query = '') {
  await localTimeReady;
  const encryption = await window.secureSpherePasswords.encryptionAvailable();
  $('#vaultStatus').textContent = encryption
    ? 'OS encryption available'
    : 'OS encryption unavailable';

  const rows = await window.secureSpherePasswords.list(query);
  $('#passwordRows').innerHTML = rows.map((entry) => `
    <tr>
      <td>${escapeHtml(entry.origin)}</td>
      <td>${escapeHtml(entry.username)}</td>
      <td>${escapeHtml(formatDate(entry.updatedAtUtc))}</td>
      <td>${rowActions([
        { label: 'Fill', action: 'fill', id: entry.id },
        { label: 'Delete', action: 'delete', id: entry.id }
      ])}</td>
    </tr>
  `).join('') || '<tr><td colspan="4" class="muted">No saved credentials.</td></tr>';
}

function wirePasswords() {
  $('#credentialForm')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    try {
      await window.secureSpherePasswords.save(Object.fromEntries(new FormData(event.currentTarget)));
      event.currentTarget.reset();
      setStatus('Credential saved.');
      await renderPasswords($('#searchInput')?.value || '');
    } catch (error) {
      setStatus(error.message, true);
    }
  });
  $('#searchInput')?.addEventListener('input', (event) => renderPasswords(event.target.value));
  $('#passwordRows')?.addEventListener('click', async (event) => {
    const button = event.target.closest('button');
    if (!button) return;
    if (button.dataset.action === 'fill') {
      window.secureSpherePasswords.requestFill(button.dataset.id);
      setStatus('Fill requested for the last matching normal webpage tab.');
    }
    if (button.dataset.action === 'delete') {
      await window.secureSpherePasswords.delete(button.dataset.id);
      await renderPasswords($('#searchInput')?.value || '');
    }
  });
  renderPasswords().catch((error) => setStatus(error.message, true));
}

function wireClearData() {
  $('#clearDataForm')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    const options = Object.fromEntries(new FormData(event.currentTarget));
    try {
      const result = await window.secureSphereClearData.clear({
        history: Boolean(options.history),
        downloads: Boolean(options.downloads),
        cookies: Boolean(options.cookies),
        cache: Boolean(options.cache),
        passwords: Boolean(options.passwords),
        bookmarks: Boolean(options.bookmarks)
      });
      setStatus(result.message || 'Selected data cleared.');
    } catch (error) {
      setStatus(error.message, true);
    }
  });
}

async function wireSettings() {
  const prefs = await window.secureSphereSettings.get();
  $('#defaultZoomSelect').value = String(prefs.defaultZoomFactor || 1);
  $('#defaultZoomSelect').addEventListener('change', async (event) => {
    await window.secureSphereSettings.setDefaultZoom(Number(event.target.value));
    setStatus('Default zoom saved for new tabs.');
  });
  document.addEventListener('click', (event) => {
    const button = event.target.closest('[data-open-internal]');
    if (button) {
      window.secureSphereSettings.openInternal(button.dataset.openInternal);
    }
  });
}

async function wireHelp() {
  const info = await window.secureSphereAbout.getInfo();
  $('#appVersion').textContent = info.version;
  $('#moduleList').innerHTML = info.modules.map((item) => `<li>${escapeHtml(item)}</li>`).join('');
}

const host = currentHost();
if (host === 'account') wireAccount();
if (host === 'history') wireHistory();
if (host === 'downloads') wireDownloads();
if (host === 'bookmarks') wireBookmarks();
if (host === 'passwords') wirePasswords();
if (host === 'clear-data') wireClearData();
if (host === 'settings') wireSettings().catch((error) => setStatus(error.message, true));
if (host === 'help' || host === 'about') wireHelp().catch((error) => setStatus(error.message, true));
