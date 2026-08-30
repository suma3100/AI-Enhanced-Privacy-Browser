const refreshAuditButton = document.querySelector('#refreshAuditButton');
const blockchainAuditStatus = document.querySelector('#blockchainAuditStatus');
const storedEventCount = document.querySelector('#storedEventCount');
const anchoredEventCount = document.querySelector('#anchoredEventCount');
const integrityStatus = document.querySelector('#integrityStatus');
const auditLoadState = document.querySelector('#auditLoadState');
const auditEventRows = document.querySelector('#auditEventRows');
const auditEmptyState = document.querySelector('#auditEmptyState');
const eventDetailsPanel = document.querySelector('#eventDetailsPanel');
const detailTitle = document.querySelector('#detailTitle');
const eventDetailsList = document.querySelector('#eventDetailsList');
const verifyIntegrityButton = document.querySelector('#verifyIntegrityButton');
const verificationResult = document.querySelector('#verificationResult');

let auditEvents = [];
let selectedEventId = '';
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

function readableEventType(eventType) {
  return String(eventType || '')
    .toLowerCase()
    .split('_')
    .filter(Boolean)
    .map((part) => `${part.charAt(0).toUpperCase()}${part.slice(1)}`)
    .join(' ') || 'Security Event';
}

function readableAnchorStatus(value) {
  const status = String(value || '').toLowerCase();
  if (status === 'anchored') return 'Anchored';
  if (status === 'pending' || status === 'not_anchored') return 'Pending';
  if (status === 'failed') return 'Failed';
  return 'Unknown';
}

function anchorClass(value) {
  const status = String(value || '').toLowerCase();
  if (status === 'failed') return 'failed';
  if (status === 'pending' || status === 'not_anchored') return 'pending';
  return '';
}

function shortHash(value) {
  const text = String(value || '');
  return text.length > 18 ? `${text.slice(0, 10)}...${text.slice(-8)}` : (text || '-');
}

function formatTimestamp(value) {
  return window.SecureSphereTime.formatLocalDateTime(value, 'Unknown');
}

function eventDetailText(event) {
  const values = [
    event.severity ? `Severity: ${String(event.severity).toLowerCase()}` : '',
    event.sourceModule ? `Source: ${event.sourceModule}` : ''
  ].filter(Boolean);

  return values.join(' | ') || 'Recorded security event';
}

function verificationView(status) {
  switch (status) {
    case 'VERIFIED':
      return {
        title: 'Record integrity verified',
        message: 'Current database record matches the blockchain proof.',
        tone: 'verified'
      };
    case 'TAMPERED':
      return {
        title: 'Tampering detected',
        message: 'Current SQLite security evidence does not match the blockchain proof.',
        tone: 'tampered'
      };
    case 'NOT_ANCHORED':
      return {
        title: 'Not yet anchored',
        message: 'This security event exists locally but has not yet been anchored.',
        tone: 'pending'
      };
    case 'ANCHOR_NOT_FOUND':
      return {
        title: 'Blockchain proof not found',
        message: 'Local metadata indicates an expected anchor, but no blockchain proof was found.',
        tone: 'warning'
      };
    case 'CHAIN_UNAVAILABLE':
      return {
        title: 'Blockchain unavailable',
        message: 'The local record is available, but blockchain verification is currently unavailable.',
        tone: 'pending'
      };
    case 'DATABASE_RECORD_NOT_FOUND':
      return {
        title: 'Audit record not found',
        message: 'SecureSphere could not find the selected audit record.',
        tone: 'warning'
      };
    case 'UNSUPPORTED_SCHEMA':
      return {
        title: 'Unsupported audit schema',
        message: 'This audit record uses a schema version this verifier does not support.',
        tone: 'warning'
      };
    default:
      return {
        title: 'Unable to verify integrity',
        message: 'SecureSphere could not complete integrity verification.',
        tone: 'warning'
      };
  }
}

function appendDetail(label, value) {
  if (value === null || value === undefined || value === '') {
    return;
  }

  const row = document.createElement('div');
  const term = document.createElement('dt');
  const detail = document.createElement('dd');
  term.textContent = label;
  detail.textContent = String(value);
  row.append(term, detail);
  eventDetailsList.appendChild(row);
}

function updateStatusCards() {
  const anchored = auditEvents.filter((event) =>
    String(event.anchorStatus || '').toLowerCase() === 'anchored'
  ).length;
  const pending = auditEvents.some((event) =>
    ['pending', 'not_anchored'].includes(String(event.anchorStatus || '').toLowerCase())
  );
  const failed = auditEvents.some((event) =>
    String(event.anchorStatus || '').toLowerCase() === 'failed'
  );

  storedEventCount.textContent = String(auditEvents.length);
  anchoredEventCount.textContent = String(anchored);
  blockchainAuditStatus.textContent = 'Active';
  integrityStatus.textContent = failed
    ? 'Needs Review'
    : pending
      ? 'Pending Anchors'
      : 'Available';
}

function renderLoadingStatus() {
  blockchainAuditStatus.textContent = 'Checking...';
  storedEventCount.textContent = '-';
  anchoredEventCount.textContent = '-';
  integrityStatus.textContent = 'Checking...';
}

function renderLoadFailureStatus() {
  blockchainAuditStatus.textContent = 'Unknown';
  storedEventCount.textContent = '-';
  anchoredEventCount.textContent = '-';
  integrityStatus.textContent = 'Unknown';
}

function renderRows() {
  auditEventRows.innerHTML = '';
  auditEmptyState.hidden = auditEvents.length > 0;

  for (const event of auditEvents) {
    const row = document.createElement('tr');
    row.className = [
      'event-row',
      event.eventId === selectedEventId ? 'active' : ''
    ].filter(Boolean).join(' ');

    const type = document.createElement('td');
    type.textContent = readableEventType(event.eventType);

    const detail = document.createElement('td');
    detail.className = 'event-detail';
    detail.textContent = eventDetailText(event);

    const timestamp = document.createElement('td');
    timestamp.textContent = formatTimestamp(event.occurredAtUtc);

    const blockchain = document.createElement('td');
    const pill = document.createElement('span');
    pill.className = ['anchor-pill', anchorClass(event.anchorStatus)].filter(Boolean).join(' ');
    pill.textContent = readableAnchorStatus(event.anchorStatus);
    blockchain.appendChild(pill);

    row.append(type, detail, timestamp, blockchain);
    row.addEventListener('click', () => selectEvent(event.eventId));
    auditEventRows.appendChild(row);
  }
}

function renderSelectedEvent() {
  const event = auditEvents.find((item) => item.eventId === selectedEventId);
  verificationResult.innerHTML = '';
  verificationResult.className = 'verification-result';

  if (!event) {
    eventDetailsPanel.hidden = true;
    return;
  }

  eventDetailsPanel.hidden = false;
  detailTitle.textContent = readableEventType(event.eventType);
  eventDetailsList.innerHTML = '';

  appendDetail('Event ID', event.eventId);
  appendDetail('Event Type', readableEventType(event.eventType));
  appendDetail('Timestamp', formatTimestamp(event.occurredAtUtc));
  appendDetail('Event Status', event.severity);
  appendDetail('Source Module', event.sourceModule);
  appendDetail('Schema Version', event.schemaVersion);
  appendDetail('Blockchain Status', readableAnchorStatus(event.anchorStatus));
  appendDetail('Transaction', event.transactionHash);
  appendDetail('Block', event.blockNumber);
  appendDetail('Chain ID', event.chainId);
  appendDetail('Anchored At', event.anchoredAtUtc ? formatTimestamp(event.anchoredAtUtc) : '');
}

function selectEvent(eventId) {
  selectedEventId = eventId;
  renderRows();
  renderSelectedEvent();
}

function renderVerificationResult(result) {
  const view = verificationView(result?.status);
  verificationResult.className = `verification-result ${view.tone}`;
  verificationResult.innerHTML = '';

  const title = document.createElement('strong');
  title.textContent = view.title;

  const message = document.createElement('p');
  message.textContent = view.message;

  verificationResult.append(title, message);

  const rows = [
    ['Current Database Hash', result?.currentDatabaseHash],
    ['Blockchain Hash', result?.blockchainHash],
    ['Event Key', result?.eventKey],
    ['Transaction', result?.transactionHash],
    ['Block', result?.blockNumber ? String(result.blockNumber) : ''],
    ['Chain ID', result?.chainId],
    ['Contract', result?.contractAddress],
    ['Proof Sequence', result?.proofSequence ? String(result.proofSequence) : '']
  ].filter((row) => row[1]);

  for (const [label, value] of rows) {
    const row = document.createElement('div');
    row.className = 'hash-row';
    const name = document.createElement('span');
    const code = document.createElement('code');
    name.textContent = label;
    code.textContent = String(value);
    code.title = String(value);
    if (label.includes('Hash') || label === 'Event Key' || label === 'Transaction') {
      code.textContent = shortHash(value);
    }
    row.append(name, code);
    verificationResult.appendChild(row);
  }
}

async function refreshAudit() {
  await localTimeReady;
  refreshAuditButton.disabled = true;
  refreshAuditButton.textContent = 'Loading...';
  auditLoadState.textContent = 'Loading security audit...';
  auditEmptyState.hidden = true;
  renderLoadingStatus();

  try {
    if (!window.securityAuditPage?.listEvents) {
      throw new Error('Security Audit preload is not available');
    }

    auditEvents = await window.securityAuditPage.listEvents(100);
    if (
      selectedEventId &&
      !auditEvents.some((event) => event.eventId === selectedEventId)
    ) {
      selectedEventId = '';
    }
    if (!selectedEventId && auditEvents.length > 0) {
      selectedEventId = auditEvents[0].eventId;
    }

    updateStatusCards();
    renderRows();
    renderSelectedEvent();
    auditLoadState.textContent = auditEvents.length > 0
      ? 'Showing latest security audit records.'
      : '';
  } catch (error) {
    console.error('[security-audit] Unable to load Security Audit:', error);
    auditEvents = [];
    selectedEventId = '';
    renderLoadFailureStatus();
    auditEventRows.innerHTML = '';
    renderSelectedEvent();
    auditEmptyState.hidden = true;
    auditLoadState.textContent = 'Unable to load Security Audit.';
  } finally {
    refreshAuditButton.disabled = false;
    refreshAuditButton.textContent = 'Refresh Audit';
  }
}

async function verifySelectedEvent() {
  if (!selectedEventId) {
    return;
  }

  verifyIntegrityButton.disabled = true;
  verifyIntegrityButton.textContent = 'Verifying...';

  try {
    const result = await window.securityAuditPage.verifyEvent(selectedEventId);
    renderVerificationResult(result);
  } catch (error) {
    console.error('[security-audit] Verification failed:', error);
    renderVerificationResult({ status: 'VERIFICATION_ERROR' });
  } finally {
    verifyIntegrityButton.disabled = false;
    verifyIntegrityButton.textContent = 'Verify Integrity';
  }
}

refreshAuditButton.addEventListener('click', refreshAudit);
verifyIntegrityButton.addEventListener('click', verifySelectedEvent);

window.addEventListener('DOMContentLoaded', () => {
  refreshAudit();
});
