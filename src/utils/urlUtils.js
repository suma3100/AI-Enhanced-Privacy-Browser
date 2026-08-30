const { getHostname } = require('./domainUtils');

const SAFE_PROTOCOLS = new Set(['http:', 'https:']);
const INTERNAL_PROTOCOLS = new Set(['privabrowse:']);
const INTERNAL_HOSTS = new Set([
  'welcome',
  'anonymous-status',
  'anonymous-retry',
  'anonymous-close',
  'phishing-warning',
  'demo-phishing-warning',
  'fingerprint-test',
  'security-audit',
  'settings',
  'account',
  'history',
  'downloads',
  'bookmarks',
  'passwords',
  'clear-data',
  'help',
  'about'
]);
function isSafeHttpUrl(value) {
  try {
    const parsed = new URL(value);
    return SAFE_PROTOCOLS.has(parsed.protocol);
  } catch {
    return false;
  }
}

function isInternalUrl(value) {
  try {
    const parsed = new URL(value);
    return INTERNAL_PROTOCOLS.has(parsed.protocol) && INTERNAL_HOSTS.has(parsed.hostname);
  } catch {
    return false;
  }
}

function normalizeAddressInput(input) {
  const value = String(input || '').trim();

  if (!value) {
    return 'privabrowse://welcome/';
  }

  if (/^privabrowse:\/\/welcome\/?$/i.test(value)) {
    return 'privabrowse://welcome/';
  }

  if (/^privabrowse:\/\/demo-phishing-warning\/?$/i.test(value)) {
    return 'privabrowse://demo-phishing-warning/';
  }

  if (/^privabrowse:\/\/anonymous-status\/?$/i.test(value)) {
    return 'privabrowse://anonymous-status/';
  }

  if (/^privabrowse:\/\/fingerprint-test\/?$/i.test(value)) {
    return 'privabrowse://fingerprint-test/';
  }

  if (isInternalUrl(value)) {
    return value;
  }

  if (/^https?:\/\//i.test(value)) {
    return isSafeHttpUrl(value) ? value : 'https://example.com';
  }

  if (value.includes(' ') || !value.includes('.') || /^[?#!]/.test(value)) {
    return `https://duckduckgo.com/?q=${encodeURIComponent(value)}`;
  }

  return `https://${value}`;
}

module.exports = {
  getHostname,
  isInternalUrl,
  isSafeHttpUrl,
  normalizeAddressInput
};
