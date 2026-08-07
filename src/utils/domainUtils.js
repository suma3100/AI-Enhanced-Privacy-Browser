const COMMON_SECOND_LEVEL_TLDS = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'com.au',
  'net.au',
  'org.au',
  'co.in',
  'firm.in',
  'net.in',
  'org.in',
  'co.jp',
  'com.br'
]);

function getHostname(value) {
  try {
    return new URL(value).hostname.toLowerCase();
  } catch {
    return '';
  }
}

function normalizeHostname(value) {
  return String(value || '')
    .trim()
    .replace(/^https?:\/\//i, '')
    .replace(/\/.*$/, '')
    .replace(/^\./, '')
    .toLowerCase();
}

function getRegistrableDomain(hostname) {
  const host = normalizeHostname(hostname);
  const parts = host.split('.').filter(Boolean);

  if (parts.length <= 2) {
    return host;
  }

  const lastTwo = parts.slice(-2).join('.');

  if (COMMON_SECOND_LEVEL_TLDS.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }

  return lastTwo;
}

function hostMatchesDomain(hostname, domain) {
  const host = normalizeHostname(hostname);
  const normalizedDomain = normalizeHostname(domain);

  return host === normalizedDomain || host.endsWith(`.${normalizedDomain}`);
}

function isThirdParty(requestHost, pageHost) {
  if (!requestHost || !pageHost) {
    return false;
  }

  return getRegistrableDomain(requestHost) !== getRegistrableDomain(pageHost);
}

module.exports = {
  getHostname,
  getRegistrableDomain,
  hostMatchesDomain,
  isThirdParty,
  normalizeHostname
};
