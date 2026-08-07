const fs = require('fs');
const path = require('path');
const { getRegistrableDomain, hostMatchesDomain, normalizeHostname } = require('../../utils/domainUtils');

function readAllowlistConfig(configPath) {
  try {
    return JSON.parse(fs.readFileSync(configPath, 'utf8'));
  } catch (error) {
    console.warn('[allowlist] Could not read allowlist config:', error.message);
    return { globalAllowlist: [], siteDependencies: {} };
  }
}

function createAllowlistChecker({ configPath, userAllowlist = [], disabledSites = [] }) {
  const config = readAllowlistConfig(configPath);
  let userHosts = new Set(userAllowlist.map(normalizeHostname).filter(Boolean));
  let pausedHosts = new Set(disabledSites.map(normalizeHostname).filter(Boolean));

  function isGloballyAllowed(hostname) {
    const host = normalizeHostname(hostname);
    const configured = config.globalAllowlist || [];
    return [...userHosts, ...configured].some((entry) => hostMatchesDomain(host, entry));
  }

  function isPausedForSite(pageHost) {
    const siteDomain = getRegistrableDomain(pageHost);
    return [...pausedHosts].some((entry) => hostMatchesDomain(siteDomain, entry) || hostMatchesDomain(pageHost, entry));
  }

  function isSiteDependencyAllowed(pageHost, requestHost) {
    const siteDomain = getRegistrableDomain(pageHost);
    const dependencyMap = config.siteDependencies || {};
    const dependencies = dependencyMap[siteDomain] || dependencyMap[pageHost] || [];

    return dependencies.some((entry) => hostMatchesDomain(requestHost, entry));
  }

  return {
    isAllowed({ pageHost, requestHost }) {
      if (!requestHost) {
        return { allowed: true, reason: 'missing request host' };
      }

      if (isGloballyAllowed(requestHost)) {
        return { allowed: true, reason: 'global allowlist' };
      }

      if (pageHost && isPausedForSite(pageHost)) {
        return { allowed: true, reason: 'blocker paused for this site' };
      }

      if (pageHost && isSiteDependencyAllowed(pageHost, requestHost)) {
        return { allowed: true, reason: 'site dependency allowlist' };
      }

      return { allowed: false, reason: '' };
    },
    addUserHost(host) {
      const normalized = normalizeHostname(host);

      if (normalized) {
        userHosts.add(normalized);
      }

      return [...userHosts];
    },
    removeUserHost(host) {
      userHosts.delete(normalizeHostname(host));
      return [...userHosts];
    },
    pauseSite(host) {
      const domain = getRegistrableDomain(host);

      if (domain) {
        pausedHosts.add(domain);
      }

      return [...pausedHosts];
    },
    resumeSite(host) {
      const domain = getRegistrableDomain(host);
      pausedHosts.delete(domain);
      pausedHosts.delete(normalizeHostname(host));
      return [...pausedHosts];
    },
    getUserAllowlist() {
      return [...userHosts];
    },
    getPausedSites() {
      return [...pausedHosts];
    },
    getConfigPath() {
      return path.resolve(configPath);
    }
  };
}

module.exports = {
  createAllowlistChecker
};
