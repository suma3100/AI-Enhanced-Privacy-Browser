const path = require('path');
const { ensureFilterLists, refreshFilterLists } = require('./filterListDownloader');
const { parseFilterFiles } = require('./filterParser');
const { createRuleMatcher } = require('./ruleMatcher');
const { createAllowlistChecker } = require('./allowlistChecker');
const { getHostname, getRegistrableDomain, hostMatchesDomain, isThirdParty } = require('../../utils/domainUtils');

const NEVER_BLOCK_RESOURCE_TYPES = new Set(['mainFrame']);
const CAREFUL_RESOURCE_TYPES = new Set(['script', 'xhr', 'media']);

function getInitiatorHost(details, knownPageUrl) {
  return (
    getHostname(details.initiator) ||
    getHostname(details.referrer) ||
    getHostname(knownPageUrl) ||
    ''
  );
}

function createDecisionLogger() {
  function logBlocked(decision) {
    console.log('[tracker-blocked]', {
      url: decision.url,
      pageUrl: decision.pageUrl,
      resourceType: decision.resourceType,
      matchedRule: decision.rule?.text,
      ruleSource: decision.rule?.source,
      thirdParty: decision.thirdParty,
      reason: decision.reason
    });
  }

  function logAllowed(decision) {
    if (decision.allowlistReason) {
      console.log('[tracker-allowed]', {
        url: decision.url,
        pageUrl: decision.pageUrl,
        resourceType: decision.resourceType,
        thirdParty: decision.thirdParty,
        reason: decision.allowlistReason
      });
    }
  }

  return { logAllowed, logBlocked };
}

function createFilterEngine({
  cacheDir,
  projectRoot,
  initialAllowlist = [],
  initialDisabledSites = [],
  enabled = true,
  onBlocked = () => {}
}) {
  let rules = [];
  let matcher = createRuleMatcher([]);
  let isEnabled = enabled;
  let blockedCount = 0;
  let lastBlockedUrl = '';
  let lastUpdatedAt = null;
  const attachedSessions = new WeakSet();
  const pageUrlByWebContents = new Map();
  const logger = createDecisionLogger();
  const allowlistChecker = createAllowlistChecker({
    configPath: path.join(projectRoot, 'config', 'allowlist.json'),
    userAllowlist: initialAllowlist,
    disabledSites: initialDisabledSites
  });

  function rememberMainFrame(details) {
    if (details.resourceType === 'mainFrame' && details.webContentsId) {
      pageUrlByWebContents.set(details.webContentsId, details.url);
    }
  }

  function getPageUrl(details) {
    if (details.resourceType === 'mainFrame') {
      return details.url;
    }

    return pageUrlByWebContents.get(details.webContentsId) || details.initiator || details.referrer || '';
  }

  function evaluate(details) {
    rememberMainFrame(details);

    const pageUrl = getPageUrl(details);
    const requestHost = getHostname(details.url);
    const pageHost = getInitiatorHost(details, pageUrl);
    const thirdParty = isThirdParty(requestHost, pageHost);
    const baseDecision = {
      url: details.url,
      pageUrl,
      requestHost,
      pageHost,
      resourceType: details.resourceType,
      thirdParty
    };

    if (!isEnabled) {
      return { ...baseDecision, block: false, reason: 'tracker blocking disabled' };
    }

    if (NEVER_BLOCK_RESOURCE_TYPES.has(details.resourceType)) {
      return { ...baseDecision, block: false, reason: 'main frame loads are always allowed' };
    }

    if (!requestHost || !pageHost) {
      return { ...baseDecision, block: false, reason: 'missing URL context, fail open' };
    }

    const allowlistDecision = allowlistChecker.isAllowed({ pageHost, requestHost });

    if (allowlistDecision.allowed) {
      return {
        ...baseDecision,
        block: false,
        reason: 'allowlist matched',
        allowlistReason: allowlistDecision.reason
      };
    }

    if (!thirdParty) {
      return { ...baseDecision, block: false, reason: 'first-party request' };
    }

    const rule = matcher.match({
      requestUrl: details.url.toLowerCase(),
      requestHost,
      resourceType: details.resourceType,
      thirdParty
    });

    if (!rule) {
      return { ...baseDecision, block: false, reason: 'no conservative rule match' };
    }

    if (CAREFUL_RESOURCE_TYPES.has(details.resourceType) && !rule.thirdPartyOnly) {
      return { ...baseDecision, block: false, rule, reason: 'low confidence for sensitive resource type' };
    }

    return {
      ...baseDecision,
      block: true,
      rule,
      reason: `known third-party tracker matched ${rule.source}`
    };
  }

  async function loadLists(useRefresh = false) {
    const files = useRefresh ? await refreshFilterLists(cacheDir) : await ensureFilterLists(cacheDir);
    rules = parseFilterFiles(files);
    matcher = createRuleMatcher(rules);
    lastUpdatedAt = new Date().toISOString();
    console.log(`[filters] Loaded ${rules.length} conservative blocking rules`);
  }

  return {
    async initialize() {
      await loadLists(false);
    },
    async refreshLists() {
      await loadLists(true);
    },
    attach(targetSession) {
      if (attachedSessions.has(targetSession)) {
        return;
      }

      attachedSessions.add(targetSession);
      targetSession.webRequest.onBeforeRequest(async (details, callback) => {
        const decision = evaluate(details);

        if (decision.block) {
          blockedCount += 1;
          lastBlockedUrl = details.url;
          logger.logBlocked(decision);
          onBlocked(decision);
          callback({ cancel: true });
          return;
        }

        logger.logAllowed(decision);
        callback({ cancel: false });
      });
    },
    setEnabled(value) {
      isEnabled = Boolean(value);
    },
    addAllowlistHost(host) {
      return allowlistChecker.addUserHost(host);
    },
    removeAllowlistHost(host) {
      return allowlistChecker.removeUserHost(host);
    },
    pauseSite(hostOrUrl) {
      return allowlistChecker.pauseSite(getHostname(hostOrUrl) || hostOrUrl);
    },
    resumeSite(hostOrUrl) {
      return allowlistChecker.resumeSite(getHostname(hostOrUrl) || hostOrUrl);
    },
    resetStats() {
      blockedCount = 0;
      lastBlockedUrl = '';
    },
    getStats() {
      return {
        enabled: isEnabled,
        blockedCount,
        lastBlockedUrl,
        ruleCount: rules.length,
        allowlist: allowlistChecker.getUserAllowlist(),
        disabledSites: allowlistChecker.getPausedSites(),
        allowlistConfigPath: allowlistChecker.getConfigPath(),
        lastUpdatedAt
      };
    },
    debugDecisionForTest({ url, pageUrl, resourceType = 'script' }) {
      return evaluate({
        url,
        resourceType,
        webContentsId: 0,
        initiator: pageUrl,
        referrer: pageUrl
      });
    },
    isSameSiteForTest(a, b) {
      return getRegistrableDomain(a) === getRegistrableDomain(b);
    },
    hostMatchesDomainForTest: hostMatchesDomain
  };
}

module.exports = { createFilterEngine };
