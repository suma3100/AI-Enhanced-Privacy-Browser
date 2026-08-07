const { hostMatchesDomain } = require('../../utils/domainUtils');

const RESOURCE_OPTION_MAP = {
  script: 'script',
  image: 'image',
  stylesheet: 'stylesheet',
  xhr: 'xmlhttprequest',
  media: 'media',
  font: 'font',
  subFrame: 'subdocument',
  mainFrame: 'document'
};

function optionApplies(rule, resourceType) {
  if (!rule.resourceTypes.size && !rule.excludedResourceTypes.size) {
    return true;
  }

  const optionName = RESOURCE_OPTION_MAP[resourceType] || resourceType;

  if (rule.excludedResourceTypes.has(optionName)) {
    return false;
  }

  if (!rule.resourceTypes.size) {
    return true;
  }

  return rule.resourceTypes.has(optionName);
}

function createRuleMatcher(rules) {
  const domainRules = rules.filter((rule) => rule.kind === 'domain');
  const pathRules = rules.filter((rule) => rule.kind === 'path');

  function match(context) {
    const { requestHost, requestUrl, resourceType, thirdParty } = context;

    for (const rule of domainRules) {
      if (rule.thirdPartyOnly && !thirdParty) {
        continue;
      }

      if (!optionApplies(rule, resourceType)) {
        continue;
      }

      if (hostMatchesDomain(requestHost, rule.domain)) {
        return rule;
      }
    }

    for (const rule of pathRules) {
      if (rule.thirdPartyOnly && !thirdParty) {
        continue;
      }

      if (!optionApplies(rule, resourceType)) {
        continue;
      }

      if (requestUrl.includes(rule.pattern)) {
        return rule;
      }
    }

    return null;
  }

  return { match };
}

module.exports = {
  createRuleMatcher
};
