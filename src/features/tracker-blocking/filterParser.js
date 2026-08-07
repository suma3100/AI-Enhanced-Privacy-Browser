const fs = require('fs');
const { normalizeHostname } = require('../../utils/domainUtils');

const BUILT_IN_RULES = [
  {
    kind: 'domain',
    domain: 'doubleclick.net',
    source: 'built-in',
    text: '||doubleclick.net^$third-party',
    thirdPartyOnly: true,
    resourceTypes: new Set(),
    excludedResourceTypes: new Set()
  },
  {
    kind: 'domain',
    domain: 'google-analytics.com',
    source: 'built-in',
    text: '||google-analytics.com^$third-party',
    thirdPartyOnly: true,
    resourceTypes: new Set(),
    excludedResourceTypes: new Set()
  },
  {
    kind: 'domain',
    domain: 'googlesyndication.com',
    source: 'built-in',
    text: '||googlesyndication.com^$third-party',
    thirdPartyOnly: true,
    resourceTypes: new Set(),
    excludedResourceTypes: new Set()
  },
  {
    kind: 'domain',
    domain: 'connect.facebook.net',
    source: 'built-in',
    text: '||connect.facebook.net^$third-party',
    thirdPartyOnly: true,
    resourceTypes: new Set(),
    excludedResourceTypes: new Set()
  }
];

const NETWORK_RESOURCE_OPTIONS = new Set([
  'script',
  'image',
  'stylesheet',
  'xmlhttprequest',
  'media',
  'font',
  'subdocument',
  'ping',
  'beacon',
  'websocket'
]);

function parseOptions(optionText) {
  const options = String(optionText || '')
    .split(',')
    .map((option) => option.trim().toLowerCase())
    .filter(Boolean);

  const resourceTypes = new Set();
  const excludedResourceTypes = new Set();
  let thirdPartyOnly = false;
  let firstPartyOnly = false;
  let unsupported = false;

  for (const option of options) {
    if (option === 'third-party') {
      thirdPartyOnly = true;
      continue;
    }

    if (option === '~third-party') {
      firstPartyOnly = true;
      continue;
    }

    const isExcluded = option.startsWith('~');
    const normalized = isExcluded ? option.slice(1) : option;

    if (NETWORK_RESOURCE_OPTIONS.has(normalized)) {
      if (isExcluded) {
        excludedResourceTypes.add(normalized);
      } else {
        resourceTypes.add(normalized);
      }
      continue;
    }

    // Domain-specific allow/block options and cosmetic rules need full ABP support.
    // This prototype ignores them instead of making risky assumptions.
    if (normalized.includes('domain=') || normalized.includes('redirect') || normalized.includes('csp')) {
      unsupported = true;
    }
  }

  return { thirdPartyOnly, firstPartyOnly, resourceTypes, excludedResourceTypes, unsupported };
}

function parseAdblockRule(line, source) {
  const trimmed = line.trim();

  if (
    !trimmed ||
    trimmed.startsWith('!') ||
    trimmed.startsWith('[') ||
    trimmed.startsWith('@@') ||
    trimmed.includes('##') ||
    trimmed.includes('#@#')
  ) {
    return null;
  }

  const [patternPart, optionPart = ''] = trimmed.split('$');
  const options = parseOptions(optionPart);

  if (options.unsupported || options.firstPartyOnly) {
    return null;
  }

  const baseRule = {
    source,
    text: trimmed,
    thirdPartyOnly: true,
    resourceTypes: options.resourceTypes,
    excludedResourceTypes: options.excludedResourceTypes
  };

  if (patternPart.startsWith('||')) {
    const domain = normalizeHostname(patternPart.replace(/^\|\|/, '').replace(/\^.*$/, '').replace(/\/.*$/, ''));

    if (!domain || !domain.includes('.') || domain.includes('*')) {
      return null;
    }

    return {
      ...baseRule,
      kind: 'domain',
      domain,
      thirdPartyOnly: true
    };
  }

  // Keep path matching very conservative. Only obvious ad/tracker URL paths are
  // used, and still only against third-party subresources.
  if (/^\/(ads?|analytics|tracking|trackers?|pixel|beacon)[\W_/.-]/i.test(patternPart)) {
    return {
      ...baseRule,
      kind: 'path',
      pattern: patternPart.replace(/\*/g, '').toLowerCase()
    };
  }

  return null;
}

function walkDisconnectNode(node, rules) {
  if (Array.isArray(node)) {
    for (const item of node) {
      walkDisconnectNode(item, rules);
    }
    return;
  }

  if (!node || typeof node !== 'object') {
    return;
  }

  for (const [key, value] of Object.entries(node)) {
    const domain = normalizeHostname(key);

    if (domain.includes('.') && !domain.includes('*')) {
      rules.push({
        kind: 'domain',
        domain,
        source: 'Disconnect Tracking Protection',
        text: `disconnect:${domain}`,
        thirdPartyOnly: true,
        resourceTypes: new Set(),
        excludedResourceTypes: new Set()
      });
    }

    walkDisconnectNode(value, rules);
  }
}

function parseDisconnectJson(content, rules) {
  try {
    walkDisconnectNode(JSON.parse(content), rules);
  } catch (error) {
    console.warn('[filters] Disconnect JSON parse failed:', error.message);
  }
}

function dedupeRules(rules) {
  const seen = new Set();
  const result = [];

  for (const rule of rules) {
    const key = `${rule.kind}:${rule.domain || rule.pattern}:${rule.text}`;

    if (!seen.has(key)) {
      seen.add(key);
      result.push(rule);
    }
  }

  return result;
}

function parseFilterFiles(files) {
  const rules = [...BUILT_IN_RULES];

  for (const file of files) {
    const content = fs.readFileSync(file.filePath, 'utf8');

    if (file.fileName.endsWith('.json')) {
      parseDisconnectJson(content, rules);
      continue;
    }

    for (const line of content.split(/\r?\n/)) {
      const rule = parseAdblockRule(line, file.name);

      if (rule) {
        rules.push(rule);
      }
    }
  }

  return dedupeRules(rules);
}

module.exports = {
  parseFilterFiles,
  parseAdblockRule
};
