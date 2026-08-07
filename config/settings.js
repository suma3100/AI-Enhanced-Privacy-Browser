const DEFAULT_SETTINGS = {
  trackerBlocking: true,
  torMode: false,
  fingerprintProtection: true,
  phishingProtection: true,
  startupPage: 'https://example.com',
  searchEngine: 'duckduckgo',
  lastWorkingTorPort: null,
  allowlist: [],
  disabledSites: []
};

const SEARCH_ENGINES = {
  duckduckgo: 'https://duckduckgo.com/?q=',
  brave: 'https://search.brave.com/search?q=',
  startpage: 'https://www.startpage.com/sp/search?query='
};

module.exports = {
  DEFAULT_SETTINGS,
  SEARCH_ENGINES
};
