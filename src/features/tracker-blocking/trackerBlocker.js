// Friendly module name for the academic project structure.
// The implementation lives in filterEngine.js because it combines downloaded
// filter-list parsing with Electron's session.webRequest blocking hook.
const { createFilterEngine } = require('./filterEngine');

module.exports = {
  createTrackerBlocker: createFilterEngine,
  createFilterEngine
};
