const fs = require('fs');
const path = require('path');
const { DEFAULT_SETTINGS } = require('../../../config/settings');

function createSettingsStore(userDataPath) {
  const filePath = path.join(userDataPath, 'privacy-browser-settings.json');
  let state = { ...DEFAULT_SETTINGS };

  function load() {
    try {
      if (fs.existsSync(filePath)) {
        const saved = JSON.parse(fs.readFileSync(filePath, 'utf8'));
        state = { ...DEFAULT_SETTINGS, ...saved };
      }
    } catch (error) {
      console.warn('Could not read settings file. Using defaults.', error);
      state = { ...DEFAULT_SETTINGS };
    }
  }

  function save() {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(filePath, JSON.stringify(state, null, 2));
  }

  load();

  return {
    get(key) {
      return state[key];
    },
    getAll() {
      return {
        ...state,
        allowlist: [...state.allowlist],
        disabledSites: [...state.disabledSites]
      };
    },
    set(key, value) {
      state[key] = value;
      save();
      return state[key];
    }
  };
}

module.exports = { createSettingsStore };
