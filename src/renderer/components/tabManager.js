(function attachTabManager(global) {
  function createTabManager() {
    const tabs = new Map();
    let activeTabId = null;
    let nextTabId = 1;

    return {
      create(metadata) {
        const id = nextTabId;
        nextTabId += 1;
        tabs.set(id, { id, ...metadata });
        activeTabId = id;
        return tabs.get(id);
      },
      close(id) {
        const tab = tabs.get(id);

        if (!tab || tabs.size === 1) {
          return null;
        }

        tabs.delete(id);

        if (activeTabId === id) {
          activeTabId = tabs.keys().next().value;
        }

        return tab;
      },
      activate(id) {
        if (tabs.has(id)) {
          activeTabId = id;
        }

        return tabs.get(activeTabId) || null;
      },
      update(id, patch) {
        const tab = tabs.get(id);

        if (!tab) {
          return null;
        }

        Object.assign(tab, patch);
        return tab;
      },
      active() {
        return tabs.get(activeTabId) || null;
      },
      list() {
        return [...tabs.values()];
      },
      get activeId() {
        return activeTabId;
      },
      get size() {
        return tabs.size;
      }
    };
  }

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = { createTabManager };
  }

  global.createTabManager = createTabManager;
})(typeof window !== 'undefined' ? window : globalThis);
