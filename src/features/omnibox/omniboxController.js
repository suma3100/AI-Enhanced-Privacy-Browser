(function attachOmniboxController(global) {
  function iconForType(type) {
    if (type === 'search') return 'search';
    if (type === 'bookmark') return 'star';
    return 'history';
  }

  function createOmniboxController({
    input,
    panel,
    fetchSuggestions,
    navigate,
    canOpen = () => true
  }) {
    let suggestions = [];
    let selectedIndex = -1;
    let debounceTimer = null;
    let refreshToken = 0;

    function close() {
      clearTimeout(debounceTimer);
      debounceTimer = null;
      refreshToken += 1;
      panel.hidden = true;
      panel.innerHTML = '';
      suggestions = [];
      selectedIndex = -1;
      input.removeAttribute('aria-activedescendant');
    }

    function render() {
      panel.innerHTML = '';
      if (!suggestions.length || !canOpen()) {
        close();
        return;
      }

      suggestions.forEach((item, index) => {
        const button = document.createElement('button');
        button.type = 'button';
        button.id = `omnibox-suggestion-${index}`;
        button.className = [
          'omnibox-suggestion',
          index === selectedIndex ? 'active' : ''
        ].filter(Boolean).join(' ');
        button.setAttribute('role', 'option');
        button.setAttribute('aria-selected', index === selectedIndex ? 'true' : 'false');
        button.dataset.index = String(index);

        const icon = document.createElement('span');
        icon.className = 'suggestion-icon';
        icon.textContent = iconForType(item.type);

        const text = document.createElement('span');
        text.className = 'suggestion-text';

        const title = document.createElement('strong');
        title.textContent = item.title || item.value;

        const detail = document.createElement('small');
        detail.textContent = item.detail || item.value;

        text.append(title, detail);
        button.append(icon, text);
        panel.appendChild(button);
      });

      panel.hidden = false;
      if (selectedIndex >= 0) {
        input.setAttribute('aria-activedescendant', `omnibox-suggestion-${selectedIndex}`);
      } else {
        input.removeAttribute('aria-activedescendant');
      }
    }

    async function refresh() {
      if (!canOpen()) {
        close();
        return;
      }

      const token = refreshToken + 1;
      refreshToken = token;
      const nextSuggestions = await fetchSuggestions(input.value);
      if (token !== refreshToken || document.activeElement !== input) {
        return;
      }

      suggestions = Array.isArray(nextSuggestions) ? nextSuggestions : [];
      selectedIndex = -1;
      render();
    }

    function scheduleRefresh() {
      clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => {
        refresh().catch(close);
      }, 90);
    }

    function choose(index = selectedIndex) {
      const item = suggestions[index];
      if (!item) {
        return false;
      }

      close();
      navigate(item.value, item);
      return true;
    }

    input.setAttribute('aria-autocomplete', 'list');
    input.setAttribute('aria-controls', panel.id);

    input.addEventListener('focus', scheduleRefresh);
    input.addEventListener('input', () => {
      refresh().catch(close);
    });
    input.addEventListener('keydown', (event) => {
      if (panel.hidden && ['ArrowDown', 'ArrowUp'].includes(event.key)) {
        scheduleRefresh();
        return;
      }

      if (event.key === 'ArrowDown' && suggestions.length) {
        event.preventDefault();
        selectedIndex = (selectedIndex + 1) % suggestions.length;
        render();
        return;
      }

      if (event.key === 'ArrowUp' && suggestions.length) {
        event.preventDefault();
        selectedIndex = selectedIndex <= 0 ? suggestions.length - 1 : selectedIndex - 1;
        render();
        return;
      }

      if (event.key === 'Enter' && !panel.hidden && selectedIndex >= 0) {
        event.preventDefault();
        choose();
        return;
      }

      if (event.key === 'Escape' && !panel.hidden) {
        event.preventDefault();
        close();
      }
    });

    panel.addEventListener('mousedown', (event) => {
      event.preventDefault();
    });

    panel.addEventListener('click', (event) => {
      const button = event.target.closest('[data-index]');
      if (button) {
        choose(Number(button.dataset.index));
      }
    });

    document.addEventListener('click', (event) => {
      if (event.target !== input && !panel.contains(event.target)) {
        close();
      }
    });

    return {
      close,
      refresh,
      choose
    };
  }

  global.createOmniboxController = createOmniboxController;
})(window);
