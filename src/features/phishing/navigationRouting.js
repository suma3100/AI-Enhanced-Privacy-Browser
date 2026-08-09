(function attachPhishingNavigationRouting(global) {
  const DECISIONS = new Set(['allow', 'warn', 'block']);

  function normalizeDecision(value) {
    const decision = String(value || '').toLowerCase().trim();
    return DECISIONS.has(decision) ? decision : 'allow';
  }

  function decidePhishingNavigation(result) {
    const safeResult = result && typeof result === 'object' ? result : {};
    const decision = normalizeDecision(safeResult.finalDecision || safeResult.decision);

    if (decision === 'warn') {
      return {
        action: 'warn',
        decision,
        warningPageUrl: safeResult.warningPageUrl || '',
        reason: 'python_runtime_decision_warn'
      };
    }

    if (decision === 'block') {
      return {
        action: 'block',
        decision,
        warningPageUrl: safeResult.warningPageUrl || '',
        reason: 'python_runtime_decision_block'
      };
    }

    return {
      action: 'allow',
      decision: 'allow',
      loadUrl: safeResult.load_url || safeResult.url || '',
      reason: safeResult.unavailable
        ? 'detector_unavailable_fail_open'
        : 'combined_final_decision_allow'
    };
  }

  const api = {
    decidePhishingNavigation,
    normalizeDecision
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }

  global.phishingNavigationRouting = api;
})(typeof window !== 'undefined' ? window : globalThis);
