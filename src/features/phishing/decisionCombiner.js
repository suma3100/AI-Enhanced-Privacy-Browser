const DECISIONS = new Set(['allow', 'warn', 'block']);
const VERDICTS = new Set(['safe', 'unsafe', 'uncertain', 'skipped']);
const BORDERLINE_BLOCK_MARGIN = 0.02;
const DEFAULT_CAUTION_REASON = 'Multiple URL and destination signals require additional caution.';

function normalizeDecision(value) {
  const decision = String(value || '').toLowerCase().trim();
  return DECISIONS.has(decision) ? decision : 'allow';
}

function normalizeVerdict(value) {
  const verdict = String(value || '').toLowerCase().trim();
  return VERDICTS.has(verdict) ? verdict : 'uncertain';
}

function uniqueReasons(...groups) {
  const seen = new Set();
  const reasons = [];

  for (const group of groups) {
    const items = Array.isArray(group) ? group : [group];
    for (const item of items) {
      const reason = String(item || '').trim();
      if (reason && !seen.has(reason)) {
        reasons.push(reason);
        seen.add(reason);
        if (reasons.length === 3) {
          return reasons;
        }
      }
    }
  }

  return reasons;
}

function combinePhishingDecisions(stage1Result, stage2Result = null) {
  const stage1 =
    stage1Result && typeof stage1Result === 'object'
      ? stage1Result
      : {};

  const stage2 =
    stage2Result && typeof stage2Result === 'object'
      ? stage2Result
      : null;

  const stage1Decision = normalizeDecision(
    stage1.decision
  );

  const stage1Probability = Number.isFinite(
    Number(stage1.phishingProbability)
  )
    ? Number(stage1.phishingProbability)
    : null;

  const blockThreshold = Number.isFinite(
    Number(stage1.blockThreshold)
  )
    ? Number(stage1.blockThreshold)
    : null;

  const stage2Confidence = Number.isFinite(
    Number(stage2?.confidence)
  )
    ? Number(stage2.confidence)
    : 0;

  /*
   * New Fusion V1 compatibility.
   *
   * Legacy RF results do not contain requiresStage2,
   * so they retain the old behavior:
   *
   * allow       -> no Stage 2
   * warn/block  -> Stage 2
   *
   * Fusion V1 explicitly tells us whether Stage 2
   * is required.
   */
  const verificationRequired =
    typeof stage1.requiresStage2 === 'boolean'
      ? stage1.requiresStage2
      : stage1Decision !== 'allow';

  const stage1FeedMatch = Boolean(
    stage1.feedMatch
  );

  const stage1ExactUrlMatch = Boolean(
    stage1.exactUrlMatch
  );

  const stage1ExactHostnameMatch = Boolean(
    stage1.exactHostnameMatch
  );

  const borderlineBlock = (
    stage1Decision === 'block' &&
    stage1Probability !== null &&
    blockThreshold !== null &&
    stage1Probability <=
      blockThreshold + BORDERLINE_BLOCK_MARGIN
  );

  const stage2Verdict = verificationRequired
    ? normalizeVerdict(stage2?.verdict)
    : 'skipped';

  const stage1Reasons = Array.isArray(
    stage1.reasons
  )
    ? stage1.reasons
    : [stage1.reason];

  const stage2Reasons = Array.isArray(
    stage2?.reasons
  )
    ? stage2.reasons
    : [];

  const stage2FeedMatch = Boolean(
    stage2?.feedMatch
  );

  const stage2ExactUrlMatch = Boolean(
    stage2?.exactUrlMatch
  );

  const stage2ExactHostnameMatch = Boolean(
    stage2?.exactHostnameMatch
  );

  let finalDecision = 'allow';

  let policyReason =
    'Stage-1 allowed the URL, so secondary verification was not required.';

  // -------------------------------------------------------
  // LOCAL FEED MATCH FROM PRODUCTION STAGE-1 GATE
  // -------------------------------------------------------

  if (stage1FeedMatch) {
    finalDecision = 'block';

    if (stage1ExactUrlMatch) {
      policyReason =
        'The normalized URL exactly matched a local phishing feed URL.';
    } else if (stage1ExactHostnameMatch) {
      policyReason =
        'The hostname exactly matched a local phishing feed hostname.';
    } else {
      policyReason =
        'A local phishing-feed match was detected.';
    }

  // -------------------------------------------------------
  // FUSION DIRECT DECISION
  // -------------------------------------------------------

  } else if (!verificationRequired) {
    if (stage1Decision === 'block') {
      finalDecision = 'block';

      policyReason =
        stage1.policyReason ||
        'The Stage-1 phishing models agreed on a high-risk result.';
    } else {
      finalDecision = 'allow';

      policyReason =
        stage1.policyReason ||
        'The Stage-1 phishing models agreed on a low-risk result.';
    }

  // -------------------------------------------------------
  // STAGE-2 FEED MATCH
  // -------------------------------------------------------

  } else if (stage2FeedMatch) {
    finalDecision = 'block';

    policyReason = stage2ExactUrlMatch
      ? 'The normalized URL exactly matched a local phishing feed URL.'
      : (
          stage2ExactHostnameMatch
            ? 'The hostname exactly matched a local phishing feed hostname.'
            : 'A local phishing-feed match was detected.'
        );

  // -------------------------------------------------------
  // STAGE-2 UNSAFE
  // -------------------------------------------------------

  } else if (stage2Verdict === 'unsafe') {
    finalDecision = 'block';

    policyReason =
      'Secondary verification found multiple independent high-risk signals.';

  // -------------------------------------------------------
  // RF ALLOW, BUT FUSION REQUESTED STAGE 2
  //
  // Example:
  // RF allow + BiLSTM review
  // -------------------------------------------------------

  } else if (
    stage2Verdict === 'safe' &&
    stage1Decision === 'allow'
  ) {
    finalDecision = 'allow';

    policyReason =
      'Secondary verification found no strong phishing evidence after the hybrid Stage-1 models requested additional verification.';

  // -------------------------------------------------------
  // RF WARN + STAGE-2 SAFE
  // -------------------------------------------------------

  } else if (
    stage2Verdict === 'safe' &&
    stage1Decision === 'warn'
  ) {
    finalDecision = 'allow';

    policyReason =
      'Secondary verification did not find strong phishing evidence.';

  // -------------------------------------------------------
  // BORDERLINE RF BLOCK + STAGE-2 SAFE
  // -------------------------------------------------------

  } else if (
    stage2Verdict === 'safe' &&
    stage1Decision === 'block' &&
    borderlineBlock &&
    stage2Confidence >= 0.7
  ) {
    finalDecision = 'allow';

    policyReason =
      'Stage-1 only narrowly crossed the Random Forest block threshold and secondary verification found no strong phishing evidence.';

  // -------------------------------------------------------
  // STRONG RF BLOCK + STAGE-2 SAFE
  //
  // Preserve the stabilized conservative policy.
  // -------------------------------------------------------

  } else if (
    stage2Verdict === 'safe' &&
    stage1Decision === 'block'
  ) {
    finalDecision = 'warn';

    policyReason =
      'The Random Forest crossed its block threshold, so a safe secondary scan downgrades the result to caution.';

  // -------------------------------------------------------
  // UNCERTAIN / ROUTE FAILURE / OTHER
  // -------------------------------------------------------

  } else {
    finalDecision = 'warn';

    policyReason =
      'Secondary verification was inconclusive for a Stage-1 suspicious URL.';
  }

  const reasons = uniqueReasons(
    policyReason,
    stage1.policyReason,
    stage1Reasons,
    stage2Reasons
  );

  return {
    stage1Decision,
    stage1Probability,

    stage1RiskScore: Number.isFinite(
      Number(
        stage1.risk_score ??
        stage1.riskScore
      )
    )
      ? Number(
          stage1.risk_score ??
          stage1.riskScore
        )
      : 0,

    stage2Verdict,
    stage2Confidence,
    finalDecision,

    modelVersion:
      stage1.modelVersion ||
      stage1.model_used ||
      'v2',

    modelDisplayName:
      stage1.modelDisplayName ||
      stage1.modelAlgorithm ||
      'Calibrated Random Forest',

    verificationUsed:
      verificationRequired,

    feedMatch:
      stage1FeedMatch ||
      stage2FeedMatch,

    reasons:
      reasons.length
        ? reasons
        : [DEFAULT_CAUTION_REASON],

    policyReason
  };
}

module.exports = {
  DEFAULT_CAUTION_REASON,
  combinePhishingDecisions,
  normalizeDecision,
  normalizeVerdict
};
