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
  const stage1 = stage1Result && typeof stage1Result === 'object' ? stage1Result : {};
  const stage2 = stage2Result && typeof stage2Result === 'object' ? stage2Result : null;
  const stage1Decision = normalizeDecision(stage1.decision);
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

const borderlineBlock = (
  stage1Decision === 'block' &&
  stage1Probability !== null &&
  blockThreshold !== null &&
  stage1Probability <=
    blockThreshold + BORDERLINE_BLOCK_MARGIN
);
  const stage2Verdict = stage1Decision === 'allow'
    ? 'skipped'
    : normalizeVerdict(stage2?.verdict);
  const stage1Reasons = Array.isArray(stage1.reasons)
    ? stage1.reasons
    : [stage1.reason];
  const stage2Reasons = Array.isArray(stage2?.reasons) ? stage2.reasons : [];
  const stage2FeedMatch = Boolean(stage2?.feedMatch);
  const exactUrlMatch = Boolean(stage2?.exactUrlMatch);
  const exactHostnameMatch = Boolean(stage2?.exactHostnameMatch);

  let finalDecision = 'allow';
  let policyReason = 'Stage-1 allowed the URL, so secondary verification was not required.';

  if (stage1Decision === 'allow') {
    finalDecision = 'allow';
  } else if (stage2FeedMatch) {
    finalDecision = 'block';
    policyReason = exactUrlMatch
      ? 'The normalized URL exactly matched a local phishing feed URL.'
      : (exactHostnameMatch
        ? 'The hostname exactly matched a local phishing feed hostname.'
        : 'A local phishing-feed match was detected.');
  } else if (stage2Verdict === 'unsafe') {
    finalDecision = 'block';
    policyReason = 'Secondary verification found multiple independent high-risk signals.';
  } else if (stage2Verdict === 'safe' && stage1Decision === 'warn') {
    finalDecision = 'allow';
    policyReason = 'Secondary verification did not find strong phishing evidence.';
  } else if (
  stage2Verdict === 'safe' &&
  stage1Decision === 'block' &&
  borderlineBlock &&
  stage2Confidence >= 0.7
) {
  finalDecision = 'allow';
  policyReason =
    'Stage-1 only narrowly crossed the block threshold and secondary verification found no strong phishing evidence.';
} else if (
  stage2Verdict === 'safe' &&
  stage1Decision === 'block'
) {
  finalDecision = 'warn';
  policyReason =
    'Stage-1 crossed the block threshold, so a safe secondary scan downgrades to caution.';
  } else {
    finalDecision = 'warn';
    policyReason = 'Secondary verification was inconclusive for a Stage-1 suspicious URL.';
  }

  const reasons = uniqueReasons(policyReason, stage1Reasons, stage2Reasons);
  return {
    stage1Decision,
    stage1Probability,
    stage1RiskScore: Number.isFinite(Number(stage1.risk_score ?? stage1.riskScore))
      ? Number(stage1.risk_score ?? stage1.riskScore)
      : 0,
    stage2Verdict,
    stage2Confidence,
    finalDecision,
    modelVersion: stage1.modelVersion || stage1.model_used || 'v2',
    modelDisplayName: stage1.modelDisplayName || stage1.modelAlgorithm || 'Calibrated Random Forest',
    verificationUsed: stage1Decision !== 'allow',
    feedMatch: stage2FeedMatch,
    reasons: reasons.length ? reasons : [DEFAULT_CAUTION_REASON],
    policyReason
  };
}

module.exports = {
  DEFAULT_CAUTION_REASON,
  combinePhishingDecisions,
  normalizeDecision,
  normalizeVerdict
};
