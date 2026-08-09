"""Evaluate V2 allow/warn/block policy on the untouched test split."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from url_features_v2 import extract_features  # noqa: E402


KEYWORD_PATTERN = "login|account|signin|secure|verify|payment|password"


def repo_root() -> Path:
    """Return repository root."""

    return Path(__file__).resolve().parents[2]


def decide(probability: float, warn: float, block: float) -> str:
    """Map probability to allow/warn/block."""

    if probability >= block:
        return "block"
    if probability >= warn:
        return "warn"
    return "allow"


def distribution(frame: pd.DataFrame) -> dict[str, float | int]:
    """Return decision counts and percentages."""

    total = len(frame)
    result: dict[str, float | int] = {"total": int(total)}
    for decision in ("allow", "warn", "block"):
        count = int((frame["decision"] == decision).sum())
        result[f"{decision}_count"] = count
        result[f"{decision}_percent"] = round((count / total) * 100, 6) if total else 0.0
    if "label" in frame and total:
        warn_or_block = int(frame["decision"].isin(["warn", "block"]).sum())
        result["warn_or_block_count"] = warn_or_block
        result["warn_or_block_percent"] = round((warn_or_block / total) * 100, 6)
    return result


def subgroup_report(predictions: pd.DataFrame) -> dict[str, dict[str, float | int]]:
    """Return requested subgroup decision reports."""

    parsed = predictions["url"].map(urlsplit)
    subgroups = {
        "legitimate_homepages": (predictions["label"].astype(int) == 0)
        & parsed.map(lambda item: (item.path or "/") == "/" and not item.query),
        "legitimate_path_query_urls": (predictions["label"].astype(int) == 0)
        & parsed.map(lambda item: (item.path or "/") != "/" or bool(item.query)),
        "keyword_urls": predictions["url"].str.lower().str.contains(KEYWORD_PATTERN, regex=True),
        "http_urls": predictions["url"].str.lower().str.startswith("http://"),
        "https_urls": predictions["url"].str.lower().str.startswith("https://"),
    }
    return {
        name: distribution(predictions[mask].copy())
        for name, mask in subgroups.items()
    }


def main() -> None:
    """Run policy evaluation and save report artifacts."""

    root = repo_root()
    model_dir = root / "ml" / "models" / "v2"
    test = pd.read_csv(root / "ml" / "data" / "splits" / "test_v2.csv", dtype=str, keep_default_na=False)
    model = joblib.load(model_dir / "phishing_model_v2.joblib")
    thresholds = json.loads((model_dir / "thresholds_v2.json").read_text(encoding="utf-8"))
    warn = float(thresholds["warn_threshold"])
    block = float(thresholds["block_threshold"])
    probabilities = model.predict_proba(extract_features(test))[:, 1]

    predictions = pd.DataFrame(
        {
            "url": test["normalized_url"],
            "label": test["label"].astype(int),
            "probability": probabilities,
            "decision": [decide(float(prob), warn, block) for prob in probabilities],
            "source": test["source"],
            "registered_domain": test["registered_domain"],
        }
    )
    predictions.to_csv(model_dir / "decision_policy_predictions_v2.csv", index=False)

    legitimate = predictions[predictions["label"] == 0]
    phishing = predictions[predictions["label"] == 1]
    report = {
        "warn_threshold": warn,
        "block_threshold": block,
        "legitimate": distribution(legitimate),
        "phishing": distribution(phishing),
        "subgroups": subgroup_report(predictions),
        "safety_measures": {
            "legitimate_block_rate": round(float((legitimate["decision"] == "block").mean()), 6),
            "legitimate_warning_rate": round(float((legitimate["decision"] == "warn").mean()), 6),
            "phishing_block_rate": round(float((phishing["decision"] == "block").mean()), 6),
            "phishing_warning_rate": round(float((phishing["decision"] == "warn").mean()), 6),
            "phishing_allow_rate": round(float((phishing["decision"] == "allow").mean()), 6),
            "phishing_warn_or_block_rate": round(float(phishing["decision"].isin(["warn", "block"]).mean()), 6),
            "legitimate_blocks_per_1000_urls": round(float((legitimate["decision"] == "block").mean() * 1000), 6),
            "legitimate_warnings_per_1000_urls": round(float((legitimate["decision"] == "warn").mean() * 1000), 6),
        },
    }
    (model_dir / "decision_policy_evaluation_v2.json").write_text(
        json.dumps(report, indent=2, sort_keys=True), encoding="utf-8"
    )
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
