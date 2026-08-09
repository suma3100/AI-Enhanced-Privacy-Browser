"""Build and evaluate a validated legitimate redirect-style regression suite."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import joblib
import pandas as pd


PATTERN = (
    "redirect|continue|callback|return=|returnurl|next=|nexturl|oauth|sso|"
    "session|restart|signin|login|search|query|q="
)
MAX_ROWS = 100


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def configure_imports(root: Path) -> None:
    training_dir = root / "ml" / "training"
    if str(training_dir) not in sys.path:
        sys.path.insert(0, str(training_dir))


def read_csv(path: Path) -> pd.DataFrame:
    if not path.exists():
        return pd.DataFrame()
    return pd.read_csv(path, dtype=str, keep_default_na=False)


def decision(probability: float, warn: float, block: float) -> str:
    if probability >= block:
        return "block"
    if probability >= warn:
        return "warn"
    return "allow"


def build_suite(root: Path) -> pd.DataFrame:
    frames = [
        read_csv(root / "ml" / "data" / "raw" / "legitimate" / "legitimate_internal_urls.csv"),
        read_csv(root / "ml" / "data" / "raw" / "legitimate" / "legitimate_paths_validated.csv"),
        read_csv(root / "ml" / "data" / "raw" / "legitimate" / "legitimate_subdomain_homepages_validated.csv"),
    ]
    frame = pd.concat([item for item in frames if not item.empty], ignore_index=True)
    if frame.empty:
        raise ValueError("No validated legitimate URL inputs found.")
    required = {"url", "normalized_url", "hostname", "registered_domain", "scheme", "source", "category", "verification_status"}
    missing = required - set(frame.columns)
    if missing:
        raise ValueError(f"Validated legitimate inputs missing columns: {sorted(missing)}")
    frame = frame[
        (frame["verification_status"] == "programmatically_validated")
        & (frame["scheme"] == "https")
    ].copy()
    frame = frame[frame["normalized_url"].str.lower().str.contains(PATTERN, regex=True)]
    frame["_url_length"] = frame["normalized_url"].str.len()
    frame["_domain_rank"] = frame.groupby("registered_domain").cumcount()
    suite = (
        frame.sort_values(["_domain_rank", "_url_length"], ascending=[True, False])
        .drop_duplicates("registered_domain")
        .head(MAX_ROWS)
    )
    if len(suite) < MAX_ROWS:
        fallback = frame[~frame.index.isin(suite.index)].sort_values("_url_length", ascending=False)
        suite = pd.concat([suite, fallback.head(MAX_ROWS - len(suite))], ignore_index=False)
    suite = suite.head(MAX_ROWS).copy()
    suite["label"] = 0
    suite["class_name"] = "legitimate"
    suite["regression_group"] = "redirect_like_legitimate"
    return suite.drop(columns=["_url_length", "_domain_rank"], errors="ignore")


def summarize(frame: pd.DataFrame) -> dict[str, Any]:
    total = len(frame)
    counts = frame["decision"].value_counts().to_dict()
    return {
        "total": int(total),
        "allow": int(counts.get("allow", 0)),
        "warn": int(counts.get("warn", 0)),
        "block": int(counts.get("block", 0)),
        "warn_or_block": int(counts.get("warn", 0) + counts.get("block", 0)),
        "allow_percent": round(counts.get("allow", 0) / total * 100, 4) if total else 0.0,
        "warn_percent": round(counts.get("warn", 0) / total * 100, 4) if total else 0.0,
        "block_percent": round(counts.get("block", 0) / total * 100, 4) if total else 0.0,
        "warn_or_block_percent": round(
            (counts.get("warn", 0) + counts.get("block", 0)) / total * 100, 4
        )
        if total
        else 0.0,
        "source_distribution": frame["source"].value_counts().to_dict(),
        "category_distribution": frame["category"].value_counts().to_dict(),
    }


def main() -> None:
    root = repo_root()
    configure_imports(root)
    from url_features_v2 import extract_features

    model_dir = root / "ml" / "models" / "v2"
    model = joblib.load(model_dir / "phishing_model_v2.joblib")
    features = json.loads((model_dir / "feature_names_v2.json").read_text(encoding="utf-8"))
    thresholds = json.loads((model_dir / "thresholds_v2.json").read_text(encoding="utf-8"))
    warn = float(thresholds["warn_threshold"])
    block = float(thresholds["block_threshold"])

    suite = build_suite(root)
    x_suite = extract_features(suite).reindex(columns=features, fill_value=0)
    probabilities = model.predict_proba(x_suite)[:, 1]
    suite["probability"] = probabilities
    suite["decision"] = [decision(float(prob), warn, block) for prob in probabilities]
    summary = summarize(suite)
    summary["warn_threshold"] = warn
    summary["block_threshold"] = block
    summary["pattern"] = PATTERN

    suite.to_csv(model_dir / "redirect_regression_evaluation_v2.csv", index=False)
    (model_dir / "redirect_regression_evaluation_v2.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
    )
    print("\nRedirect regression V2")
    print("======================")
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
