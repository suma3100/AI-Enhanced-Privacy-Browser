"""Create a small V2 manual regression CSV from the untouched test split."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from url_features_v2 import extract_features  # noqa: E402


def decision(probability: float, warn: float, block: float) -> str:
    """Return allow/warn/block."""

    if probability >= block:
        return "block"
    if probability >= warn:
        return "warn"
    return "allow"


def main() -> None:
    """Write manual regression examples from existing labeled test URLs."""

    root = Path(__file__).resolve().parents[2]
    model_dir = root / "ml" / "models" / "v2"
    test = pd.read_csv(root / "ml" / "data" / "splits" / "test_v2.csv", dtype=str, keep_default_na=False)
    sample = pd.concat(
        [
            test[test["label"].astype(int) == 0].head(20),
            test[test["label"].astype(int) == 1].head(20),
        ],
        ignore_index=True,
    )
    model = joblib.load(model_dir / "phishing_model_v2.joblib")
    thresholds = json.loads((model_dir / "thresholds_v2.json").read_text(encoding="utf-8"))
    warn = float(thresholds["warn_threshold"])
    block = float(thresholds["block_threshold"])
    probabilities = model.predict_proba(extract_features(sample))[:, 1]
    output = pd.DataFrame(
        {
            "url": sample["normalized_url"],
            "expected_label": sample["label"].astype(int),
            "source": sample["source"],
            "registered_domain": sample["registered_domain"],
            "resulting_probability": probabilities,
            "resulting_decision": [decision(float(prob), warn, block) for prob in probabilities],
        }
    )
    output.to_csv(model_dir / "manual_regression_v2.csv", index=False)
    print(f"Wrote {len(output)} rows to {model_dir / 'manual_regression_v2.csv'}")


if __name__ == "__main__":
    main()
