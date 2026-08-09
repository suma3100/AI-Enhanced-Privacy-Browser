"""Verify V2 model, feature, threshold, and metadata compatibility."""

from __future__ import annotations

import json
import math
import subprocess
import sys
from pathlib import Path

import joblib
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from url_features_v2 import extract_features, feature_names  # noqa: E402


REQUIRED_DEPENDENCIES = {"joblib", "scikit-learn", "pandas", "numpy"}


def repo_root() -> Path:
    """Return repository root."""

    return Path(__file__).resolve().parents[2]


def main() -> None:
    """Validate artifacts and write a compatibility report."""

    root = repo_root()
    model_dir = root / "ml" / "models" / "v2"
    model_path = model_dir / "phishing_model_v2.joblib"
    feature_path = model_dir / "feature_names_v2.json"
    threshold_path = model_dir / "thresholds_v2.json"
    metadata_path = model_dir / "model_metadata_v2.json"

    for path in (model_path, feature_path, threshold_path, metadata_path):
        if not path.exists():
            raise FileNotFoundError(f"Missing V2 artifact: {path}")

    model = joblib.load(model_path)
    saved_features = json.loads(feature_path.read_text(encoding="utf-8"))
    runtime_features = feature_names()
    if saved_features != runtime_features:
        raise AssertionError("Runtime feature names/order do not match training feature_names_v2.json")

    sample = pd.read_csv(root / "ml" / "data" / "splits" / "test_v2.csv", nrows=5, dtype=str, keep_default_na=False)
    extracted = extract_features(sample)
    if list(extracted.columns) != saved_features:
        raise AssertionError("Extracted feature column order does not match saved feature list")

    expected_count = getattr(model, "n_features_in_", None)
    if expected_count is not None and int(expected_count) != len(saved_features):
        raise AssertionError(f"Model expects {expected_count} features, extractor produced {len(saved_features)}")

    thresholds = json.loads(threshold_path.read_text(encoding="utf-8"))
    warn = float(thresholds["warn_threshold"])
    block = float(thresholds["block_threshold"])
    if not (math.isfinite(warn) and math.isfinite(block) and 0 <= warn < block <= 1):
        raise AssertionError(f"Invalid thresholds: warn={warn}, block={block}")

    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    recorded = {
        "joblib": metadata.get("joblib_version"),
        "scikit-learn": metadata.get("sklearn_version"),
        "pandas": metadata.get("pandas_version"),
        "numpy": metadata.get("numpy_version"),
    }
    missing_deps = sorted(dep for dep in REQUIRED_DEPENDENCIES if not recorded.get(dep))
    if missing_deps:
        raise AssertionError(f"Required dependencies missing from metadata: {missing_deps}")

    clean = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import joblib, pathlib; "
                f"model=joblib.load(r'{model_path}'); "
                "print(type(model).__name__)"
            ),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    report = {
        "model_loads": True,
        "clean_process_model_loads": True,
        "clean_process_model_type": clean.stdout.strip(),
        "feature_names_match": True,
        "feature_order_matches": True,
        "model_expected_feature_count": int(expected_count) if expected_count is not None else len(saved_features),
        "extracted_feature_count": len(saved_features),
        "thresholds_valid": True,
        "dependencies_recorded": recorded,
    }
    (model_dir / "artifact_compatibility_v2.json").write_text(
        json.dumps(report, indent=2, sort_keys=True), encoding="utf-8"
    )
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
