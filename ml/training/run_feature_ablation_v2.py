"""Run targeted V2 feature-ablation experiments for shortcut diagnosis."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV, FrozenEstimator
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import confusion_matrix, precision_score, recall_score, f1_score

from train_models_v2 import (
    RANDOM_STATE,
    evaluate_legitimate_regression,
    load_legitimate_regression,
    positive_proba,
    select_thresholds,
)
from url_features_v2 import extract_features


ABLATION_GROUPS = {
    "full_features": [],
    "without_length_features": ["url_length", "hostname_length", "path_length", "query_length"],
    "without_query_shape_features": ["query_length", "query_parameter_count", "char_count_question", "char_count_ampersand", "char_count_equals"],
    "without_keyword_features": [
        "suspicious_keyword_count",
        "keyword_login",
        "keyword_signin",
        "keyword_account",
        "keyword_verify",
        "keyword_secure",
        "keyword_update",
        "keyword_payment",
        "keyword_bank",
        "keyword_password",
        "keyword_authentication",
        "keyword_support",
        "keyword_confirm",
        "keyword_wallet",
        "keyword_invoice",
        "keyword_limited",
        "keyword_suspended",
        "keyword_alert",
        "keyword_unlock",
    ],
    "without_scheme_feature": ["is_https"],
    "without_encoded_character_feature": ["encoded_character_ratio", "char_count_percent"],
}


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def load_split(root: Path, name: str) -> pd.DataFrame:
    return pd.read_csv(
        root / "ml" / "data" / "splits" / f"{name}_v2.csv",
        dtype=str,
        keep_default_na=False,
    )


def drop_columns(frame: pd.DataFrame, columns: list[str]) -> pd.DataFrame:
    return frame.drop(columns=[column for column in columns if column in frame.columns])


def decision_rates(y_true: np.ndarray, probabilities: np.ndarray, warn: float, block: float) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for label, name in ((0, "legitimate"), (1, "phishing")):
        mask = y_true == label
        probs = probabilities[mask]
        total = len(probs)
        allow = int((probs < warn).sum())
        warning = int(((probs >= warn) & (probs < block)).sum())
        blocked = int((probs >= block).sum())
        result[name] = {
            "total": int(total),
            "allow": allow,
            "warn": warning,
            "block": blocked,
            "warn_or_block": warning + blocked,
            "warn_or_block_rate": round((warning + blocked) / total, 6) if total else 0.0,
            "block_rate": round(blocked / total, 6) if total else 0.0,
        }
    return result


def main() -> None:
    root = repo_root()
    train = load_split(root, "train")
    validation = load_split(root, "validation")
    test = load_split(root, "test")
    regression = load_legitimate_regression(root)

    x_train_full = extract_features(train)
    x_validation_full = extract_features(validation)
    x_test_full = extract_features(test)
    x_regression_full = extract_features(regression) if not regression.empty else pd.DataFrame()
    y_train = train["label"].astype(int).to_numpy()
    y_validation = validation["label"].astype(int).to_numpy()
    y_test = test["label"].astype(int).to_numpy()

    rows: list[dict[str, Any]] = []
    detailed: dict[str, Any] = {}
    for name, removed in ABLATION_GROUPS.items():
        x_train = drop_columns(x_train_full, removed)
        x_validation = drop_columns(x_validation_full, removed)
        x_test = drop_columns(x_test_full, removed)
        x_regression = drop_columns(x_regression_full, removed) if not x_regression_full.empty else x_regression_full

        estimator = HistGradientBoostingClassifier(
            max_iter=200,
            learning_rate=0.08,
            l2_regularization=0.05,
            random_state=RANDOM_STATE,
        )
        started = time.perf_counter()
        estimator.fit(x_train, y_train)
        calibrated = CalibratedClassifierCV(FrozenEstimator(estimator), method="sigmoid")
        calibrated.fit(x_validation, y_validation)
        seconds = time.perf_counter() - started

        validation_prob = positive_proba(calibrated, x_validation)
        thresholds = select_thresholds(y_validation, validation_prob)
        warn = float(thresholds["warn_threshold"])
        block = float(thresholds["block_threshold"])
        test_prob = positive_proba(calibrated, x_test)
        predictions = test_prob >= block
        tn, fp, fn, tp = confusion_matrix(y_test, predictions, labels=[0, 1]).ravel()
        regression_prob = (
            positive_proba(calibrated, x_regression)
            if not x_regression.empty
            else np.array([])
        )
        regression_metrics = evaluate_legitimate_regression(
            regression, regression_prob, warn, block
        )
        rates = decision_rates(y_test, test_prob, warn, block)

        row = {
            "experiment": name,
            "removed_features": ";".join(removed),
            "feature_count": int(x_train.shape[1]),
            "warn_threshold": warn,
            "block_threshold": block,
            "test_false_positive_rate": round(fp / (fp + tn), 6) if (fp + tn) else 0.0,
            "test_precision": round(float(precision_score(y_test, predictions, zero_division=0)), 6),
            "test_recall": round(float(recall_score(y_test, predictions, zero_division=0)), 6),
            "test_f1": round(float(f1_score(y_test, predictions, zero_division=0)), 6),
            "test_phishing_warn_or_block_rate": rates["phishing"]["warn_or_block_rate"],
            "test_phishing_block_rate": rates["phishing"]["block_rate"],
            "regression_block_rate": round(regression_metrics["block_percent"] / 100, 6),
            "regression_warn_or_block_rate": round(
                regression_metrics["warn_or_block_percent"] / 100, 6
            ),
            "train_seconds": round(seconds, 6),
        }
        rows.append(row)
        detailed[name] = {
            **row,
            "thresholds": thresholds,
            "test_decision_rates": rates,
            "legitimate_regression": regression_metrics,
        }

    output_dir = root / "ml" / "models" / "v2"
    pd.DataFrame(rows).to_csv(output_dir / "feature_ablation_v2.csv", index=False)
    (output_dir / "feature_ablation_v2.json").write_text(
        json.dumps(detailed, indent=2, sort_keys=True), encoding="utf-8"
    )
    print("\nFeature ablation V2")
    print("===================")
    print(pd.DataFrame(rows).to_string(index=False))


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    main()
