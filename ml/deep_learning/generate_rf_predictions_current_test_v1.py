from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]

TRAINING_DIR = (
    PROJECT_ROOT
    / "ml"
    / "training"
)

sys.path.insert(
    0,
    str(TRAINING_DIR),
)

from url_features_v2 import extract_features  # noqa: E402


MODEL_DIR = (
    PROJECT_ROOT
    / "ml"
    / "models"
    / "v2"
)

DL_MODEL_DIR = (
    PROJECT_ROOT
    / "ml"
    / "models"
    / "dl-v1"
)

TEST_PATH = (
    PROJECT_ROOT
    / "ml"
    / "data"
    / "splits"
    / "test_v2.csv"
)

MODEL_PATH = (
    MODEL_DIR
    / "phishing_model_v2.joblib"
)

THRESHOLDS_PATH = (
    MODEL_DIR
    / "thresholds_v2.json"
)

OUTPUT_PATH = (
    DL_MODEL_DIR
    / "rf_predictions_current_test_v1.csv"
)

METRICS_PATH = (
    DL_MODEL_DIR
    / "rf_metrics_current_test_v1.json"
)


def decide(
    probability: float,
    warn_threshold: float,
    block_threshold: float,
) -> str:
    if probability >= block_threshold:
        return "block"

    if probability >= warn_threshold:
        return "warn"

    return "allow"


def main() -> None:
    print("=" * 70)
    print(
        "SecureSphere RF V2 "
        "- Current Test Split Evaluation"
    )
    print("=" * 70)

    test = pd.read_csv(
        TEST_PATH,
        dtype=str,
        keep_default_na=False,
    )

    model = joblib.load(
        MODEL_PATH
    )

    thresholds = json.loads(
        THRESHOLDS_PATH.read_text(
            encoding="utf-8"
        )
    )

    warn_threshold = float(
        thresholds["warn_threshold"]
    )

    block_threshold = float(
        thresholds["block_threshold"]
    )

    print()
    print(
        f"Test URLs: {len(test)}"
    )

    print(
        f"Warn threshold: "
        f"{warn_threshold:.6f}"
    )

    print(
        f"Block threshold: "
        f"{block_threshold:.6f}"
    )

    features = extract_features(
        test
    )

    probabilities = (
        model.predict_proba(
            features
        )[:, 1]
    )

    decisions = [
        decide(
            float(probability),
            warn_threshold,
            block_threshold,
        )
        for probability
        in probabilities
    ]

    # Existing RF policy:
    #
    # allow       = 0
    # warn/block  = 1
    rf_predictions = [
        0 if decision == "allow" else 1
        for decision in decisions
    ]

    labels = (
        test["label"]
        .astype(int)
        .tolist()
    )

    tn, fp, fn, tp = confusion_matrix(
        labels,
        rf_predictions,
        labels=[0, 1],
    ).ravel()

    accuracy = accuracy_score(
        labels,
        rf_predictions,
    )

    precision = precision_score(
        labels,
        rf_predictions,
        zero_division=0,
    )

    recall = recall_score(
        labels,
        rf_predictions,
        zero_division=0,
    )

    f1 = f1_score(
        labels,
        rf_predictions,
        zero_division=0,
    )

    roc_auc = roc_auc_score(
        labels,
        probabilities,
    )

    fpr = (
        fp / (fp + tn)
        if fp + tn
        else 0.0
    )

    output = pd.DataFrame(
        {
            "url": test["url"],
            "normalized_url": (
                test["normalized_url"]
            ),
            "label": (
                test["label"]
                .astype(int)
            ),
            "source": test["source"],
            "registered_domain": (
                test["registered_domain"]
            ),
            "rf_probability": (
                probabilities
            ),
            "rf_decision": decisions,
            "rf_prediction": (
                rf_predictions
            ),
        }
    )

    DL_MODEL_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    output.to_csv(
        OUTPUT_PATH,
        index=False,
    )

    metrics = {
        "model": "Calibrated Random Forest V2",
        "evaluation_split": "current test_v2.csv",
        "rows": int(len(test)),
        "warn_threshold": warn_threshold,
        "block_threshold": block_threshold,
        "accuracy": float(accuracy),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "roc_auc": float(roc_auc),
        "false_positive_rate": float(fpr),
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
    }

    METRICS_PATH.write_text(
        json.dumps(
            metrics,
            indent=2,
        ),
        encoding="utf-8",
    )

    print()
    print("=" * 70)
    print("CURRENT TEST RESULTS")
    print("=" * 70)

    print(
        f"Accuracy:  {accuracy:.6f}"
    )

    print(
        f"Precision: {precision:.6f}"
    )

    print(
        f"Recall:    {recall:.6f}"
    )

    print(
        f"F1:        {f1:.6f}"
    )

    print(
        f"ROC-AUC:   {roc_auc:.6f}"
    )

    print(
        f"FPR:       {fpr:.6f}"
    )

    print()
    print("Confusion matrix:")
    print(f"  TN: {tn}")
    print(f"  FP: {fp}")
    print(f"  FN: {fn}")
    print(f"  TP: {tp}")

    print()
    print("Predictions saved:")
    print(OUTPUT_PATH)

    print()
    print("Metrics saved:")
    print(METRICS_PATH)


if __name__ == "__main__":
    main()