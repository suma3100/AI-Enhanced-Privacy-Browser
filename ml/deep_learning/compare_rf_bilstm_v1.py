from __future__ import annotations

import json
from pathlib import Path

import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parents[2]

MODEL_DIR = (
    PROJECT_ROOT
    / "ml"
    / "models"
    / "dl-v1"
)

RF_PATH = (
    MODEL_DIR
    / "rf_predictions_current_test_v1.csv"
)

DL_PATH = (
    MODEL_DIR
    / "test_predictions_low_fpr_dl_v1.csv"
)

MERGED_PATH = (
    MODEL_DIR
    / "rf_bilstm_overlap_predictions_v1.csv"
)

SUMMARY_PATH = (
    MODEL_DIR
    / "rf_bilstm_overlap_summary_v1.json"
)


def binary_metrics(
    frame: pd.DataFrame,
    prediction_column: str,
) -> dict:
    positives = frame[
        frame["label"] == 1
    ]

    negatives = frame[
        frame["label"] == 0
    ]

    tp = int(
        (positives[prediction_column] == 1).sum()
    )

    fn = int(
        (positives[prediction_column] == 0).sum()
    )

    fp = int(
        (negatives[prediction_column] == 1).sum()
    )

    tn = int(
        (negatives[prediction_column] == 0).sum()
    )

    precision = (
        tp / (tp + fp)
        if tp + fp
        else 0.0
    )

    recall = (
        tp / (tp + fn)
        if tp + fn
        else 0.0
    )

    f1 = (
        2 * precision * recall
        / (precision + recall)
        if precision + recall
        else 0.0
    )

    fpr = (
        fp / (fp + tn)
        if fp + tn
        else 0.0
    )

    return {
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr,
    }


def main() -> None:
    rf = pd.read_csv(RF_PATH)
    dl = pd.read_csv(DL_PATH)

    print("=" * 70)
    print(
        "SecureSphere RF V2 + BiLSTM V1 "
        "Overlap Analysis"
    )
    print("=" * 70)

    print()
    print(f"RF rows: {len(rf)}")
    print(f"DL rows: {len(dl)}")

    required_rf = {
        "normalized_url",
        "label",
        "rf_probability",
        "rf_decision",
        "rf_prediction",
    }

    required_dl = {
        "normalized_url",
        "label",
        "dl_phishing_probability",
        "dl_prediction",
    }

    missing_rf = required_rf - set(rf.columns)
    missing_dl = required_dl - set(dl.columns)

    if missing_rf:
        raise ValueError(
            f"RF missing columns: {sorted(missing_rf)}"
        )

    if missing_dl:
        raise ValueError(
            f"DL missing columns: {sorted(missing_dl)}"
        )

    if rf["normalized_url"].duplicated().any():
        raise ValueError(
            "Duplicate normalized URLs in RF predictions."
        )

    if dl["normalized_url"].duplicated().any():
        raise ValueError(
            "Duplicate normalized URLs in DL predictions."
        )

    rf_subset = rf[
        [
            "normalized_url",
            "url",
            "label",
            "source",
            "registered_domain",
            "rf_probability",
            "rf_decision",
            "rf_prediction",
        ]
    ].copy()

    rf_subset = rf_subset.rename(
        columns={
            "url": "raw_url",
            "label": "rf_label",
        }
    )

    dl_subset = dl[
        [
            "normalized_url",
            "label",
            "dl_phishing_probability",
            "dl_prediction",
        ]
    ].copy()

    dl_subset = dl_subset.rename(
        columns={
            "label": "dl_label",
        }
    )

    merged = rf_subset.merge(
        dl_subset,
        on="normalized_url",
        how="inner",
        validate="one_to_one",
    )

    print(
        f"Matched normalized URLs: {len(merged)}"
    )

    if len(merged) != 1286:
        raise ValueError(
            f"Expected 1286 matched URLs, "
            f"found {len(merged)}."
        )

    if not (
        merged["rf_label"]
        == merged["dl_label"]
    ).all():
        raise ValueError(
            "RF and DL labels do not match."
        )

    merged["label"] = (
        merged["rf_label"].astype(int)
    )

    merged["rf_prediction"] = (
        merged["rf_prediction"].astype(int)
    )

    merged["dl_prediction"] = (
        merged["dl_prediction"].astype(int)
    )

    phishing = merged[
        merged["label"] == 1
    ]

    legitimate = merged[
        merged["label"] == 0
    ]

    caught_both = phishing[
        (phishing["rf_prediction"] == 1)
        & (phishing["dl_prediction"] == 1)
    ]

    caught_only_rf = phishing[
        (phishing["rf_prediction"] == 1)
        & (phishing["dl_prediction"] == 0)
    ]

    caught_only_dl = phishing[
        (phishing["rf_prediction"] == 0)
        & (phishing["dl_prediction"] == 1)
    ]

    missed_both = phishing[
        (phishing["rf_prediction"] == 0)
        & (phishing["dl_prediction"] == 0)
    ]

    legitimate_correct_both = legitimate[
        (legitimate["rf_prediction"] == 0)
        & (legitimate["dl_prediction"] == 0)
    ]

    fp_only_rf = legitimate[
        (legitimate["rf_prediction"] == 1)
        & (legitimate["dl_prediction"] == 0)
    ]

    fp_only_dl = legitimate[
        (legitimate["rf_prediction"] == 0)
        & (legitimate["dl_prediction"] == 1)
    ]

    fp_both = legitimate[
        (legitimate["rf_prediction"] == 1)
        & (legitimate["dl_prediction"] == 1)
    ]

    # Simple reference ensembles only.
    # We are NOT adopting these yet.
    merged["ensemble_or"] = (
        (
            merged["rf_prediction"] == 1
        )
        | (
            merged["dl_prediction"] == 1
        )
    ).astype(int)

    merged["ensemble_and"] = (
        (
            merged["rf_prediction"] == 1
        )
        & (
            merged["dl_prediction"] == 1
        )
    ).astype(int)

    rf_metrics = binary_metrics(
        merged,
        "rf_prediction",
    )

    dl_metrics = binary_metrics(
        merged,
        "dl_prediction",
    )

    or_metrics = binary_metrics(
        merged,
        "ensemble_or",
    )

    and_metrics = binary_metrics(
        merged,
        "ensemble_and",
    )

    summary = {
        "rows": int(len(merged)),
        "phishing_rows": int(len(phishing)),
        "legitimate_rows": int(len(legitimate)),

        "phishing_overlap": {
            "caught_by_both": int(
                len(caught_both)
            ),
            "caught_only_by_rf": int(
                len(caught_only_rf)
            ),
            "caught_only_by_bilstm": int(
                len(caught_only_dl)
            ),
            "missed_by_both": int(
                len(missed_both)
            ),
        },

        "legitimate_overlap": {
            "correct_by_both": int(
                len(legitimate_correct_both)
            ),
            "false_positive_only_rf": int(
                len(fp_only_rf)
            ),
            "false_positive_only_bilstm": int(
                len(fp_only_dl)
            ),
            "false_positive_both": int(
                len(fp_both)
            ),
        },

        "rf": rf_metrics,
        "bilstm": dl_metrics,
        "or_rule": or_metrics,
        "and_rule": and_metrics,
    }

    merged.to_csv(
        MERGED_PATH,
        index=False,
    )

    with SUMMARY_PATH.open(
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            summary,
            file,
            indent=2,
        )

    print()
    print("=" * 70)
    print("PHISHING OVERLAP")
    print("=" * 70)

    print(
        f"Caught by both:         "
        f"{len(caught_both)}"
    )

    print(
        f"Caught only by RF:      "
        f"{len(caught_only_rf)}"
    )

    print(
        f"Caught only by BiLSTM:  "
        f"{len(caught_only_dl)}"
    )

    print(
        f"Missed by both:         "
        f"{len(missed_both)}"
    )

    print()
    print("=" * 70)
    print("LEGITIMATE OVERLAP")
    print("=" * 70)

    print(
        f"Correct by both:            "
        f"{len(legitimate_correct_both)}"
    )

    print(
        f"False positive only RF:     "
        f"{len(fp_only_rf)}"
    )

    print(
        f"False positive only BiLSTM: "
        f"{len(fp_only_dl)}"
    )

    print(
        f"False positive by both:     "
        f"{len(fp_both)}"
    )

    print()
    print("=" * 70)
    print("SIMPLE ENSEMBLE REFERENCES")
    print("=" * 70)

    print()
    print("OR RULE")
    print(
        f"Precision: "
        f"{or_metrics['precision']:.6f}"
    )
    print(
        f"Recall:    "
        f"{or_metrics['recall']:.6f}"
    )
    print(
        f"F1:        "
        f"{or_metrics['f1']:.6f}"
    )
    print(
        f"FPR:       "
        f"{or_metrics['fpr']:.6f}"
    )
    print(
        f"FP: {or_metrics['fp']}  "
        f"FN: {or_metrics['fn']}"
    )

    print()
    print("AND RULE")
    print(
        f"Precision: "
        f"{and_metrics['precision']:.6f}"
    )
    print(
        f"Recall:    "
        f"{and_metrics['recall']:.6f}"
    )
    print(
        f"F1:        "
        f"{and_metrics['f1']:.6f}"
    )
    print(
        f"FPR:       "
        f"{and_metrics['fpr']:.6f}"
    )
    print(
        f"FP: {and_metrics['fp']}  "
        f"FN: {and_metrics['fn']}"
    )

    print()
    print("Saved:")
    print(SUMMARY_PATH)


if __name__ == "__main__":
    main()