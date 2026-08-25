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

OUTPUT_PATH = (
    MODEL_DIR
    / "fusion_test_predictions_v1.csv"
)

METRICS_PATH = (
    MODEL_DIR
    / "fusion_evaluation_v1.json"
)

FINAL_POLICY_PATH = (
    MODEL_DIR
    / "fusion_policy_selected_v1.json"
)


# ---------------------------------------------------------
# LOCKED FROM VALIDATION DATA
# ---------------------------------------------------------

DL_REVIEW_THRESHOLD = 0.034140
DL_HIGH_THRESHOLD = 0.959852

RF_WARN_THRESHOLD = 0.815440
RF_BLOCK_THRESHOLD = 0.876090


def main() -> None:
    print("=" * 72)
    print(
        "SecureSphere Fusion V1 "
        "- Locked Test Evaluation"
    )
    print("=" * 72)

    rf = pd.read_csv(RF_PATH)
    dl = pd.read_csv(DL_PATH)

    rf_subset = rf[
        [
            "normalized_url",
            "url",
            "label",
            "source",
            "registered_domain",
            "rf_probability",
            "rf_decision",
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
        ]
    ].copy()

    dl_subset = dl_subset.rename(
        columns={
            "label": "dl_label",
            "dl_phishing_probability":
                "dl_probability",
        }
    )

    frame = rf_subset.merge(
        dl_subset,
        on="normalized_url",
        how="inner",
        validate="one_to_one",
    )

    if len(frame) != 1286:
        raise ValueError(
            f"Expected 1286 aligned URLs, "
            f"found {len(frame)}."
        )

    if not (
        frame["rf_label"]
        == frame["dl_label"]
    ).all():
        raise ValueError(
            "RF and BiLSTM labels differ."
        )

    frame["label"] = (
        frame["rf_label"]
        .astype(int)
    )

    # -----------------------------------------------------
    # Fusion V1
    # -----------------------------------------------------

    frame["direct_allow"] = (
        (
            frame["rf_decision"]
            == "allow"
        )
        &
        (
            frame["dl_probability"]
            < DL_REVIEW_THRESHOLD
        )
    )

    frame["direct_block"] = (
        (
            frame["rf_decision"]
            == "block"
        )
        &
        (
            frame["dl_probability"]
            >= DL_HIGH_THRESHOLD
        )
    )

    frame["stage2_required"] = ~(
        frame["direct_allow"]
        | frame["direct_block"]
    )

    frame["fusion_action"] = (
        "stage2"
    )

    frame.loc[
        frame["direct_allow"],
        "fusion_action",
    ] = "allow"

    frame.loc[
        frame["direct_block"],
        "fusion_action",
    ] = "block"

    phishing = (
        frame["label"] == 1
    )

    legitimate = (
        frame["label"] == 0
    )

    phishing_total = int(
        phishing.sum()
    )

    legitimate_total = int(
        legitimate.sum()
    )

    direct_allow_total = int(
        frame["direct_allow"].sum()
    )

    direct_allow_legitimate = int(
        (
            frame["direct_allow"]
            & legitimate
        ).sum()
    )

    direct_allow_phishing = int(
        (
            frame["direct_allow"]
            & phishing
        ).sum()
    )

    direct_block_total = int(
        frame["direct_block"].sum()
    )

    direct_block_phishing = int(
        (
            frame["direct_block"]
            & phishing
        ).sum()
    )

    direct_block_legitimate = int(
        (
            frame["direct_block"]
            & legitimate
        ).sum()
    )

    stage2_total = int(
        frame[
            "stage2_required"
        ].sum()
    )

    stage2_phishing = int(
        (
            frame["stage2_required"]
            & phishing
        ).sum()
    )

    stage2_legitimate = int(
        (
            frame["stage2_required"]
            & legitimate
        ).sum()
    )

    phishing_leakage = (
        direct_allow_phishing
        / phishing_total
    )

    legitimate_direct_allow_rate = (
        direct_allow_legitimate
        / legitimate_total
    )

    direct_block_precision = (
        direct_block_phishing
        / direct_block_total
        if direct_block_total
        else 0.0
    )

    stage2_rate = (
        stage2_total
        / len(frame)
    )

    metrics = {
        "version": "fusion-v1",

        "selection_source":
            "validation_v2.csv",

        "test_rows": int(
            len(frame)
        ),

        "thresholds": {
            "rf_warn":
                RF_WARN_THRESHOLD,

            "rf_block":
                RF_BLOCK_THRESHOLD,

            "dl_review":
                DL_REVIEW_THRESHOLD,

            "dl_high":
                DL_HIGH_THRESHOLD,
        },

        "direct_allow": {
            "total":
                direct_allow_total,

            "legitimate":
                direct_allow_legitimate,

            "phishing":
                direct_allow_phishing,

            "phishing_leakage_rate":
                phishing_leakage,

            "legitimate_direct_allow_rate":
                legitimate_direct_allow_rate,
        },

        "direct_block": {
            "total":
                direct_block_total,

            "phishing":
                direct_block_phishing,

            "legitimate":
                direct_block_legitimate,

            "precision":
                direct_block_precision,
        },

        "stage2": {
            "total":
                stage2_total,

            "phishing":
                stage2_phishing,

            "legitimate":
                stage2_legitimate,

            "rate":
                stage2_rate,
        },
    }

    frame.to_csv(
        OUTPUT_PATH,
        index=False,
    )

    METRICS_PATH.write_text(
        json.dumps(
            metrics,
            indent=2,
        ),
        encoding="utf-8",
    )

    final_policy = {
        "version": "fusion-v1",

        "models": {
            "random_forest":
                "Calibrated Random Forest V2",

            "deep_learning":
                "Character-level BiLSTM V1",
        },

        "threshold_source":
            "validation_v2.csv",

        "rf": {
            "warn_threshold":
                RF_WARN_THRESHOLD,

            "block_threshold":
                RF_BLOCK_THRESHOLD,
        },

        "bilstm": {
            "review_threshold":
                DL_REVIEW_THRESHOLD,

            "high_risk_threshold":
                DL_HIGH_THRESHOLD,
        },

        "rules": {
            "direct_allow": (
                "RF decision is allow AND "
                "BiLSTM probability < "
                "review threshold"
            ),

            "direct_block": (
                "RF decision is block AND "
                "BiLSTM probability >= "
                "high-risk threshold"
            ),

            "stage2": (
                "All remaining combinations"
            ),
        },
    }

    FINAL_POLICY_PATH.write_text(
        json.dumps(
            final_policy,
            indent=2,
        ),
        encoding="utf-8",
    )

    print()
    print("=" * 72)
    print("LOCKED FUSION TEST RESULTS")
    print("=" * 72)

    print()
    print("DIRECT ALLOW")
    print(
        f"  Total:      "
        f"{direct_allow_total}"
    )
    print(
        f"  Legitimate: "
        f"{direct_allow_legitimate}"
    )
    print(
        f"  Phishing:   "
        f"{direct_allow_phishing}"
    )
    print(
        f"  Phishing leakage: "
        f"{phishing_leakage:.4%}"
    )
    print(
        f"  Legitimate direct allow: "
        f"{legitimate_direct_allow_rate:.4%}"
    )

    print()
    print("DIRECT BLOCK")
    print(
        f"  Total:      "
        f"{direct_block_total}"
    )
    print(
        f"  Phishing:   "
        f"{direct_block_phishing}"
    )
    print(
        f"  Legitimate: "
        f"{direct_block_legitimate}"
    )
    print(
        f"  Precision:  "
        f"{direct_block_precision:.4%}"
    )

    print()
    print("STAGE 2")
    print(
        f"  Total:      "
        f"{stage2_total}"
    )
    print(
        f"  Phishing:   "
        f"{stage2_phishing}"
    )
    print(
        f"  Legitimate: "
        f"{stage2_legitimate}"
    )
    print(
        f"  Workload:   "
        f"{stage2_rate:.4%}"
    )

    print()
    print("Saved:")
    print(METRICS_PATH)
    print(FINAL_POLICY_PATH)


if __name__ == "__main__":
    main()