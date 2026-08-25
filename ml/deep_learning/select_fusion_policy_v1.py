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

PREDICTIONS_PATH = (
    MODEL_DIR
    / "fusion_validation_predictions_v1.csv"
)

DL_THRESHOLDS_PATH = (
    MODEL_DIR
    / "thresholds_dl_v1.json"
)

OUTPUT_PATH = (
    MODEL_DIR
    / "fusion_policy_candidates_v1.csv"
)

SELECTED_PATH = (
    MODEL_DIR
    / "fusion_policy_v1.json"
)


# We will inspect several safety targets rather
# than blindly choosing one threshold.
TARGET_PHISHING_LEAKAGE_RATES = [
    0.005,   # 0.5%
    0.010,   # 1%
    0.020,   # 2%
    0.050,   # 5%
]


def evaluate_policy(
    frame: pd.DataFrame,
    dl_review_threshold: float,
    dl_high_threshold: float,
) -> dict:
    phishing = frame["label"] == 1
    legitimate = frame["label"] == 0

    direct_allow = (
        (frame["rf_decision"] == "allow")
        & (
            frame["dl_probability"]
            < dl_review_threshold
        )
    )

    direct_block = (
        (frame["rf_decision"] == "block")
        & (
            frame["dl_probability"]
            >= dl_high_threshold
        )
    )

    stage2 = ~(
        direct_allow
        | direct_block
    )

    phishing_total = int(phishing.sum())
    legitimate_total = int(legitimate.sum())

    direct_allow_phishing = int(
        (direct_allow & phishing).sum()
    )

    direct_allow_legitimate = int(
        (direct_allow & legitimate).sum()
    )

    direct_block_phishing = int(
        (direct_block & phishing).sum()
    )

    direct_block_legitimate = int(
        (direct_block & legitimate).sum()
    )

    stage2_phishing = int(
        (stage2 & phishing).sum()
    )

    stage2_legitimate = int(
        (stage2 & legitimate).sum()
    )

    direct_block_total = int(
        direct_block.sum()
    )

    direct_block_precision = (
        direct_block_phishing
        / direct_block_total
        if direct_block_total
        else 0.0
    )

    phishing_leakage_rate = (
        direct_allow_phishing
        / phishing_total
        if phishing_total
        else 0.0
    )

    legitimate_direct_allow_rate = (
        direct_allow_legitimate
        / legitimate_total
        if legitimate_total
        else 0.0
    )

    return {
        "dl_review_threshold":
            float(dl_review_threshold),

        "dl_high_threshold":
            float(dl_high_threshold),

        "direct_allow_total":
            int(direct_allow.sum()),

        "direct_allow_legitimate":
            direct_allow_legitimate,

        "direct_allow_phishing":
            direct_allow_phishing,

        "phishing_direct_allow_rate":
            phishing_leakage_rate,

        "legitimate_direct_allow_rate":
            legitimate_direct_allow_rate,

        "direct_block_total":
            direct_block_total,

        "direct_block_phishing":
            direct_block_phishing,

        "direct_block_legitimate":
            direct_block_legitimate,

        "direct_block_precision":
            direct_block_precision,

        "stage2_total":
            int(stage2.sum()),

        "stage2_phishing":
            stage2_phishing,

        "stage2_legitimate":
            stage2_legitimate,

        "stage2_rate":
            float(
                stage2.mean()
            ),
    }


def main() -> None:
    frame = pd.read_csv(
        PREDICTIONS_PATH
    )

    frame["label"] = (
        frame["label"]
        .astype(int)
    )

    frame["dl_probability"] = (
        frame["dl_probability"]
        .astype(float)
    )

    thresholds_payload = json.loads(
        DL_THRESHOLDS_PATH.read_text(
            encoding="utf-8"
        )
    )

    dl_high_threshold = float(
        thresholds_payload[
            "low_fpr"
        ]["threshold"]
    )

    print("=" * 72)
    print(
        "SecureSphere Fusion V1 "
        "- Policy Selection"
    )
    print("=" * 72)

    print()
    print(
        f"Validation URLs: "
        f"{len(frame)}"
    )

    print(
        f"DL high-risk threshold: "
        f"{dl_high_threshold:.6f}"
    )

    print()

    # Candidate review thresholds come only
    # from validation probabilities.
    candidates = sorted(
        set(
            round(
                float(probability),
                6,
            )
            for probability
            in frame["dl_probability"]
        )
    )

    # Add boundaries.
    candidates = sorted(
        set(
            [0.0, 1.0]
            + candidates
        )
    )

    rows = [
        evaluate_policy(
            frame,
            candidate,
            dl_high_threshold,
        )
        for candidate in candidates
        if candidate < dl_high_threshold
    ]

    results = pd.DataFrame(
        rows
    )

    results.to_csv(
        OUTPUT_PATH,
        index=False,
    )

    selections = {}

    print("=" * 72)
    print("SAFETY TARGETS")
    print("=" * 72)

    for target in (
        TARGET_PHISHING_LEAKAGE_RATES
    ):
        eligible = results[
            results[
                "phishing_direct_allow_rate"
            ]
            <= target
        ]

        if eligible.empty:
            print()
            print(
                f"No candidate for "
                f"{target:.1%} target."
            )
            continue

        # Among thresholds satisfying the
        # safety target, maximize the number
        # of legitimate URLs directly allowed.
        selected = (
            eligible
            .sort_values(
                [
                    "legitimate_direct_allow_rate",
                    "stage2_rate",
                ],
                ascending=[
                    False,
                    True,
                ],
            )
            .iloc[0]
        )

        key = (
            f"max_{target:.3f}"
            .replace(".", "_")
        )

        selections[key] = {
            column: (
                int(value)
                if column
                in {
                    "direct_allow_total",
                    "direct_allow_legitimate",
                    "direct_allow_phishing",
                    "direct_block_total",
                    "direct_block_phishing",
                    "direct_block_legitimate",
                    "stage2_total",
                    "stage2_phishing",
                    "stage2_legitimate",
                }
                else float(value)
            )
            for column, value
            in selected.items()
        }

        print()
        print(
            f"Maximum phishing "
            f"direct-allow target: "
            f"{target:.1%}"
        )

        print(
            f"  DL review threshold: "
            f"{selected['dl_review_threshold']:.6f}"
        )

        print(
            f"  Direct allow: "
            f"{int(selected['direct_allow_total'])}"
        )

        print(
            f"    Legitimate: "
            f"{int(selected['direct_allow_legitimate'])}"
        )

        print(
            f"    Phishing:   "
            f"{int(selected['direct_allow_phishing'])}"
        )

        print(
            f"  Phishing leakage: "
            f"{selected['phishing_direct_allow_rate']:.4%}"
        )

        print(
            f"  Legitimate direct allow: "
            f"{selected['legitimate_direct_allow_rate']:.4%}"
        )

        print(
            f"  Direct block: "
            f"{int(selected['direct_block_total'])}"
        )

        print(
            f"    Phishing:   "
            f"{int(selected['direct_block_phishing'])}"
        )

        print(
            f"    Legitimate: "
            f"{int(selected['direct_block_legitimate'])}"
        )

        print(
            f"  Direct-block precision: "
            f"{selected['direct_block_precision']:.4%}"
        )

        print(
            f"  Stage-2 URLs: "
            f"{int(selected['stage2_total'])}"
        )

        print(
            f"  Stage-2 rate: "
            f"{selected['stage2_rate']:.4%}"
        )

    payload = {
        "version": "fusion-v1",
        "selection_dataset":
            "validation_v2.csv",

        "rf_policy": {
            "allow":
                "rf_probability < warn_threshold",
            "warn":
                "warn_threshold <= rf_probability < block_threshold",
            "block":
                "rf_probability >= block_threshold",
        },

        "dl_high_threshold":
            dl_high_threshold,

        "candidate_policies":
            selections,

        "proposed_runtime_structure": {
            "direct_allow":
                "RF allow AND DL probability below review threshold",

            "direct_block":
                "RF block AND DL probability at or above high-risk threshold",

            "stage2":
                "all remaining model combinations",
        },
    }

    SELECTED_PATH.write_text(
        json.dumps(
            payload,
            indent=2,
        ),
        encoding="utf-8",
    )

    print()
    print("=" * 72)
    print("Saved")
    print("=" * 72)

    print(OUTPUT_PATH)
    print(SELECTED_PATH)


if __name__ == "__main__":
    main()