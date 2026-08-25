from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parents[2]

RUNTIME_DIR = (
    PROJECT_ROOT
    / "ml"
    / "runtime"
)

MODEL_DIR = (
    PROJECT_ROOT
    / "ml"
    / "models"
    / "dl-v1"
)

sys.path.insert(
    0,
    str(RUNTIME_DIR),
)

from phishing_fusion_detector_v1 import (  # noqa: E402
    PhishingFusionDetectorV1,
)


TEST_PATH = (
    PROJECT_ROOT
    / "ml"
    / "data"
    / "splits"
    / "test_v2.csv"
)

EXPECTED_PATH = (
    MODEL_DIR
    / "fusion_test_predictions_v1.csv"
)

OUTPUT_PATH = (
    MODEL_DIR
    / "fusion_runtime_verification_v1.csv"
)

SUMMARY_PATH = (
    MODEL_DIR
    / "fusion_runtime_verification_v1.json"
)


RF_PROBABILITY_TOLERANCE = 1e-9
DL_PROBABILITY_TOLERANCE = 1e-4

DL_REVIEW_THRESHOLD = 0.034140
DL_HIGH_THRESHOLD = 0.959852


def dl_region(probability: float) -> str:
    if probability < DL_REVIEW_THRESHOLD:
        return "low"

    if probability >= DL_HIGH_THRESHOLD:
        return "high"

    return "review"


def main() -> None:
    print("=" * 72)
    print(
        "SecureSphere Fusion V1 "
        "- Production Runtime Verification"
    )
    print("=" * 72)

    test = pd.read_csv(
        TEST_PATH,
        dtype=str,
        keep_default_na=False,
    )

    expected = pd.read_csv(
        EXPECTED_PATH
    )

    if len(test) != len(expected):
        raise ValueError(
            "Test and frozen fusion prediction "
            "row counts differ."
        )

    expected_by_url = (
        expected
        .set_index("normalized_url")
    )

    detector = (
        PhishingFusionDetectorV1()
    )

    rows = []

    action_mismatches = 0
    rf_probability_mismatches = 0
    dl_probability_mismatches = 0
    dl_region_mismatches = 0

    max_rf_difference = 0.0
    max_dl_difference = 0.0

    for index, row in test.iterrows():
        url = str(
            row["url"]
        )

        normalized_url = str(
            row["normalized_url"]
        )

        if normalized_url not in expected_by_url.index:
            raise ValueError(
                "URL missing from frozen fusion "
                f"evaluation: {normalized_url}"
            )

        expected_row = (
            expected_by_url.loc[
                normalized_url
            ]
        )

        runtime = detector.detect(
            url
        )

        runtime_action = str(
            runtime["fusionAction"]
        )

        expected_action = str(
            expected_row["fusion_action"]
        )

        action_match = (
            runtime_action
            == expected_action
        )

        if not action_match:
            action_mismatches += 1

        runtime_rf_probability = float(
            runtime[
                "randomForest"
            ][
                "phishingProbability"
            ]
        )

        expected_rf_probability = float(
            expected_row[
                "rf_probability"
            ]
        )

        rf_difference = abs(
            runtime_rf_probability
            - expected_rf_probability
        )

        max_rf_difference = max(
            max_rf_difference,
            rf_difference,
        )

        rf_probability_match = (
            rf_difference
            <= RF_PROBABILITY_TOLERANCE
        )

        if not rf_probability_match:
            rf_probability_mismatches += 1

        runtime_dl_probability = float(
            runtime[
                "bilstm"
            ][
                "phishingProbability"
            ]
        )

        expected_dl_probability = float(
            expected_row[
                "dl_probability"
            ]
        )
        expected_dl_region = dl_region(
            expected_dl_probability
        )
        runtime_dl_region = dl_region(
            runtime_dl_probability
        )

        dl_region_match = (
            expected_dl_region
            == runtime_dl_region
        )
        if not dl_region_match:
            dl_region_mismatches += 1
        dl_difference = abs(
            runtime_dl_probability
            - expected_dl_probability
        )

        max_dl_difference = max(
            max_dl_difference,
            dl_difference,
        )

        dl_probability_match = (
            dl_difference
            <= DL_PROBABILITY_TOLERANCE
        )

        if not dl_probability_match:
            dl_probability_mismatches += 1

        rows.append(
            {
                "url": url,
                "normalized_url":
                    normalized_url,
                "label":
                    int(row["label"]),
                "expected_action":
                    expected_action,
                "runtime_action":
                    runtime_action,
                "action_match":
                    action_match,
                "expected_rf_probability":
                    expected_rf_probability,
                "runtime_rf_probability":
                    runtime_rf_probability,
                "rf_absolute_difference":
                    rf_difference,
                "expected_dl_probability":
                    expected_dl_probability,
                "runtime_dl_probability":
                    runtime_dl_probability,
                "dl_absolute_difference":
                    dl_difference,
                "expected_dl_region":
                    expected_dl_region,
                "runtime_dl_region":
                    runtime_dl_region,
                "dl_region_match":
                    dl_region_match,
            }
        )

        if (
            (index + 1) % 200
            == 0
        ):
            print(
                f"Checked "
                f"{index + 1}/"
                f"{len(test)}"
            )

    results = pd.DataFrame(
        rows
    )

    results.to_csv(
        OUTPUT_PATH,
        index=False,
    )

    runtime_counts = (
        results[
            "runtime_action"
        ]
        .value_counts()
        .to_dict()
    )

    expected_counts = (
        results[
            "expected_action"
        ]
        .value_counts()
        .to_dict()
    )
    passed = (
        action_mismatches == 0
        and
        rf_probability_mismatches == 0
        and
        dl_region_mismatches == 0
    )


    summary = {
        "version":
            "fusion-v1",

        "urls_tested":
            int(len(results)),

        "action_mismatches":
            int(action_mismatches),

        "rf_probability_mismatches":
            int(
                rf_probability_mismatches
            ),

        "dl_probability_mismatches":
            int(
                dl_probability_mismatches
            ),

        "maximum_rf_probability_difference":
            float(
                max_rf_difference
            ),

        "maximum_dl_probability_difference":
            float(
                max_dl_difference
            ),

        "expected_action_counts":
            expected_counts,

        "runtime_action_counts":
            runtime_counts,

        "runtime_verification_passed":
            bool(passed),
        "dl_region_mismatches":
            int(dl_region_mismatches),
    }

    SUMMARY_PATH.write_text(
        json.dumps(
            summary,
            indent=2,
        ),
        encoding="utf-8",
    )

    print()
    print("=" * 72)
    print("RUNTIME VERIFICATION RESULTS")
    print("=" * 72)

    print(
        f"URLs tested: "
        f"{len(results)}"
    )

    print(
        f"Fusion action mismatches: "
        f"{action_mismatches}"
    )

    print(
        f"RF probability mismatches: "
        f"{rf_probability_mismatches}"
    )

    print(
        f"DL probability mismatches: "
        f"{dl_probability_mismatches}"
    )

    print(
        "Maximum RF probability difference: "
        f"{max_rf_difference:.12f}"
    )

    print(
        "Maximum DL probability difference: "
        f"{max_dl_difference:.12f}"
    )

    print()
    print(
        "Expected actions:",
        expected_counts,
    )

    print(
        "Runtime actions:",
        runtime_counts,
    )
    print(
        f"DL risk-region mismatches: "
        f"{dl_region_mismatches}"
    )
    print()

    if passed:
        print(
            "Fusion V1 runtime verification: PASSED"
        )
    else:
        print(
            "Fusion V1 runtime verification: FAILED"
        )

        raise RuntimeError(
            "Production runtime does not exactly "
            "reproduce frozen Fusion V1 behavior."
        )

    print()
    print("Saved:")
    print(SUMMARY_PATH)
    print(OUTPUT_PATH)


if __name__ == "__main__":
    main()