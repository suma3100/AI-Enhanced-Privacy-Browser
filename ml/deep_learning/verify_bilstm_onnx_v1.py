from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import onnxruntime as ort
import pandas as pd
import torch

from bilstm_model_v1 import PhishingBiLSTMV1
from dl_url_utils import (
    encode_url,
    load_vocabulary,
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]

MODEL_DIR = (
    PROJECT_ROOT
    / "ml"
    / "models"
    / "dl-v1"
)

VALIDATION_PATH = (
    PROJECT_ROOT
    / "ml"
    / "data"
    / "splits"
    / "validation_v2.csv"
)

PYTORCH_MODEL_PATH = (
    MODEL_DIR
    / "phishing_bilstm_v1.pt"
)

ONNX_MODEL_PATH = (
    MODEL_DIR
    / "phishing_bilstm_v1.onnx"
)

VOCABULARY_PATH = (
    MODEL_DIR
    / "char_vocabulary_v1.json"
)

FUSION_POLICY_PATH = (
    MODEL_DIR
    / "fusion_policy_selected_v1.json"
)

OUTPUT_PATH = (
    MODEL_DIR
    / "onnx_equivalence_v1.json"
)

DETAILS_PATH = (
    MODEL_DIR
    / "onnx_equivalence_predictions_v1.csv"
)


# Small floating-point differences between
# PyTorch and ONNX Runtime are acceptable.
MAX_ALLOWED_DIFFERENCE = 1e-4


def probability_region(
    probability: float,
    review_threshold: float,
    high_threshold: float,
) -> str:
    if probability < review_threshold:
        return "low"

    if probability >= high_threshold:
        return "high"

    return "review"


def main() -> None:
    print("=" * 72)
    print(
        "SecureSphere BiLSTM V1 "
        "- PyTorch vs ONNX Verification"
    )
    print("=" * 72)

    validation = pd.read_csv(
        VALIDATION_PATH
    )

    vocabulary, max_length = load_vocabulary(
        VOCABULARY_PATH
    )

    # -----------------------------------------------------
    # Load PyTorch reference model on CPU
    # -----------------------------------------------------

    checkpoint = torch.load(
        PYTORCH_MODEL_PATH,
        map_location="cpu",
        weights_only=False,
    )

    pytorch_model = PhishingBiLSTMV1(
        vocabulary_size=int(
            checkpoint["vocabulary_size"]
        ),
        embedding_dim=int(
            checkpoint["embedding_dim"]
        ),
        hidden_size=int(
            checkpoint["hidden_size"]
        ),
        dense_size=int(
            checkpoint["dense_size"]
        ),
        dropout=float(
            checkpoint["dropout"]
        ),
    )

    pytorch_model.load_state_dict(
        checkpoint["model_state_dict"]
    )

    pytorch_model.eval()

    # -----------------------------------------------------
    # Load ONNX deployment model
    # -----------------------------------------------------

    session = ort.InferenceSession(
        str(ONNX_MODEL_PATH),
        providers=[
            "CPUExecutionProvider"
        ],
    )

    input_name = (
        session.get_inputs()[0].name
    )

    output_name = (
        session.get_outputs()[0].name
    )

    # -----------------------------------------------------
    # Frozen Fusion V1 thresholds
    # -----------------------------------------------------

    fusion_policy = json.loads(
        FUSION_POLICY_PATH.read_text(
            encoding="utf-8"
        )
    )

    review_threshold = float(
        fusion_policy[
            "bilstm"
        ]["review_threshold"]
    )

    high_threshold = float(
        fusion_policy[
            "bilstm"
        ]["high_risk_threshold"]
    )

    print()
    print(
        f"Validation URLs: "
        f"{len(validation)}"
    )

    print(
        f"Vocabulary size: "
        f"{len(vocabulary)}"
    )

    print(
        f"Maximum URL length: "
        f"{max_length}"
    )

    print(
        f"Review threshold: "
        f"{review_threshold:.6f}"
    )

    print(
        f"High-risk threshold: "
        f"{high_threshold:.6f}"
    )

    print()

    rows = []

    differences = []

    region_mismatches = 0

    with torch.no_grad():
        for index, row in validation.iterrows():
            url = str(row["url"])

            encoded, sequence_length = encode_url(
                url,
                vocabulary,
                max_length=max_length,
            )

            if sequence_length <= 0:
                raise ValueError(
                    f"Zero-length URL at row {index}."
                )

            # ---------------------------------------------
            # PyTorch reference inference
            #
            # Uses original padded input + actual length.
            # ---------------------------------------------

            pytorch_sequence = torch.tensor(
                [encoded],
                dtype=torch.long,
            )

            pytorch_length = torch.tensor(
                [sequence_length],
                dtype=torch.long,
            )

            pytorch_logit = pytorch_model(
                pytorch_sequence,
                pytorch_length,
            )

            pytorch_probability = float(
                torch.sigmoid(
                    pytorch_logit
                )[0].item()
            )

            # ---------------------------------------------
            # ONNX deployment inference
            #
            # Remove padding and give ONNX only the
            # actual character sequence.
            # ---------------------------------------------

            onnx_sequence = np.asarray(
                [
                    encoded[
                        :sequence_length
                    ]
                ],
                dtype=np.int64,
            )

            onnx_output = session.run(
                [output_name],
                {
                    input_name:
                        onnx_sequence
                },
            )[0]

            onnx_logit = float(
                np.asarray(
                    onnx_output
                ).reshape(-1)[0]
            )

            onnx_probability = float(
                1.0
                / (
                    1.0
                    + np.exp(
                        -onnx_logit
                    )
                )
            )

            difference = abs(
                pytorch_probability
                - onnx_probability
            )

            differences.append(
                difference
            )

            pytorch_region = (
                probability_region(
                    pytorch_probability,
                    review_threshold,
                    high_threshold,
                )
            )

            onnx_region = (
                probability_region(
                    onnx_probability,
                    review_threshold,
                    high_threshold,
                )
            )

            region_match = (
                pytorch_region
                == onnx_region
            )

            if not region_match:
                region_mismatches += 1

            rows.append(
                {
                    "url": url,
                    "label": int(
                        row["label"]
                    ),
                    "pytorch_probability":
                        pytorch_probability,
                    "onnx_probability":
                        onnx_probability,
                    "absolute_difference":
                        difference,
                    "pytorch_region":
                        pytorch_region,
                    "onnx_region":
                        onnx_region,
                    "region_match":
                        region_match,
                }
            )

    maximum_difference = float(
        max(differences)
    )

    mean_difference = float(
        np.mean(differences)
    )

    median_difference = float(
        np.median(differences)
    )

    passed = (
        maximum_difference
        <= MAX_ALLOWED_DIFFERENCE
        and region_mismatches == 0
    )

    results = {
        "version": "dl-v1",
        "urls_tested": int(
            len(validation)
        ),
        "providers": (
            session.get_providers()
        ),
        "maximum_allowed_difference":
            MAX_ALLOWED_DIFFERENCE,
        "maximum_absolute_difference":
            maximum_difference,
        "mean_absolute_difference":
            mean_difference,
        "median_absolute_difference":
            median_difference,
        "threshold_region_mismatches":
            int(region_mismatches),
        "equivalence_passed":
            bool(passed),
    }

    pd.DataFrame(
        rows
    ).to_csv(
        DETAILS_PATH,
        index=False,
    )

    OUTPUT_PATH.write_text(
        json.dumps(
            results,
            indent=2,
        ),
        encoding="utf-8",
    )

    print("=" * 72)
    print("EQUIVALENCE RESULTS")
    print("=" * 72)

    print()
    print(
        f"URLs tested: "
        f"{len(validation)}"
    )

    print(
        f"Maximum absolute difference: "
        f"{maximum_difference:.10f}"
    )

    print(
        f"Mean absolute difference:    "
        f"{mean_difference:.10f}"
    )

    print(
        f"Median absolute difference:  "
        f"{median_difference:.10f}"
    )

    print(
        f"Threshold-region mismatches: "
        f"{region_mismatches}"
    )

    print()

    if passed:
        print(
            "PyTorch ↔ ONNX equivalence: PASSED"
        )
    else:
        print(
            "PyTorch ↔ ONNX equivalence: FAILED"
        )

        raise RuntimeError(
            "ONNX deployment model does not "
            "sufficiently match the PyTorch model."
        )

    print()
    print("Saved:")
    print(OUTPUT_PATH)
    print(DETAILS_PATH)


if __name__ == "__main__":
    main()