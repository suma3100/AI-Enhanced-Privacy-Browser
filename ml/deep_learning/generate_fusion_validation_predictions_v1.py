from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import pandas as pd
import torch
from torch.utils.data import DataLoader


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

from bilstm_model_v1 import PhishingBiLSTMV1
from dl_url_utils import load_vocabulary
from url_dataset_v1 import URLPhishingDatasetV1


SPLITS_DIR = (
    PROJECT_ROOT
    / "ml"
    / "data"
    / "splits"
)

RF_MODEL_DIR = (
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


VALIDATION_PATH = (
    SPLITS_DIR
    / "validation_v2.csv"
)

RF_MODEL_PATH = (
    RF_MODEL_DIR
    / "phishing_model_v2.joblib"
)

RF_THRESHOLDS_PATH = (
    RF_MODEL_DIR
    / "thresholds_v2.json"
)

DL_MODEL_PATH = (
    DL_MODEL_DIR
    / "phishing_bilstm_v1.pt"
)

DL_VOCABULARY_PATH = (
    DL_MODEL_DIR
    / "char_vocabulary_v1.json"
)

DL_THRESHOLDS_PATH = (
    DL_MODEL_DIR
    / "thresholds_dl_v1.json"
)

OUTPUT_PATH = (
    DL_MODEL_DIR
    / "fusion_validation_predictions_v1.csv"
)


BATCH_SIZE = 64


def rf_decision(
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
        "SecureSphere Fusion V1 "
        "- Validation Prediction Generation"
    )
    print("=" * 70)

    validation = pd.read_csv(
        VALIDATION_PATH,
        dtype=str,
        keep_default_na=False,
    )

    validation["label"] = (
        validation["label"]
        .astype(int)
    )

    print()
    print(
        f"Validation URLs: "
        f"{len(validation)}"
    )

    # -----------------------------------------------------
    # Random Forest V2
    # -----------------------------------------------------

    rf_model = joblib.load(
        RF_MODEL_PATH
    )

    rf_thresholds = json.loads(
        RF_THRESHOLDS_PATH.read_text(
            encoding="utf-8"
        )
    )

    rf_warn = float(
        rf_thresholds["warn_threshold"]
    )

    rf_block = float(
        rf_thresholds["block_threshold"]
    )

    rf_features = extract_features(
        validation
    )

    rf_probabilities = (
        rf_model.predict_proba(
            rf_features
        )[:, 1]
    )

    rf_decisions = [
        rf_decision(
            float(probability),
            rf_warn,
            rf_block,
        )
        for probability
        in rf_probabilities
    ]

    # -----------------------------------------------------
    # BiLSTM V1
    # -----------------------------------------------------

    device = torch.device(
        "cuda"
        if torch.cuda.is_available()
        else "cpu"
    )

    vocabulary, max_length = (
        load_vocabulary(
            DL_VOCABULARY_PATH
        )
    )

    checkpoint = torch.load(
        DL_MODEL_PATH,
        map_location=device,
        weights_only=False,
    )

    dl_model = PhishingBiLSTMV1(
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
    ).to(device)

    dl_model.load_state_dict(
        checkpoint[
            "model_state_dict"
        ]
    )

    dl_model.eval()

    dataset = URLPhishingDatasetV1(
        validation["url"],
        validation["label"],
        vocabulary,
        max_length,
    )

    loader = DataLoader(
        dataset,
        batch_size=BATCH_SIZE,
        shuffle=False,
        num_workers=0,
    )

    dl_probabilities: list[float] = []

    with torch.no_grad():
        for batch in loader:
            sequences = (
                batch["sequence"]
                .to(device)
            )

            lengths = batch["length"]

            logits = dl_model(
                sequences,
                lengths,
            )

            probabilities = (
                torch.sigmoid(
                    logits
                )
            )

            dl_probabilities.extend(
                probabilities
                .cpu()
                .tolist()
            )

    dl_thresholds = json.loads(
        DL_THRESHOLDS_PATH.read_text(
            encoding="utf-8"
        )
    )

    dl_high = float(
        dl_thresholds[
            "low_fpr"
        ]["threshold"]
    )

    # -----------------------------------------------------
    # Save aligned predictions
    # -----------------------------------------------------

    output = pd.DataFrame(
        {
            "url": validation["url"],
            "normalized_url": (
                validation[
                    "normalized_url"
                ]
            ),
            "label": validation["label"],
            "class_name": (
                validation["class_name"]
            ),
            "source": validation["source"],
            "registered_domain": (
                validation[
                    "registered_domain"
                ]
            ),
            "rf_probability": (
                rf_probabilities
            ),
            "rf_decision": (
                rf_decisions
            ),
            "dl_probability": (
                dl_probabilities
            ),
        }
    )

    output.to_csv(
        OUTPUT_PATH,
        index=False,
    )

    print()
    print("RF V2")
    print(
        f"  Warn threshold:  "
        f"{rf_warn:.6f}"
    )
    print(
        f"  Block threshold: "
        f"{rf_block:.6f}"
    )

    print()
    print("BiLSTM V1")
    print(
        f"  High-risk threshold: "
        f"{dl_high:.6f}"
    )

    print()
    print(
        f"RF allow: "
        f"{(output['rf_decision'] == 'allow').sum()}"
    )
    print(
        f"RF warn:  "
        f"{(output['rf_decision'] == 'warn').sum()}"
    )
    print(
        f"RF block: "
        f"{(output['rf_decision'] == 'block').sum()}"
    )

    print()
    print(
        "BiLSTM >= high-risk threshold: "
        f"{(output['dl_probability'] >= dl_high).sum()}"
    )

    print()
    print(
        "Aligned validation predictions saved:"
    )
    print(OUTPUT_PATH)


if __name__ == "__main__":
    main()