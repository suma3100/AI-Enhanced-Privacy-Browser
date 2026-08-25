from __future__ import annotations

import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from torch.utils.data import DataLoader

from bilstm_model_v1 import PhishingBiLSTMV1
from dl_url_utils import load_vocabulary
from url_dataset_v1 import URLPhishingDatasetV1


PROJECT_ROOT = Path(__file__).resolve().parents[2]

SPLITS_DIR = PROJECT_ROOT / "ml" / "data" / "splits"
MODEL_DIR = PROJECT_ROOT / "ml" / "models" / "dl-v1"

TEST_PATH = SPLITS_DIR / "test_v2.csv"

VOCABULARY_PATH = (
    MODEL_DIR / "char_vocabulary_v1.json"
)

MODEL_PATH = (
    MODEL_DIR / "phishing_bilstm_v1.pt"
)

METRICS_PATH = (
    MODEL_DIR / "evaluation_metrics_dl_v1.json"
)

PREDICTIONS_PATH = (
    MODEL_DIR / "test_predictions_dl_v1.csv"
)

FALSE_POSITIVES_PATH = (
    MODEL_DIR / "false_positives_dl_v1.csv"
)

FALSE_NEGATIVES_PATH = (
    MODEL_DIR / "false_negatives_dl_v1.csv"
)


BATCH_SIZE = 64

# Important:
# This is NOT tuned on the test set.
DEFAULT_THRESHOLD = 0.50


def load_test_dataframe() -> pd.DataFrame:
    df = pd.read_csv(TEST_PATH)

    required = {
        "url",
        "label",
    }

    missing = required - set(df.columns)

    if missing:
        raise ValueError(
            f"Test split missing columns: "
            f"{sorted(missing)}"
        )

    df = df.copy()

    df["url"] = (
        df["url"]
        .fillna("")
        .astype(str)
        .str.strip()
    )

    df["label"] = pd.to_numeric(
        df["label"],
        errors="raise",
    ).astype(int)

    return df


def main() -> None:
    device = torch.device(
        "cuda"
        if torch.cuda.is_available()
        else "cpu"
    )

    print("=" * 65)
    print(
        "SecureSphere Deep Learning V1 "
        "- Test Evaluation"
    )
    print("=" * 65)

    print()
    print(f"Device: {device}")

    if device.type == "cuda":
        print(
            "GPU:",
            torch.cuda.get_device_name(0),
        )

    test_df = load_test_dataframe()

    vocabulary, max_url_length = (
        load_vocabulary(
            VOCABULARY_PATH
        )
    )

    checkpoint = torch.load(
        MODEL_PATH,
        map_location=device,
        weights_only=False,
    )

    model = PhishingBiLSTMV1(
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

    model.load_state_dict(
        checkpoint["model_state_dict"]
    )

    model.eval()

    print()
    print(
        f"Loaded checkpoint: "
        f"epoch {checkpoint['best_epoch']}"
    )

    print(
        f"Best validation loss: "
        f"{checkpoint['best_validation_loss']:.6f}"
    )

    print(
        f"Test URLs: "
        f"{len(test_df)}"
    )

    print(
        f"Threshold: "
        f"{DEFAULT_THRESHOLD:.2f}"
    )

    dataset = URLPhishingDatasetV1(
        test_df["url"],
        test_df["label"],
        vocabulary,
        max_url_length,
    )

    loader = DataLoader(
        dataset,
        batch_size=BATCH_SIZE,
        shuffle=False,
        num_workers=0,
        pin_memory=(
            device.type == "cuda"
        ),
    )

    probabilities: list[float] = []
    labels: list[int] = []

    if device.type == "cuda":
        torch.cuda.synchronize()

    inference_start = time.perf_counter()

    with torch.no_grad():
        for batch in loader:
            sequences = batch["sequence"].to(
                device,
                non_blocking=True,
            )

            lengths = batch["length"]

            logits = model(
                sequences,
                lengths,
            )

            batch_probabilities = (
                torch.sigmoid(logits)
            )

            probabilities.extend(
                batch_probabilities
                .detach()
                .cpu()
                .tolist()
            )

            labels.extend(
                batch["label"]
                .int()
                .tolist()
            )

    if device.type == "cuda":
        torch.cuda.synchronize()

    inference_seconds = (
        time.perf_counter()
        - inference_start
    )

    predictions = [
        1
        if probability >= DEFAULT_THRESHOLD
        else 0
        for probability in probabilities
    ]

    tn, fp, fn, tp = confusion_matrix(
        labels,
        predictions,
        labels=[0, 1],
    ).ravel()

    accuracy = accuracy_score(
        labels,
        predictions,
    )

    precision = precision_score(
        labels,
        predictions,
        zero_division=0,
    )

    recall = recall_score(
        labels,
        predictions,
        zero_division=0,
    )

    f1 = f1_score(
        labels,
        predictions,
        zero_division=0,
    )

    roc_auc = roc_auc_score(
        labels,
        probabilities,
    )

    pr_auc = average_precision_score(
        labels,
        probabilities,
    )

    brier = brier_score_loss(
        labels,
        probabilities,
    )

    specificity = (
        tn / (tn + fp)
        if (tn + fp)
        else 0.0
    )

    false_positive_rate = (
        fp / (fp + tn)
        if (fp + tn)
        else 0.0
    )

    false_negative_rate = (
        fn / (fn + tp)
        if (fn + tp)
        else 0.0
    )

    average_latency_ms = (
        inference_seconds
        / len(test_df)
        * 1000
    )

    metrics = {
        "version": "dl-v1",
        "model": (
            "SecureSphere URL BiLSTM V1"
        ),
        "checkpoint_epoch": int(
            checkpoint["best_epoch"]
        ),
        "threshold": (
            DEFAULT_THRESHOLD
        ),
        "test_rows": int(
            len(test_df)
        ),
        "accuracy": float(
            accuracy
        ),
        "precision": float(
            precision
        ),
        "recall": float(
            recall
        ),
        "f1": float(
            f1
        ),
        "roc_auc": float(
            roc_auc
        ),
        "pr_auc": float(
            pr_auc
        ),
        "brier_score": float(
            brier
        ),
        "specificity": float(
            specificity
        ),
        "false_positive_rate": float(
            false_positive_rate
        ),
        "false_negative_rate": float(
            false_negative_rate
        ),
        "confusion_matrix": {
            "true_negative": int(tn),
            "false_positive": int(fp),
            "false_negative": int(fn),
            "true_positive": int(tp),
        },
        "inference": {
            "device": str(device),
            "total_seconds": float(
                inference_seconds
            ),
            "average_ms_per_url_batched": (
                float(
                    average_latency_ms
                )
            ),
        },
    }

    output_df = test_df.copy()

    output_df[
        "dl_phishing_probability"
    ] = probabilities

    output_df[
        "dl_prediction"
    ] = predictions

    output_df[
        "dl_correct"
    ] = (
        output_df["label"]
        == output_df["dl_prediction"]
    )

    output_df.to_csv(
        PREDICTIONS_PATH,
        index=False,
    )

    false_positives = (
        output_df[
            (output_df["label"] == 0)
            & (
                output_df[
                    "dl_prediction"
                ]
                == 1
            )
        ]
        .sort_values(
            "dl_phishing_probability",
            ascending=False,
        )
    )

    false_negatives = (
        output_df[
            (output_df["label"] == 1)
            & (
                output_df[
                    "dl_prediction"
                ]
                == 0
            )
        ]
        .sort_values(
            "dl_phishing_probability",
            ascending=True,
        )
    )

    false_positives.to_csv(
        FALSE_POSITIVES_PATH,
        index=False,
    )

    false_negatives.to_csv(
        FALSE_NEGATIVES_PATH,
        index=False,
    )

    with METRICS_PATH.open(
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            metrics,
            file,
            indent=2,
        )

    print()
    print("=" * 65)
    print("TEST RESULTS")
    print("=" * 65)

    print(
        f"Accuracy:      "
        f"{accuracy:.6f}"
    )

    print(
        f"Precision:     "
        f"{precision:.6f}"
    )

    print(
        f"Recall:        "
        f"{recall:.6f}"
    )

    print(
        f"F1:            "
        f"{f1:.6f}"
    )

    print(
        f"ROC-AUC:       "
        f"{roc_auc:.6f}"
    )

    print(
        f"PR-AUC:        "
        f"{pr_auc:.6f}"
    )

    print(
        f"Brier score:   "
        f"{brier:.6f}"
    )

    print(
        f"Specificity:   "
        f"{specificity:.6f}"
    )

    print(
        f"FPR:           "
        f"{false_positive_rate:.6f}"
    )

    print(
        f"FNR:           "
        f"{false_negative_rate:.6f}"
    )

    print()

    print("Confusion matrix:")
    print(
        f"  TN: {tn}"
    )
    print(
        f"  FP: {fp}"
    )
    print(
        f"  FN: {fn}"
    )
    print(
        f"  TP: {tp}"
    )

    print()

    print(
        f"Total inference time: "
        f"{inference_seconds:.4f}s"
    )

    print(
        f"Average batched latency: "
        f"{average_latency_ms:.4f} ms/URL"
    )

    print()

    print(
        f"False positives saved: "
        f"{len(false_positives)}"
    )

    print(
        f"False negatives saved: "
        f"{len(false_negatives)}"
    )

    print()

    print(
        "Evaluation metrics:"
    )
    print(METRICS_PATH)

    print()

    print(
        "Predictions:"
    )
    print(PREDICTIONS_PATH)


if __name__ == "__main__":
    main()