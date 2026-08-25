from __future__ import annotations

import json
from pathlib import Path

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

THRESHOLDS_PATH = (
    MODEL_DIR / "thresholds_dl_v1.json"
)

OUTPUT_PATH = (
    MODEL_DIR / "evaluation_low_fpr_dl_v1.json"
)

PREDICTIONS_PATH = (
    MODEL_DIR / "test_predictions_low_fpr_dl_v1.csv"
)


BATCH_SIZE = 64


def main() -> None:
    device = torch.device(
        "cuda"
        if torch.cuda.is_available()
        else "cpu"
    )

    with THRESHOLDS_PATH.open(
        "r",
        encoding="utf-8",
    ) as file:
        threshold_payload = json.load(file)

    threshold = float(
        threshold_payload["low_fpr"]["threshold"]
    )

    print("=" * 65)
    print(
        "SecureSphere DL V1 "
        "- Locked Low-FPR Test Evaluation"
    )
    print("=" * 65)

    print()
    print(f"Device: {device}")
    print(
        f"Locked validation threshold: "
        f"{threshold:.6f}"
    )

    test_df = pd.read_csv(TEST_PATH)

    test_df["url"] = (
        test_df["url"]
        .fillna("")
        .astype(str)
        .str.strip()
    )

    test_df["label"] = pd.to_numeric(
        test_df["label"],
        errors="raise",
    ).astype(int)

    vocabulary, max_length = load_vocabulary(
        VOCABULARY_PATH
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

    dataset = URLPhishingDatasetV1(
        test_df["url"],
        test_df["label"],
        vocabulary,
        max_length,
    )

    loader = DataLoader(
        dataset,
        batch_size=BATCH_SIZE,
        shuffle=False,
        num_workers=0,
    )

    labels = []
    probabilities = []

    with torch.no_grad():
        for batch in loader:
            sequences = batch[
                "sequence"
            ].to(device)

            lengths = batch["length"]

            logits = model(
                sequences,
                lengths,
            )

            probs = torch.sigmoid(
                logits
            )

            probabilities.extend(
                probs.cpu().tolist()
            )

            labels.extend(
                batch["label"]
                .int()
                .tolist()
            )

    predictions = [
        1 if p >= threshold else 0
        for p in probabilities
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
        if tn + fp
        else 0.0
    )

    fpr = (
        fp / (fp + tn)
        if fp + tn
        else 0.0
    )

    fnr = (
        fn / (fn + tp)
        if fn + tp
        else 0.0
    )

    metrics = {
        "version": "dl-v1",
        "threshold_source": (
            "validation-selected-low-fpr"
        ),
        "threshold": threshold,
        "accuracy": float(accuracy),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "roc_auc": float(roc_auc),
        "pr_auc": float(pr_auc),
        "brier_score": float(brier),
        "specificity": float(
            specificity
        ),
        "false_positive_rate": float(
            fpr
        ),
        "false_negative_rate": float(
            fnr
        ),
        "confusion_matrix": {
            "true_negative": int(tn),
            "false_positive": int(fp),
            "false_negative": int(fn),
            "true_positive": int(tp),
        },
    }

    with OUTPUT_PATH.open(
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            metrics,
            file,
            indent=2,
        )

    output_df = test_df.copy()

    output_df[
        "dl_phishing_probability"
    ] = probabilities

    output_df[
        "dl_prediction"
    ] = predictions

    output_df.to_csv(
        PREDICTIONS_PATH,
        index=False,
    )

    print()
    print("=" * 65)
    print("LOCKED THRESHOLD TEST RESULTS")
    print("=" * 65)

    print(
        f"Accuracy:    {accuracy:.6f}"
    )
    print(
        f"Precision:   {precision:.6f}"
    )
    print(
        f"Recall:      {recall:.6f}"
    )
    print(
        f"F1:          {f1:.6f}"
    )
    print(
        f"ROC-AUC:     {roc_auc:.6f}"
    )
    print(
        f"PR-AUC:      {pr_auc:.6f}"
    )
    print(
        f"Specificity: {specificity:.6f}"
    )
    print(
        f"FPR:         {fpr:.6f}"
    )
    print(
        f"FNR:         {fnr:.6f}"
    )

    print()
    print("Confusion matrix:")
    print(f"  TN: {tn}")
    print(f"  FP: {fp}")
    print(f"  FN: {fn}")
    print(f"  TP: {tp}")

    print()
    print("Saved:")
    print(OUTPUT_PATH)


if __name__ == "__main__":
    main()