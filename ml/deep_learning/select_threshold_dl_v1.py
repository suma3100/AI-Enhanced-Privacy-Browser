from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import torch
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from torch.utils.data import DataLoader

from bilstm_model_v1 import PhishingBiLSTMV1
from dl_url_utils import load_vocabulary
from url_dataset_v1 import URLPhishingDatasetV1


PROJECT_ROOT = Path(__file__).resolve().parents[2]

SPLITS_DIR = PROJECT_ROOT / "ml" / "data" / "splits"
MODEL_DIR = PROJECT_ROOT / "ml" / "models" / "dl-v1"

VALIDATION_PATH = SPLITS_DIR / "validation_v2.csv"

VOCABULARY_PATH = (
    MODEL_DIR / "char_vocabulary_v1.json"
)

MODEL_PATH = (
    MODEL_DIR / "phishing_bilstm_v1.pt"
)

ANALYSIS_PATH = (
    MODEL_DIR / "threshold_analysis_dl_v1.csv"
)

THRESHOLDS_PATH = (
    MODEL_DIR / "thresholds_dl_v1.json"
)

BATCH_SIZE = 64

# SecureSphere should not accept the current ~10% FPR.
TARGET_FPR = 0.02


def main() -> None:
    device = torch.device(
        "cuda"
        if torch.cuda.is_available()
        else "cpu"
    )

    df = pd.read_csv(VALIDATION_PATH)

    vocabulary, max_length = load_vocabulary(
        VOCABULARY_PATH
    )

    checkpoint = torch.load(
        MODEL_PATH,
        map_location=device,
        weights_only=False,
    )

    model = PhishingBiLSTMV1(
        vocabulary_size=checkpoint[
            "vocabulary_size"
        ],
        embedding_dim=checkpoint[
            "embedding_dim"
        ],
        hidden_size=checkpoint[
            "hidden_size"
        ],
        dense_size=checkpoint[
            "dense_size"
        ],
        dropout=checkpoint[
            "dropout"
        ],
    ).to(device)

    model.load_state_dict(
        checkpoint["model_state_dict"]
    )

    model.eval()

    dataset = URLPhishingDatasetV1(
        df["url"],
        df["label"],
        vocabulary,
        max_length,
    )

    loader = DataLoader(
        dataset,
        batch_size=BATCH_SIZE,
        shuffle=False,
        num_workers=0,
    )

    probabilities = []
    labels = []

    with torch.no_grad():
        for batch in loader:
            sequences = batch[
                "sequence"
            ].to(device)

            lengths = batch[
                "length"
            ]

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

    thresholds = sorted(
        set(
            round(value, 6)
            for value in probabilities
        )
    )

    rows = []

    for threshold in thresholds:
        predictions = [
            1 if probability >= threshold else 0
            for probability in probabilities
        ]

        tn, fp, fn, tp = confusion_matrix(
            labels,
            predictions,
            labels=[0, 1],
        ).ravel()

        fpr = (
            fp / (fp + tn)
            if fp + tn
            else 0.0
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

        rows.append(
            {
                "threshold": threshold,
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "fpr": fpr,
                "tn": int(tn),
                "fp": int(fp),
                "fn": int(fn),
                "tp": int(tp),
            }
        )

    results = pd.DataFrame(rows)

    best_f1 = (
        results
        .sort_values(
            ["f1", "fpr"],
            ascending=[False, True],
        )
        .iloc[0]
    )

    low_fpr_candidates = results[
        results["fpr"] <= TARGET_FPR
    ]

    if low_fpr_candidates.empty:
        raise RuntimeError(
            "No threshold satisfied target FPR."
        )

    low_fpr = (
        low_fpr_candidates
        .sort_values(
            ["recall", "f1", "fpr"],
            ascending=[
                False,
                False,
                True,
            ],
        )
        .iloc[0]
    )

    results.to_csv(
        ANALYSIS_PATH,
        index=False,
    )

    payload = {
        "version": "dl-v1",
        "selection_dataset": "validation_v2.csv",
        "target_fpr": TARGET_FPR,
        "best_f1": {
            key: float(value)
            for key, value
            in best_f1.items()
        },
        "low_fpr": {
            key: float(value)
            for key, value
            in low_fpr.items()
        },
    }

    with THRESHOLDS_PATH.open(
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            payload,
            file,
            indent=2,
        )

    print("=" * 65)
    print("SecureSphere DL V1 Threshold Selection")
    print("=" * 65)

    print()
    print("Best validation F1 threshold")
    print(
        f"Threshold: {best_f1['threshold']:.6f}"
    )
    print(
        f"Precision: {best_f1['precision']:.6f}"
    )
    print(
        f"Recall:    {best_f1['recall']:.6f}"
    )
    print(
        f"F1:        {best_f1['f1']:.6f}"
    )
    print(
        f"FPR:       {best_f1['fpr']:.6f}"
    )

    print()
    print(
        f"Low-FPR threshold "
        f"(target <= {TARGET_FPR:.2%})"
    )

    print(
        f"Threshold: {low_fpr['threshold']:.6f}"
    )
    print(
        f"Precision: {low_fpr['precision']:.6f}"
    )
    print(
        f"Recall:    {low_fpr['recall']:.6f}"
    )
    print(
        f"F1:        {low_fpr['f1']:.6f}"
    )
    print(
        f"FPR:       {low_fpr['fpr']:.6f}"
    )
    print(
        f"FP:        {int(low_fpr['fp'])}"
    )
    print(
        f"FN:        {int(low_fpr['fn'])}"
    )

    print()
    print("Saved:")
    print(THRESHOLDS_PATH)


if __name__ == "__main__":
    main()