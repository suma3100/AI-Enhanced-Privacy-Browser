from __future__ import annotations

import json
import random
import time
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
)
from torch import nn
from torch.utils.data import DataLoader

from bilstm_model_v1 import (
    PhishingBiLSTMV1,
    count_trainable_parameters,
)
from dl_url_utils import load_vocabulary
from url_dataset_v1 import URLPhishingDatasetV1


# ---------------------------------------------------------
# Paths
# ---------------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[2]

SPLITS_DIR = PROJECT_ROOT / "ml" / "data" / "splits"
MODEL_DIR = PROJECT_ROOT / "ml" / "models" / "dl-v1"

TRAIN_PATH = SPLITS_DIR / "train_v2.csv"
VALIDATION_PATH = SPLITS_DIR / "validation_v2.csv"

VOCABULARY_PATH = (
    MODEL_DIR / "char_vocabulary_v1.json"
)

MODEL_PATH = (
    MODEL_DIR / "phishing_bilstm_v1.pt"
)

HISTORY_PATH = (
    MODEL_DIR / "training_history_dl_v1.json"
)

METADATA_PATH = (
    MODEL_DIR / "model_metadata_dl_v1.json"
)


# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------

RANDOM_SEED = 42

EMBEDDING_DIM = 64
HIDDEN_SIZE = 64
DENSE_SIZE = 32
DROPOUT = 0.30

BATCH_SIZE = 64
LEARNING_RATE = 0.001

MAX_EPOCHS = 30
EARLY_STOPPING_PATIENCE = 4

GRADIENT_CLIP_NORM = 1.0

DEFAULT_THRESHOLD = 0.50


def set_random_seed(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)

    torch.manual_seed(seed)

    if torch.cuda.is_available():
        torch.cuda.manual_seed(seed)
        torch.cuda.manual_seed_all(seed)

    # Reproducibility is more important than
    # maximum training speed for this experiment.
    if torch.backends.cudnn.is_available():
        torch.backends.cudnn.deterministic = True
        torch.backends.cudnn.benchmark = False


def load_dataframe(path: Path) -> pd.DataFrame:
    df = pd.read_csv(path)

    required = {"url", "label"}

    missing = required - set(df.columns)

    if missing:
        raise ValueError(
            f"{path.name} missing columns: "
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

    if df["url"].eq("").any():
        raise ValueError(
            f"{path.name} contains empty URLs."
        )

    invalid_labels = (
        set(df["label"].unique()) - {0, 1}
    )

    if invalid_labels:
        raise ValueError(
            f"{path.name} contains invalid labels: "
            f"{sorted(invalid_labels)}"
        )

    return df


def calculate_metrics(
    labels: list[int],
    probabilities: list[float],
    threshold: float = DEFAULT_THRESHOLD,
) -> dict[str, float]:
    predictions = [
        1 if probability >= threshold else 0
        for probability in probabilities
    ]

    return {
        "accuracy": float(
            accuracy_score(
                labels,
                predictions,
            )
        ),
        "precision": float(
            precision_score(
                labels,
                predictions,
                zero_division=0,
            )
        ),
        "recall": float(
            recall_score(
                labels,
                predictions,
                zero_division=0,
            )
        ),
        "f1": float(
            f1_score(
                labels,
                predictions,
                zero_division=0,
            )
        ),
    }


def run_training_epoch(
    model: nn.Module,
    loader: DataLoader,
    optimizer: torch.optim.Optimizer,
    criterion: nn.Module,
    device: torch.device,
) -> float:
    model.train()

    total_loss = 0.0
    total_samples = 0

    for batch in loader:
        sequences = batch["sequence"].to(
            device,
            non_blocking=True,
        )

        lengths = batch["length"]

        labels = batch["label"].to(
            device,
            non_blocking=True,
        )

        optimizer.zero_grad(
            set_to_none=True
        )

        logits = model(
            sequences,
            lengths,
        )

        loss = criterion(
            logits,
            labels,
        )

        loss.backward()

        torch.nn.utils.clip_grad_norm_(
            model.parameters(),
            GRADIENT_CLIP_NORM,
        )

        optimizer.step()

        batch_size = labels.size(0)

        total_loss += (
            loss.item() * batch_size
        )

        total_samples += batch_size

    return total_loss / total_samples


@torch.no_grad()
def run_validation(
    model: nn.Module,
    loader: DataLoader,
    criterion: nn.Module,
    device: torch.device,
) -> tuple[
    float,
    list[int],
    list[float],
]:
    model.eval()

    total_loss = 0.0
    total_samples = 0

    all_labels: list[int] = []
    all_probabilities: list[float] = []

    for batch in loader:
        sequences = batch["sequence"].to(
            device,
            non_blocking=True,
        )

        lengths = batch["length"]

        labels = batch["label"].to(
            device,
            non_blocking=True,
        )

        logits = model(
            sequences,
            lengths,
        )

        loss = criterion(
            logits,
            labels,
        )

        probabilities = torch.sigmoid(
            logits
        )

        batch_size = labels.size(0)

        total_loss += (
            loss.item() * batch_size
        )

        total_samples += batch_size

        all_labels.extend(
            labels
            .detach()
            .cpu()
            .int()
            .tolist()
        )

        all_probabilities.extend(
            probabilities
            .detach()
            .cpu()
            .tolist()
        )

    average_loss = (
        total_loss / total_samples
    )

    return (
        average_loss,
        all_labels,
        all_probabilities,
    )


def main() -> None:
    set_random_seed(RANDOM_SEED)

    MODEL_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    device = torch.device(
        "cuda"
        if torch.cuda.is_available()
        else "cpu"
    )

    print("=" * 65)
    print(
        "SecureSphere Deep Learning V1 "
        "- BiLSTM Training"
    )
    print("=" * 65)

    print()
    print(f"PyTorch: {torch.__version__}")
    print(f"Device: {device}")

    if device.type == "cuda":
        print(
            "GPU:",
            torch.cuda.get_device_name(0),
        )

        print(
            "CUDA runtime:",
            torch.version.cuda,
        )

    print()

    train_df = load_dataframe(
        TRAIN_PATH
    )

    validation_df = load_dataframe(
        VALIDATION_PATH
    )

    vocabulary, max_url_length = (
        load_vocabulary(
            VOCABULARY_PATH
        )
    )

    print(
        f"Training URLs: "
        f"{len(train_df)}"
    )

    print(
        f"Validation URLs: "
        f"{len(validation_df)}"
    )

    print(
        f"Vocabulary size: "
        f"{len(vocabulary)}"
    )

    print(
        f"Maximum URL length: "
        f"{max_url_length}"
    )

    print()

    train_legitimate = int(
        (train_df["label"] == 0).sum()
    )

    train_phishing = int(
        (train_df["label"] == 1).sum()
    )

    print(
        f"Training legitimate: "
        f"{train_legitimate}"
    )

    print(
        f"Training phishing: "
        f"{train_phishing}"
    )

    print()

    train_dataset = URLPhishingDatasetV1(
        train_df["url"],
        train_df["label"],
        vocabulary,
        max_url_length,
    )

    validation_dataset = (
        URLPhishingDatasetV1(
            validation_df["url"],
            validation_df["label"],
            vocabulary,
            max_url_length,
        )
    )

    pin_memory = (
        device.type == "cuda"
    )

    train_loader = DataLoader(
        train_dataset,
        batch_size=BATCH_SIZE,
        shuffle=True,

        # Keep zero on Windows.
        # It avoids multiprocessing issues
        # during project development.
        num_workers=0,

        pin_memory=pin_memory,
    )

    validation_loader = DataLoader(
        validation_dataset,
        batch_size=BATCH_SIZE,
        shuffle=False,
        num_workers=0,
        pin_memory=pin_memory,
    )

    model = PhishingBiLSTMV1(
        vocabulary_size=len(vocabulary),
        embedding_dim=EMBEDDING_DIM,
        hidden_size=HIDDEN_SIZE,
        dense_size=DENSE_SIZE,
        dropout=DROPOUT,
    ).to(device)

    parameter_count = (
        count_trainable_parameters(
            model
        )
    )

    print(
        f"Trainable parameters: "
        f"{parameter_count:,}"
    )

    print()

    criterion = (
        nn.BCEWithLogitsLoss()
    )

    optimizer = torch.optim.Adam(
        model.parameters(),
        lr=LEARNING_RATE,
    )

    history: list[dict] = []

    best_validation_loss = float(
        "inf"
    )

    best_epoch = 0
    epochs_without_improvement = 0

    training_start = time.time()

    print(
        "Starting training..."
    )

    print()

    for epoch in range(
        1,
        MAX_EPOCHS + 1,
    ):
        epoch_start = time.time()

        train_loss = (
            run_training_epoch(
                model,
                train_loader,
                optimizer,
                criterion,
                device,
            )
        )

        (
            validation_loss,
            validation_labels,
            validation_probabilities,
        ) = run_validation(
            model,
            validation_loader,
            criterion,
            device,
        )

        metrics = calculate_metrics(
            validation_labels,
            validation_probabilities,
        )

        epoch_seconds = (
            time.time() - epoch_start
        )

        epoch_result = {
            "epoch": epoch,
            "train_loss": float(
                train_loss
            ),
            "validation_loss": float(
                validation_loss
            ),
            "validation_accuracy": (
                metrics["accuracy"]
            ),
            "validation_precision": (
                metrics["precision"]
            ),
            "validation_recall": (
                metrics["recall"]
            ),
            "validation_f1": (
                metrics["f1"]
            ),
            "threshold": (
                DEFAULT_THRESHOLD
            ),
            "seconds": float(
                epoch_seconds
            ),
        }

        history.append(
            epoch_result
        )

        print(
            f"Epoch "
            f"{epoch:02d}/{MAX_EPOCHS}"
        )

        print(
            f"  Train loss: "
            f"{train_loss:.6f}"
        )

        print(
            f"  Val loss:   "
            f"{validation_loss:.6f}"
        )

        print(
            f"  Accuracy:   "
            f"{metrics['accuracy']:.4f}"
        )

        print(
            f"  Precision:  "
            f"{metrics['precision']:.4f}"
        )

        print(
            f"  Recall:     "
            f"{metrics['recall']:.4f}"
        )

        print(
            f"  F1:         "
            f"{metrics['f1']:.4f}"
        )

        print(
            f"  Time:       "
            f"{epoch_seconds:.1f}s"
        )

        improved = (
            validation_loss
            < best_validation_loss
        )

        if improved:
            best_validation_loss = (
                validation_loss
            )

            best_epoch = epoch

            epochs_without_improvement = 0

            checkpoint = {
                "version": "dl-v1",
                "model_family": (
                    "character-level-bilstm"
                ),
                "model_state_dict": (
                    model.state_dict()
                ),
                "vocabulary_size": (
                    len(vocabulary)
                ),
                "max_url_length": (
                    max_url_length
                ),
                "embedding_dim": (
                    EMBEDDING_DIM
                ),
                "hidden_size": (
                    HIDDEN_SIZE
                ),
                "dense_size": (
                    DENSE_SIZE
                ),
                "dropout": (
                    DROPOUT
                ),
                "best_epoch": (
                    best_epoch
                ),
                "best_validation_loss": (
                    best_validation_loss
                ),
            }

            torch.save(
                checkpoint,
                MODEL_PATH,
            )

            print(
                "  Best model: SAVED"
            )

        else:
            epochs_without_improvement += 1

            print(
                "  No improvement: "
                f"{epochs_without_improvement}/"
                f"{EARLY_STOPPING_PATIENCE}"
            )

        print()

        if (
            epochs_without_improvement
            >= EARLY_STOPPING_PATIENCE
        ):
            print(
                "Early stopping triggered."
            )

            break

    total_training_seconds = (
        time.time() - training_start
    )

    history_payload = {
        "version": "dl-v1",
        "history": history,
    }

    with HISTORY_PATH.open(
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            history_payload,
            file,
            indent=2,
        )

    metadata = {
        "version": "dl-v1",
        "model_name": (
            "SecureSphere URL BiLSTM V1"
        ),
        "model_family": (
            "character-level-bilstm"
        ),
        "framework": "PyTorch",
        "torch_version": (
            torch.__version__
        ),
        "device_used_for_training": (
            str(device)
        ),
        "input": "raw_url_characters",
        "label_mapping": {
            "0": "legitimate",
            "1": "phishing",
        },
        "architecture": {
            "embedding_dim": (
                EMBEDDING_DIM
            ),
            "hidden_size": (
                HIDDEN_SIZE
            ),
            "bidirectional": True,
            "dense_size": (
                DENSE_SIZE
            ),
            "dropout": (
                DROPOUT
            ),
            "trainable_parameters": (
                parameter_count
            ),
        },
        "training": {
            "batch_size": (
                BATCH_SIZE
            ),
            "learning_rate": (
                LEARNING_RATE
            ),
            "optimizer": "Adam",
            "loss": (
                "BCEWithLogitsLoss"
            ),
            "gradient_clip_norm": (
                GRADIENT_CLIP_NORM
            ),
            "max_epochs": (
                MAX_EPOCHS
            ),
            "early_stopping_patience": (
                EARLY_STOPPING_PATIENCE
            ),
            "random_seed": (
                RANDOM_SEED
            ),
        },
        "data": {
            "training_rows": (
                len(train_df)
            ),
            "validation_rows": (
                len(validation_df)
            ),
            "vocabulary_size": (
                len(vocabulary)
            ),
            "max_url_length": (
                max_url_length
            ),
            "truncation_strategy": (
                "head_tail"
            ),
        },
        "best_epoch": best_epoch,
        "best_validation_loss": (
            best_validation_loss
        ),
        "training_seconds": (
            total_training_seconds
        ),
    }

    with METADATA_PATH.open(
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            metadata,
            file,
            indent=2,
        )

    print("=" * 65)
    print("Training complete")
    print("=" * 65)

    print(
        f"Best epoch: "
        f"{best_epoch}"
    )

    print(
        f"Best validation loss: "
        f"{best_validation_loss:.6f}"
    )

    print(
        f"Total training time: "
        f"{total_training_seconds:.1f}s"
    )

    print()

    print(
        "Best model:"
    )
    print(MODEL_PATH)

    print()

    print(
        "Training history:"
    )
    print(HISTORY_PATH)

    print()

    print(
        "Model metadata:"
    )
    print(METADATA_PATH)


if __name__ == "__main__":
    main()