from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from dl_url_utils import (
    DEFAULT_MAX_URL_LENGTH,
    build_char_vocabulary,
    clean_url,
    save_vocabulary,
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]

SPLITS_DIR = PROJECT_ROOT / "ml" / "data" / "splits"
OUTPUT_DIR = PROJECT_ROOT / "ml" / "models" / "dl-v1"

TRAIN_PATH = SPLITS_DIR / "train_v2.csv"
VALIDATION_PATH = SPLITS_DIR / "validation_v2.csv"
TEST_PATH = SPLITS_DIR / "test_v2.csv"

VOCABULARY_PATH = OUTPUT_DIR / "char_vocabulary_v1.json"
STATS_PATH = OUTPUT_DIR / "dataset_stats_dl_v1.json"

REQUIRED_COLUMNS = {
    "url",
    "label",
}


def load_split(path: Path, split_name: str) -> pd.DataFrame:
    if not path.exists():
        raise FileNotFoundError(
            f"{split_name} split not found: {path}"
        )

    df = pd.read_csv(path)

    missing_columns = REQUIRED_COLUMNS - set(df.columns)

    if missing_columns:
        raise ValueError(
            f"{split_name} is missing required columns: "
            f"{sorted(missing_columns)}"
        )

    if df.empty:
        raise ValueError(
            f"{split_name} split is empty."
        )

    df = df.copy()

    df["url"] = df["url"].map(clean_url)

    if df["url"].eq("").any():
        empty_count = int(df["url"].eq("").sum())

        raise ValueError(
            f"{split_name} contains "
            f"{empty_count} empty URL(s)."
        )

    if df["label"].isna().any():
        raise ValueError(
            f"{split_name} contains missing labels."
        )

    df["label"] = pd.to_numeric(
        df["label"],
        errors="raise",
    ).astype(int)

    invalid_labels = sorted(
        set(df["label"].unique()) - {0, 1}
    )

    if invalid_labels:
        raise ValueError(
            f"{split_name} contains invalid labels: "
            f"{invalid_labels}"
        )

    return df


def normalized_url_series(
    df: pd.DataFrame,
) -> pd.Series:
    if "normalized_url" in df.columns:
        return (
            df["normalized_url"]
            .fillna("")
            .astype(str)
            .str.strip()
        )

    return df["url"].map(clean_url)


def split_statistics(
    df: pd.DataFrame,
) -> dict:
    url_lengths = df["url"].str.len()

    legitimate_count = int(
        (df["label"] == 0).sum()
    )

    phishing_count = int(
        (df["label"] == 1).sum()
    )

    return {
        "rows": int(len(df)),
        "legitimate": legitimate_count,
        "phishing": phishing_count,
        "legitimate_ratio": float(
            legitimate_count / len(df)
        ),
        "phishing_ratio": float(
            phishing_count / len(df)
        ),
        "url_length": {
            "min": int(url_lengths.min()),
            "max": int(url_lengths.max()),
            "mean": float(url_lengths.mean()),
            "median": float(url_lengths.median()),
            "p95": float(
                url_lengths.quantile(0.95)
            ),
            "over_256": int(
                (
                    url_lengths
                    > DEFAULT_MAX_URL_LENGTH
                ).sum()
            ),
        },
        "unique_urls": int(
            normalized_url_series(df).nunique()
        ),
        "unique_registered_domains": (
            int(df["registered_domain"].nunique())
            if "registered_domain" in df.columns
            else None
        ),
    }


def overlap_count(
    first: pd.Series,
    second: pd.Series,
) -> int:
    first_values = {
        value
        for value in first
        if value
    }

    second_values = {
        value
        for value in second
        if value
    }

    return len(
        first_values.intersection(
            second_values
        )
    )


def domain_overlap_count(
    first: pd.DataFrame,
    second: pd.DataFrame,
) -> int | None:
    if (
        "registered_domain" not in first.columns
        or "registered_domain"
        not in second.columns
    ):
        return None

    first_domains = {
        str(value).strip().lower()
        for value in first["registered_domain"]
        if pd.notna(value)
        and str(value).strip()
    }

    second_domains = {
        str(value).strip().lower()
        for value in second["registered_domain"]
        if pd.notna(value)
        and str(value).strip()
    }

    return len(
        first_domains.intersection(
            second_domains
        )
    )


def main() -> None:
    print(
        "Preparing SecureSphere "
        "Deep Learning V1 dataset..."
    )

    train_df = load_split(
        TRAIN_PATH,
        "train",
    )

    validation_df = load_split(
        VALIDATION_PATH,
        "validation",
    )

    test_df = load_split(
        TEST_PATH,
        "test",
    )

    train_urls = normalized_url_series(
        train_df
    )

    validation_urls = normalized_url_series(
        validation_df
    )

    test_urls = normalized_url_series(
        test_df
    )

    exact_overlap = {
        "train_validation": overlap_count(
            train_urls,
            validation_urls,
        ),
        "train_test": overlap_count(
            train_urls,
            test_urls,
        ),
        "validation_test": overlap_count(
            validation_urls,
            test_urls,
        ),
    }

    if any(
        value > 0
        for value in exact_overlap.values()
    ):
        raise ValueError(
            "Exact normalized URL leakage "
            f"detected across splits: "
            f"{exact_overlap}"
        )

    domain_overlap = {
        "train_validation": domain_overlap_count(
            train_df,
            validation_df,
        ),
        "train_test": domain_overlap_count(
            train_df,
            test_df,
        ),
        "validation_test": domain_overlap_count(
            validation_df,
            test_df,
        ),
    }

    vocabulary = build_char_vocabulary(
        train_df["url"]
    )

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    save_vocabulary(
        vocabulary,
        VOCABULARY_PATH,
        max_length=DEFAULT_MAX_URL_LENGTH,
    )

    statistics = {
        "version": "dl-v1",
        "model_family": (
            "character-level-bilstm"
        ),
        "input": "raw_url_characters",
        "label_mapping": {
            "0": "legitimate",
            "1": "phishing",
        },
        "max_url_length": (
            DEFAULT_MAX_URL_LENGTH
        ),
        "truncation_strategy": (
            "head_tail"
        ),
        "vocabulary_source": (
            "training_split_only"
        ),
        "vocabulary_size": len(
            vocabulary
        ),
        "splits": {
            "train": split_statistics(
                train_df
            ),
            "validation": split_statistics(
                validation_df
            ),
            "test": split_statistics(
                test_df
            ),
        },
        "exact_normalized_url_overlap": (
            exact_overlap
        ),
        "registered_domain_overlap": (
            domain_overlap
        ),
    }

    with STATS_PATH.open(
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            statistics,
            file,
            indent=2,
        )

    print()
    print("Dataset validation: PASSED")
    print(
        f"Train URLs: {len(train_df)}"
    )
    print(
        f"Validation URLs: "
        f"{len(validation_df)}"
    )
    print(
        f"Test URLs: {len(test_df)}"
    )

    print()
    print(
        f"Vocabulary size: "
        f"{len(vocabulary)}"
    )

    print()
    print(
        "Exact URL overlap:",
        exact_overlap,
    )

    print(
        "Registered-domain overlap:",
        domain_overlap,
    )

    print()
    print(
        "Vocabulary saved to:"
    )
    print(VOCABULARY_PATH)

    print()
    print(
        "Dataset statistics saved to:"
    )
    print(STATS_PATH)


if __name__ == "__main__":
    main()