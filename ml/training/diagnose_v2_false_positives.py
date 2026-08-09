"""Diagnose V2 false positives and URL-shape shortcuts."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import joblib
import numpy as np
import pandas as pd


OBSERVED_LEGITIMATE_URLS = [
    "https://google.com/",
    "https://github.com/login",
    "https://accounts.google.com/",
    "https://login.microsoftonline.com/",
    "https://www.amazon.in/",
]
KEY_FEATURES = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "path_segment_count",
    "query_parameter_count",
    "subdomain_count",
    "suspicious_keyword_count",
    "brand_term_count",
    "encoded_character_ratio",
    "is_https",
    "char_count_question",
    "char_count_ampersand",
    "char_count_equals",
]
SHORTCUT_FEATURES = [
    "url_length",
    "path_length",
    "query_length",
    "path_segment_count",
    "query_parameter_count",
    "suspicious_keyword_count",
    "encoded_character_ratio",
    "is_https",
]
KEYWORD_TERMS = [
    "login",
    "signin",
    "account",
    "secure",
    "verify",
    "payment",
    "password",
    "search",
    "checkout",
    "support",
]


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def configure_imports(root: Path) -> None:
    training_dir = root / "ml" / "training"
    if str(training_dir) not in sys.path:
        sys.path.insert(0, str(training_dir))


def decision(probability: float, warn: float, block: float) -> str:
    if probability >= block:
        return "block"
    if probability >= warn:
        return "warn"
    return "allow"


def load_artifacts(root: Path) -> tuple[Any, list[str], dict[str, float]]:
    model_dir = root / "ml" / "models" / "v2"
    model = joblib.load(model_dir / "phishing_model_v2.joblib")
    features = json.loads((model_dir / "feature_names_v2.json").read_text(encoding="utf-8"))
    thresholds = json.loads((model_dir / "thresholds_v2.json").read_text(encoding="utf-8"))
    return model, features, {
        "warn": float(thresholds["warn_threshold"]),
        "block": float(thresholds["block_threshold"]),
    }


def frame_for_urls(urls: list[str]) -> pd.DataFrame:
    from prepare_dataset_v2 import normalize_url

    rows: list[dict[str, Any]] = []
    for url in urls:
        normalized, reason = normalize_url(url)
        if normalized is None:
            rows.append(
                {
                    "url": url,
                    "normalized_url": url,
                    "hostname": "",
                    "registered_domain": "",
                    "scheme": "",
                    "normalization_error": reason or "invalid_url",
                }
            )
        else:
            rows.append({**normalized, "normalization_error": ""})
    return pd.DataFrame(rows)


def similar_shape_counts(
    training_features: pd.DataFrame,
    training_labels: pd.Series,
    row_features: pd.Series,
) -> dict[str, Any]:
    mask = pd.Series([True] * len(training_features), index=training_features.index)
    mask &= training_features["url_length"].between(
        max(0, float(row_features["url_length"]) * 0.75),
        float(row_features["url_length"]) * 1.25 + 5,
    )
    mask &= training_features["path_length"].between(
        max(0, float(row_features["path_length"]) - 8),
        float(row_features["path_length"]) + 12,
    )
    mask &= training_features["query_length"].between(
        max(0, float(row_features["query_length"]) - 20),
        float(row_features["query_length"]) + 40,
    )
    mask &= training_features["query_parameter_count"].between(
        max(0, float(row_features["query_parameter_count"]) - 2),
        float(row_features["query_parameter_count"]) + 3,
    )
    mask &= training_features["suspicious_keyword_count"].between(
        max(0, float(row_features["suspicious_keyword_count"]) - 1),
        float(row_features["suspicious_keyword_count"]) + 1,
    )
    labels = training_labels[mask]
    legitimate = int((labels == 0).sum())
    phishing = int((labels == 1).sum())
    total = legitimate + phishing
    return {
        "similar_training_rows": total,
        "similar_legitimate_training_rows": legitimate,
        "similar_phishing_training_rows": phishing,
        "similar_phishing_percent": round(phishing / total * 100, 4) if total else 0.0,
    }


def feature_range_dominance(
    training_features: pd.DataFrame,
    training_labels: pd.Series,
    row_features: pd.Series,
) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for feature in SHORTCUT_FEATURES:
        value = float(row_features[feature])
        if feature == "is_https":
            mask = training_features[feature] == value
        else:
            width = max(1.0, abs(value) * 0.20)
            mask = training_features[feature].between(max(0, value - width), value + width)
        labels = training_labels[mask]
        total = int(len(labels))
        phishing = int((labels == 1).sum())
        legitimate = int((labels == 0).sum())
        result[feature] = {
            "value": value,
            "training_rows_in_range": total,
            "legitimate_rows": legitimate,
            "phishing_rows": phishing,
            "phishing_percent": round(phishing / total * 100, 4) if total else 0.0,
        }
    return result


def suspicious_feature_values(row_features: pd.Series) -> dict[str, float]:
    values = {
        name: float(row_features[name])
        for name in KEY_FEATURES
        if name in row_features and float(row_features[name]) != 0.0
    }
    for name in row_features.index:
        if name.startswith("keyword_") and float(row_features[name]) != 0.0:
            values[name] = float(row_features[name])
    return values


def add_manual_variants(root: Path) -> pd.DataFrame:
    """Pick representative validated legitimate URLs already present locally."""

    sources = [
        root / "ml" / "data" / "raw" / "legitimate" / "legitimate_internal_urls.csv",
        root / "ml" / "data" / "raw" / "legitimate" / "legitimate_paths_validated.csv",
    ]
    frames = [pd.read_csv(path, dtype=str, keep_default_na=False) for path in sources if path.exists()]
    if not frames:
        return pd.DataFrame()
    frame = pd.concat(frames, ignore_index=True).drop_duplicates("normalized_url")
    parsed = frame["normalized_url"].map(urlsplit)
    frame["url_length"] = frame["normalized_url"].str.len()
    frame["has_query"] = parsed.map(lambda item: bool(item.query))
    frame["non_root"] = parsed.map(lambda item: (item.path or "/") != "/")
    lowered = frame["normalized_url"].str.lower()
    categories = {
        "validated_login_auth_account": lowered.str.contains("login|signin|account|auth", regex=True),
        "validated_search_query": lowered.str.contains("search|query|q=", regex=True) | frame["has_query"],
        "validated_long_path_query": frame["non_root"] & (frame["url_length"] >= frame["url_length"].quantile(0.85)),
        "validated_shopping_product": lowered.str.contains("shop|product|cart|checkout|payment|order", regex=True),
        "validated_password_support": lowered.str.contains("password|reset|support|help|docs|documentation", regex=True),
    }
    rows: list[pd.DataFrame] = []
    for category, mask in categories.items():
        sample = frame[mask].sort_values("url_length", ascending=False).head(10).copy()
        sample["diagnostic_category"] = category
        rows.append(sample)
    return pd.concat(rows, ignore_index=True).drop_duplicates("normalized_url") if rows else pd.DataFrame()


def analyze_false_positive_files(root: Path) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name in [
        "manual_regression_v2.csv",
        "decision_policy_predictions_v2.csv",
        "false_positives_v2.csv",
    ]:
        path = root / "ml" / "models" / "v2" / name
        if not path.exists():
            result[name] = {"exists": False}
            continue
        frame = pd.read_csv(path, dtype=str, keep_default_na=False)
        result[name] = {
            "exists": True,
            "rows": int(len(frame)),
            "columns": list(frame.columns),
        }
        probability_col = "probability" if "probability" in frame.columns else "resulting_probability" if "resulting_probability" in frame.columns else "phishing_probability" if "phishing_probability" in frame.columns else None
        if probability_col:
            probs = pd.to_numeric(frame[probability_col], errors="coerce").dropna()
            result[name]["probability_stats"] = {
                "min": round(float(probs.min()), 6) if len(probs) else None,
                "median": round(float(probs.median()), 6) if len(probs) else None,
                "max": round(float(probs.max()), 6) if len(probs) else None,
            }
        if "decision" in frame.columns:
            result[name]["decision_distribution"] = frame["decision"].value_counts().to_dict()
        if "source" in frame.columns:
            result[name]["source_distribution"] = frame["source"].value_counts().head(20).to_dict()
    return result


def main() -> None:
    root = repo_root()
    configure_imports(root)
    from url_features_v2 import extract_features

    model, saved_features, thresholds = load_artifacts(root)
    train = pd.read_csv(root / "ml" / "data" / "splits" / "train_v2.csv", dtype=str, keep_default_na=False)
    train_features = extract_features(train).reindex(columns=saved_features, fill_value=0)
    train_labels = train["label"].astype(int)

    observed_frame = frame_for_urls(OBSERVED_LEGITIMATE_URLS)
    variants = add_manual_variants(root)
    if not variants.empty:
        variants = variants.rename(columns={"category": "source_category"})
        variant_frame = variants[
            ["url", "normalized_url", "hostname", "registered_domain", "scheme", "diagnostic_category"]
        ].copy()
    else:
        variant_frame = pd.DataFrame(columns=["url", "normalized_url", "hostname", "registered_domain", "scheme", "diagnostic_category"])
    observed_frame["diagnostic_category"] = "observed_manual_legitimate"
    all_urls = pd.concat([observed_frame, variant_frame], ignore_index=True)
    features = extract_features(all_urls).reindex(columns=saved_features, fill_value=0)
    probabilities = model.predict_proba(features)[:, 1]

    rows: list[dict[str, Any]] = []
    detailed: list[dict[str, Any]] = []
    for idx, row in all_urls.iterrows():
        probability = float(probabilities[idx])
        feature_row = features.iloc[idx]
        details = {
            "url": row["url"],
            "normalized_url": row["normalized_url"],
            "diagnostic_category": row.get("diagnostic_category", ""),
            "extracted_feature_count": int(len(features.columns)),
            "phishing_probability": round(probability, 12),
            "decision": decision(probability, thresholds["warn"], thresholds["block"]),
            "most_suspicious_feature_values": suspicious_feature_values(feature_row),
            "similar_training_shape": similar_shape_counts(train_features, train_labels, feature_row),
            "feature_range_dominance": feature_range_dominance(train_features, train_labels, feature_row),
        }
        detailed.append(details)
        rows.append(
            {
                "url": row["url"],
                "normalized_url": row["normalized_url"],
                "diagnostic_category": row.get("diagnostic_category", ""),
                "extracted_feature_count": len(features.columns),
                "phishing_probability": probability,
                "decision": details["decision"],
                **{feature: feature_row[feature] for feature in KEY_FEATURES if feature in feature_row},
            }
        )

    report = {
        "observed_urls": OBSERVED_LEGITIMATE_URLS,
        "thresholds": thresholds,
        "feature_count": len(saved_features),
        "diagnostic_rows": detailed,
        "false_positive_artifact_analysis": analyze_false_positive_files(root),
        "root_cause_assessment": [
            "Insufficient validated legitimate hard negatives in the final balanced dataset.",
            "Legitimate class overrepresented homepages while phishing class overrepresented path/query URLs.",
            "Feature shortcuts around URL/path/query length, query parameters, and login/account/security keywords.",
            "Thresholds selected on held-out domain-separated data still permit real navigation false positives because validation/test shape did not include enough realistic legitimate internal URLs.",
        ],
    }
    output_dir = root / "ml" / "models" / "v2"
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "false_positive_diagnosis_v2.json").write_text(
        json.dumps(report, indent=2, sort_keys=True), encoding="utf-8"
    )
    pd.DataFrame(rows).to_csv(output_dir / "false_positive_diagnosis_v2.csv", index=False)

    print("\nV2 false-positive diagnosis")
    print("===========================")
    for row in rows[: len(OBSERVED_LEGITIMATE_URLS)]:
        print(
            f"{row['url']} -> probability={row['phishing_probability']:.6f}, "
            f"decision={row['decision']}, features={row['extracted_feature_count']}"
        )
    print("\nRoot cause assessment:")
    for cause in report["root_cause_assessment"]:
        print(f"- {cause}")


if __name__ == "__main__":
    main()
