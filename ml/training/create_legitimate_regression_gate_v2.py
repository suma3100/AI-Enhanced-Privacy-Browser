"""Create and evaluate a validated legitimate regression gate for V2."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import joblib
import pandas as pd


GROUP_SIZE = 20
OBSERVED_BROWSER_EXAMPLES = [
    "https://google.com/",
    "https://www.google.com/search?q=cybersecurity",
    "https://github.com/login",
    "https://github.com/session",
    "https://accounts.google.com/",
    "https://accounts.google.com/signin/recovery",
    "https://accounts.google.com/signin/v2/identifier?service=mail",
    "https://login.microsoftonline.com/",
    "https://www.amazon.in/",
]
GROUPS = [
    "homepage",
    "login_auth_account",
    "search_query",
    "long_path_query",
    "shopping_product_support_documentation",
]


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def configure_imports(root: Path) -> None:
    training_dir = root / "ml" / "training"
    if str(training_dir) not in sys.path:
        sys.path.insert(0, str(training_dir))


def read_csv(path: Path) -> pd.DataFrame:
    if not path.exists():
        return pd.DataFrame()
    return pd.read_csv(path, dtype=str, keep_default_na=False)


def tranco_homepages(root: Path) -> pd.DataFrame:
    from prepare_dataset_v2 import is_valid_domain, normalize_url

    rows: list[dict[str, Any]] = []
    path = root / "ml" / "data" / "raw" / "legitimate" / "tranco_top_sites.csv"
    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            parts = [part.strip() for part in line.split(",")]
            domain = parts[1] if len(parts) >= 2 and parts[0].isdigit() else parts[0]
            domain = domain.lower().rstrip(".")
            if not is_valid_domain(domain):
                continue
            normalized, reason = normalize_url(f"https://{domain}/")
            if normalized is None:
                continue
            rows.append(
                {
                    **normalized,
                    "source": "tranco_homepage_regression",
                    "category": "homepage",
                    "verification_status": "tranco_domain_homepage_candidate",
                }
            )
            if len(rows) >= GROUP_SIZE:
                break
    return pd.DataFrame(rows)


def validated_legitimate(root: Path) -> pd.DataFrame:
    frames = [
        read_csv(root / "ml" / "data" / "raw" / "legitimate" / "legitimate_internal_urls.csv"),
        read_csv(root / "ml" / "data" / "raw" / "legitimate" / "legitimate_paths_validated.csv"),
    ]
    frame = pd.concat([item for item in frames if not item.empty], ignore_index=True)
    if frame.empty:
        return frame
    required = {
        "url",
        "normalized_url",
        "hostname",
        "registered_domain",
        "scheme",
        "source",
        "category",
        "verification_status",
    }
    missing = required - set(frame.columns)
    if missing:
        raise ValueError(f"Validated legitimate inputs missing columns: {sorted(missing)}")
    frame = frame[frame["verification_status"] == "programmatically_validated"].copy()
    frame = frame[frame["scheme"] == "https"].copy()
    frame = frame.drop_duplicates("normalized_url")
    parsed = frame["normalized_url"].map(urlsplit)
    frame["_has_query"] = parsed.map(lambda item: bool(item.query))
    frame["_non_root"] = parsed.map(lambda item: (item.path or "/") != "/")
    frame["_path_segments"] = parsed.map(lambda item: len([part for part in item.path.split("/") if part]))
    frame["_url_length"] = frame["normalized_url"].str.len()
    frame["_lowered_url"] = frame["normalized_url"].str.lower()
    frame["_domain_rank"] = frame.groupby("registered_domain").cumcount()
    return frame


def sample_group(frame: pd.DataFrame, group: str) -> pd.DataFrame:
    if group == "login_auth_account":
        mask = frame["_lowered_url"].str.contains("login|signin|account|auth", regex=True)
        candidates = frame[mask].sort_values(["_domain_rank", "_url_length"], ascending=[True, False])
    elif group == "search_query":
        mask = frame["_has_query"] | frame["_lowered_url"].str.contains("search|query|q=", regex=True)
        candidates = frame[mask].sort_values(["_has_query", "_domain_rank", "_url_length"], ascending=[False, True, False])
    elif group == "long_path_query":
        minimum = max(80, float(frame["_url_length"].quantile(0.80)))
        mask = frame["_non_root"] & ((frame["_url_length"] >= minimum) | (frame["_path_segments"] >= 2))
        candidates = frame[mask].sort_values(["_url_length", "_domain_rank"], ascending=[False, True])
    elif group == "shopping_product_support_documentation":
        mask = frame["_lowered_url"].str.contains(
            "shop|product|cart|checkout|payment|order|support|help|docs|documentation",
            regex=True,
        )
        candidates = frame[mask].sort_values(["_domain_rank", "_url_length"], ascending=[True, False])
    else:
        raise ValueError(f"Unknown group: {group}")

    sample = candidates.drop_duplicates("registered_domain").head(GROUP_SIZE)
    if len(sample) < GROUP_SIZE:
        fallback = candidates[~candidates.index.isin(sample.index)].head(GROUP_SIZE - len(sample))
        sample = pd.concat([sample, fallback], ignore_index=False)
    if len(sample) < GROUP_SIZE:
        raise ValueError(f"Not enough validated URLs for {group}: {len(sample)}")
    sample = sample.head(GROUP_SIZE).copy()
    sample["regression_group"] = group
    return sample


def decision(probability: float, warn: float, block: float) -> str:
    if probability >= block:
        return "block"
    if probability >= warn:
        return "warn"
    return "allow"


def evaluate_urls(root: Path, frame: pd.DataFrame, output_prefix: str) -> dict[str, Any]:
    from prepare_dataset_v2 import normalize_url
    from url_features_v2 import extract_features

    model_dir = root / "ml" / "models" / "v2"
    model = joblib.load(model_dir / "phishing_model_v2.joblib")
    feature_names = json.loads((model_dir / "feature_names_v2.json").read_text(encoding="utf-8"))
    thresholds = json.loads((model_dir / "thresholds_v2.json").read_text(encoding="utf-8"))
    warn = float(thresholds["warn_threshold"])
    block = float(thresholds["block_threshold"])

    normalized_rows: list[dict[str, Any]] = []
    for _, row in frame.iterrows():
        normalized, reason = normalize_url(str(row["url"]))
        if normalized is None:
            normalized_rows.append({**row.to_dict(), "normalization_error": reason or "invalid_url"})
        else:
            normalized_rows.append({**row.to_dict(), **normalized, "normalization_error": ""})
    normalized_frame = pd.DataFrame(normalized_rows)
    features = extract_features(normalized_frame).reindex(columns=feature_names, fill_value=0)
    probabilities = model.predict_proba(features)[:, 1]
    normalized_frame["probability"] = probabilities
    normalized_frame["decision"] = [decision(float(prob), warn, block) for prob in probabilities]
    normalized_frame.to_csv(model_dir / f"{output_prefix}.csv", index=False)

    by_group = {}
    group_col = "regression_group" if "regression_group" in normalized_frame.columns else "example_group"
    for group, group_frame in normalized_frame.groupby(group_col):
        total = len(group_frame)
        counts = group_frame["decision"].value_counts().to_dict()
        by_group[str(group)] = {
            "total": int(total),
            "allow": int(counts.get("allow", 0)),
            "warn": int(counts.get("warn", 0)),
            "block": int(counts.get("block", 0)),
            "allow_percent": round(counts.get("allow", 0) / total * 100, 4) if total else 0.0,
            "warn_percent": round(counts.get("warn", 0) / total * 100, 4) if total else 0.0,
            "block_percent": round(counts.get("block", 0) / total * 100, 4) if total else 0.0,
        }
    total = len(normalized_frame)
    counts = normalized_frame["decision"].value_counts().to_dict()
    summary = {
        "total": int(total),
        "allow": int(counts.get("allow", 0)),
        "warn": int(counts.get("warn", 0)),
        "block": int(counts.get("block", 0)),
        "warn_or_block": int(counts.get("warn", 0) + counts.get("block", 0)),
        "allow_percent": round(counts.get("allow", 0) / total * 100, 4) if total else 0.0,
        "warn_percent": round(counts.get("warn", 0) / total * 100, 4) if total else 0.0,
        "block_percent": round(counts.get("block", 0) / total * 100, 4) if total else 0.0,
        "warn_or_block_percent": round(
            (counts.get("warn", 0) + counts.get("block", 0)) / total * 100, 4
        )
        if total
        else 0.0,
        "by_group": by_group,
    }
    (model_dir / f"{output_prefix}.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
    )
    return summary


def main() -> None:
    root = repo_root()
    configure_imports(root)

    homepages = tranco_homepages(root)
    homepages["regression_group"] = "homepage"
    valid = validated_legitimate(root)
    samples = [homepages]
    used_urls = set(homepages["normalized_url"])
    for group in GROUPS[1:]:
        available = valid[~valid["normalized_url"].isin(used_urls)]
        sample = sample_group(available, group)
        used_urls.update(sample["normalized_url"])
        samples.append(sample)
    suite = pd.concat(samples, ignore_index=True)
    suite["label"] = 0
    suite["class_name"] = "legitimate"
    columns = [
        "url",
        "normalized_url",
        "hostname",
        "registered_domain",
        "scheme",
        "source",
        "category",
        "verification_status",
        "regression_group",
        "label",
        "class_name",
    ]
    suite = suite[columns].drop_duplicates("normalized_url")
    distribution = suite["regression_group"].value_counts().to_dict()
    missing = {
        group: GROUP_SIZE - int(distribution.get(group, 0))
        for group in GROUPS
        if int(distribution.get(group, 0)) < GROUP_SIZE
    }
    if missing:
        raise ValueError(f"Regression suite missing required group rows: {missing}")
    model_dir = root / "ml" / "models" / "v2"
    model_dir.mkdir(parents=True, exist_ok=True)
    suite.to_csv(model_dir / "legitimate_regression_suite_v2.csv", index=False)

    observed = pd.DataFrame({"url": OBSERVED_BROWSER_EXAMPLES})
    observed["example_group"] = "observed_browser_legitimate"
    observed_summary = evaluate_urls(root, observed, "observed_browser_examples_v2")
    suite_summary = evaluate_urls(root, suite, "legitimate_regression_evaluation_v2")

    print("\nLegitimate regression gate")
    print("==========================")
    print(f"Suite rows: {len(suite)}")
    print(f"Group distribution: {suite['regression_group'].value_counts().to_dict()}")
    print(f"Suite decision summary: {suite_summary}")
    print(f"Observed browser examples: {observed_summary}")


if __name__ == "__main__":
    main()
