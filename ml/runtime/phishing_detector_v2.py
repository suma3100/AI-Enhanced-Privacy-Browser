"""Runtime phishing detector for the V2 trained model."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import joblib
import pandas as pd


MODEL_VERSION = "v2"
MODEL_ALGORITHM_NAMES = {
    "gradient_boosting": "GradientBoostingClassifier",
    "hist_gradient_boosting": "HistGradientBoostingClassifier",
    "random_forest": "RandomForestClassifier",
    "logistic_regression": "LogisticRegression",
    "support_vector_machine": "SVC",
}
MODEL_DISPLAY_NAMES = {
    "gradient_boosting": "Calibrated Gradient Boosting",
    "hist_gradient_boosting": "Calibrated HistGradientBoosting",
    "random_forest": "Calibrated Random Forest",
    "logistic_regression": "Calibrated Logistic Regression",
    "support_vector_machine": "Calibrated Support Vector Machine",
}


def repo_root() -> Path:
    """Return the runtime root for development or a packaged executable."""

    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)

    return Path(__file__).resolve().parents[2]


def training_dir() -> Path:
    """Return the training module directory."""

    return repo_root() / "ml" / "training"


sys.path.insert(0, str(training_dir()))
from url_features_v2 import SUSPICIOUS_KEYWORDS, extract_features, feature_names  # noqa: E402


def normalize_url(raw_url: str) -> tuple[dict[str, str] | None, str | None]:
    """Normalize an HTTP(S) URL for runtime feature extraction."""

    raw_url = str(raw_url).strip()
    if not raw_url:
        return None, "URL is empty."
    try:
        parsed = urlsplit(raw_url)
    except ValueError as exc:
        return None, f"Malformed URL: {exc}"
    if parsed.scheme.lower() not in {"http", "https"}:
        return None, "Only HTTP and HTTPS URLs can be checked."
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname or "." not in hostname:
        return None, "URL does not contain a valid hostname."
    try:
        port = parsed.port
    except ValueError as exc:
        return None, f"Invalid URL port: {exc}"
    netloc = hostname
    scheme = parsed.scheme.lower()
    if port is not None and not (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    ):
        netloc = f"{hostname}:{port}"
    path = parsed.path or "/"
    normalized_url = urlunsplit((scheme, netloc, path, parsed.query, ""))
    return {
        "url": raw_url,
        "normalized_url": normalized_url,
        "hostname": hostname,
        "registered_domain": registered_domain_for(hostname),
        "scheme": scheme,
    }, None


def registered_domain_for(hostname: str) -> str:
    """Return a conservative registered-domain approximation for runtime."""

    parts = [part for part in hostname.lower().rstrip(".").split(".") if part]
    if len(parts) <= 2:
        return hostname.lower().rstrip(".")
    two_part_suffixes = {
        "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
        "com.br", "com.mx", "co.in", "co.jp", "com.cn", "com.tr", "co.za",
    }
    suffix = ".".join(parts[-2:])
    if suffix in two_part_suffixes and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def load_artifacts() -> tuple[Any, list[str], dict[str, float], dict[str, Any]]:
    """Load V2 model, features, thresholds, and metadata or raise clearly."""

    model_dir = repo_root() / "ml" / "models" / "v2"
    model = joblib.load(model_dir / "phishing_model_v2.joblib")
    features = json.loads((model_dir / "feature_names_v2.json").read_text(encoding="utf-8"))
    thresholds = json.loads((model_dir / "thresholds_v2.json").read_text(encoding="utf-8"))
    metadata = json.loads((model_dir / "model_metadata_v2.json").read_text(encoding="utf-8"))
    runtime_features = feature_names()
    if features != runtime_features:
        raise RuntimeError("V2 feature names/order do not match runtime extractor.")
    warn = float(thresholds["warn_threshold"])
    block = float(thresholds["block_threshold"])
    if not (0 <= warn < block <= 1):
        raise RuntimeError(f"Invalid V2 thresholds: warn={warn}, block={block}")
    return model, features, {"warn": warn, "block": block}, metadata


def decision_for(probability: float, warn: float, block: float) -> str:
    """Return allow/warn/block from saved thresholds."""

    if probability >= block:
        return "block"
    if probability >= warn:
        return "warn"
    return "allow"


GENERIC_SUSPICIOUS_COMBINATION_REASON = (
    "The trained model detected a suspicious combination of URL characteristics."
)


def feature_value(features: pd.Series, name: str) -> float:
    """Return a numeric feature value from the extracted feature row."""

    value = features.get(name, 0)
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def contextual_terms(features: pd.Series) -> list[str]:
    """Return contextual terms present according to keyword feature flags."""

    return [
        keyword
        for keyword in SUSPICIOUS_KEYWORDS
        if feature_value(features, f"keyword_{keyword}") > 0
    ]


def reasons_for(row: dict[str, str], features: pd.Series, decision: str) -> list[str]:
    """Return concise explanations from extracted features only."""

    terms = contextual_terms(features)
    candidates: list[tuple[int, str]] = []

    def add(priority: int, condition: bool, reason: str) -> None:
        if condition:
            candidates.append((priority, reason))

    add(100, feature_value(features, "is_ip_hostname") > 0, "The hostname is an IP address.")
    add(95, feature_value(features, "is_url_shortener") > 0, "The registered domain is a URL shortener.")
    add(90, feature_value(features, "is_punycode") > 0, "The hostname uses punycode encoding.")
    add(88, feature_value(features, "has_explicit_port") > 0, "The URL uses an explicit non-default port.")
    add(86, feature_value(features, "is_suspicious_tld") > 0, "The registered domain uses a TLD often seen in abuse datasets.")
    add(84, feature_value(features, "subdomain_count") >= 3, "The hostname contains multiple subdomains.")
    add(
        82,
        feature_value(features, "subdomain_count") >= 1
        and (
            feature_value(features, "brand_in_hostname_count") > 0
            or feature_value(features, "max_hostname_token_length") >= 16
        ),
        "The hostname has a hosted-platform or deep subdomain structure.",
    )
    add(80, feature_value(features, "hostname_length") >= 45, "The hostname is unusually long.")
    add(78, feature_value(features, "entropy") >= 4.7, "The URL has high character entropy.")
    add(76, feature_value(features, "digit_count") >= 4, "The hostname or URL contains several digits.")
    add(74, feature_value(features, "hyphen_count") >= 3, "The hostname or URL contains multiple hyphens.")
    add(72, feature_value(features, "url_length") >= 120, "The full URL is unusually long.")
    add(70, feature_value(features, "path_length") >= 60, "The URL path is unusually long.")
    add(68, feature_value(features, "query_length") >= 80, "The query string is unusually long.")
    add(66, feature_value(features, "query_parameter_count") >= 4, "The URL has many query parameters.")
    add(64, feature_value(features, "encoded_character_ratio") > 0, "The URL contains percent-encoded characters.")
    add(
        62,
        feature_value(features, "has_repeated_character_pattern") > 0,
        "The URL contains repeated-character patterns.",
    )
    add(
        60,
        bool(terms),
        f"The path or query contains contextual terms: {', '.join(terms[:4])}.",
    )
    add(50, feature_value(features, "path_length") > 1, "The URL uses a non-root path.")
    add(48, feature_value(features, "query_length") > 0, "The URL contains a query string.")

    seen: set[str] = set()
    reasons: list[str] = []
    for _, reason in sorted(candidates, key=lambda item: item[0], reverse=True):
        if reason not in seen:
            reasons.append(reason)
            seen.add(reason)
        if len(reasons) == 3:
            break

    if decision in {"warn", "block"} and not reasons:
        return [GENERIC_SUSPICIOUS_COMBINATION_REASON]
    return reasons


def detect(url: str) -> dict[str, Any]:
    """Run V2 model inference for a URL."""

    normalized, error = normalize_url(url)
    if normalized is None:
        return {
            "valid": False,
            "url": str(url),
            "normalizedUrl": None,
            "prediction": None,
            "phishingProbability": None,
            "riskScore": 0,
            "decision": "allow",
            "warnThreshold": None,
            "blockThreshold": None,
            "modelVersion": MODEL_VERSION,
            "modelAlgorithm": None,
            "modelDisplayName": None,
            "reasons": [],
            "error": error,
        }

    model, saved_features, thresholds, metadata = load_artifacts()
    frame = pd.DataFrame([normalized])
    features = extract_features(frame).reindex(columns=saved_features, fill_value=0)
    probability = float(model.predict_proba(features)[0][1])
    decision = decision_for(probability, thresholds["warn"], thresholds["block"])
    selected_model = str(metadata.get("selected_model", ""))
    reasons = reasons_for(normalized, features.iloc[0], decision)
    return {
        "valid": True,
        "url": normalized["url"],
        "normalizedUrl": normalized["normalized_url"],
        "prediction": 1 if decision == "block" else 0,
        "phishingProbability": probability,
        "riskScore": int(round(probability * 100)),
        "decision": decision,
        "warnThreshold": thresholds["warn"],
        "blockThreshold": thresholds["block"],
        "modelVersion": MODEL_VERSION,
        "modelAlgorithm": MODEL_ALGORITHM_NAMES.get(
            selected_model,
            str(metadata.get("selected_model", "unknown")),
        ),
        "modelDisplayName": MODEL_DISPLAY_NAMES.get(selected_model, selected_model or "unknown"),
        "reasons": reasons,
        "error": None,
    }


def main() -> int:
    """CLI entrypoint."""

    if len(sys.argv) != 2:
        print("Usage: phishing_detector_v2.py <url>", file=sys.stderr)
        print(json.dumps({"valid": False, "error": "Expected exactly one URL argument."}))
        return 2
    try:
        result = detect(sys.argv[1])
    except Exception as exc:
        print(f"V2 detector error: {exc}", file=sys.stderr)
        result = {
            "valid": False,
            "url": sys.argv[1],
            "normalizedUrl": None,
            "prediction": None,
            "phishingProbability": None,
            "riskScore": 0,
            "decision": "allow",
            "warnThreshold": None,
            "blockThreshold": None,
            "modelVersion": MODEL_VERSION,
            "modelAlgorithm": None,
            "modelDisplayName": None,
            "reasons": [],
            "error": str(exc),
        }
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
