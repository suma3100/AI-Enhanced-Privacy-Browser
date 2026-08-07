import argparse
import json
import math
import os
import pickle
import re
import sys
from pathlib import Path
from urllib.parse import urlparse


SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
}

SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "bank",
    "confirm",
    "password",
    "signin",
    "wallet",
    "free",
    "bonus",
    "limited",
]

BRAND_WORDS = [
    "paypal",
    "google",
    "facebook",
    "microsoft",
    "apple",
    "amazon",
    "netflix",
    "instagram",
    "whatsapp",
]

SUSPICIOUS_TLDS = {"zip", "mov", "click", "top", "xyz", "tk", "ml", "ga", "cf", "gq"}


def entropy(value):
    if not value:
        return 0.0
    counts = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    total = len(value)
    return round(-sum((count / total) * math.log2(count / total) for count in counts.values()), 4)


def has_ip_address(hostname):
    return int(bool(re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", hostname or "")))


def max_digit_sequence(value):
    sequences = re.findall(r"\d+", value)
    return max((len(item) for item in sequences), default=0)


def avg_token_length(tokens):
    return sum(len(token) for token in tokens) / len(tokens) if tokens else 0


def extract_features(url):
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    fragment = parsed.fragment or ""
    domain_tokens = [item for item in re.split(r"[.-]+", hostname) if item]
    path_tokens = [item for item in re.split(r"[^a-zA-Z0-9]+", path) if item]
    digits = re.findall(r"\d", url)
    letters = re.findall(r"[a-zA-Z]", url)
    special_chars = re.findall(r"[^a-zA-Z0-9]", url)
    tld = hostname.rsplit(".", 1)[-1] if "." in hostname else ""
    after_scheme = url.split("://", 1)[-1]

    return {
        "url_length": len(url),
        "domain_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "fragment_length": len(fragment),
        "dot_count": url.count("."),
        "hyphen_count": url.count("-"),
        "underscore_count": url.count("_"),
        "slash_count": url.count("/"),
        "question_count": url.count("?"),
        "equal_count": url.count("="),
        "ampersand_count": url.count("&"),
        "percent_count": url.count("%"),
        "digit_count": len(digits),
        "letter_count": len(letters),
        "special_char_count": len(special_chars),
        "digit_ratio": len(digits) / len(url) if url else 0,
        "special_char_ratio": len(special_chars) / len(url) if url else 0,
        "subdomain_count": max(0, len(domain_tokens) - 2),
        "has_ip_address": has_ip_address(hostname),
        "has_at_symbol": int("@" in url),
        "has_prefix_suffix": int("-" in hostname),
        "uses_https": int(parsed.scheme == "https"),
        "has_https_token_in_domain": int("https" in hostname),
        "has_redirection": int("//" in after_scheme),
        "is_shortened": int(hostname.replace("www.", "") in SHORTENERS),
        "suspicious_word_count": sum(1 for word in SUSPICIOUS_WORDS if word in url.lower()),
        "brand_word_count": sum(1 for word in BRAND_WORDS if word in url.lower()),
        "is_suspicious_tld": int(tld in SUSPICIOUS_TLDS),
        "domain_token_count": len(domain_tokens),
        "path_token_count": len(path_tokens),
        "avg_domain_token_length": avg_token_length(domain_tokens),
        "avg_path_token_length": avg_token_length(path_tokens),
        "max_digit_sequence": max_digit_sequence(url),
        "url_entropy": entropy(url),
        "has_port": int(parsed.port is not None) if parsed.hostname else 0,
        "query_parameter_count": query.count("="),
        "double_slash_path_count": path.count("//"),
        "tilde_count": url.count("~"),
    }


def heuristic_prediction(url):
    features = extract_features(url)
    score = 0
    if features["url_length"] > 90:
        score += 12
    if features["subdomain_count"] >= 3:
        score += 12
    if features["has_ip_address"]:
        score += 18
    if features["has_at_symbol"]:
        score += 18
    if features["has_prefix_suffix"]:
        score += 8
    if not features["uses_https"]:
        score += 10
    if features["has_https_token_in_domain"]:
        score += 14
    if features["has_redirection"]:
        score += 10
    if features["is_shortened"]:
        score += 12
    if features["is_suspicious_tld"]:
        score += 10
    score += min(20, features["suspicious_word_count"] * 6)
    score = min(100, score)

    if score >= 80:
        prediction = "phishing"
    elif score >= 55:
        prediction = "suspicious"
    else:
        prediction = "safe"

    return {
        "prediction": prediction,
        "confidence": round(score / 100, 2),
        "risk_score": score,
        "source": "python-heuristic",
        "features": features,
    }


def load_feature_columns(base_dir):
    with open(base_dir / "feature_columns.json", "r", encoding="utf-8") as handle:
        return json.load(handle)


def load_model(base_dir):
    model_paths = [
        base_dir / "phishing_model.pkl",
        base_dir / "phishing_model.joblib",
        base_dir.parent / "phishing_notebook_outputs" / "best_phishing_detection_model.joblib",
    ]

    for model_path in model_paths:
        if not model_path.exists():
            continue

        if model_path.suffix == ".joblib":
            try:
                import joblib

                loaded = joblib.load(model_path)
                return unwrap_model(loaded), str(model_path)
            except Exception:
                continue

        with open(model_path, "rb") as handle:
            return unwrap_model(pickle.load(handle)), str(model_path)

    return None, ""


def unwrap_model(loaded):
    if not isinstance(loaded, dict):
        return loaded

    for key in ["model", "best_model", "estimator", "pipeline", "classifier"]:
        candidate = loaded.get(key)
        if hasattr(candidate, "predict") or hasattr(candidate, "predict_proba"):
            return candidate

    return loaded


def model_prediction(url, base_dir):
    model, model_path = load_model(base_dir)
    if model is None:
        return None

    features = extract_features(url)
    feature_columns = load_feature_columns(base_dir)
    row = [[features.get(column, 0) for column in feature_columns]]

    probability = None
    if hasattr(model, "predict_proba"):
        probability = float(model.predict_proba(row)[0][1])
    else:
        prediction_value = int(model.predict(row)[0])
        probability = 1.0 if prediction_value == 1 else 0.0

    risk_score = int(round(probability * 100))
    if risk_score >= 80:
        prediction = "phishing"
    elif risk_score >= 55:
        prediction = "suspicious"
    else:
        prediction = "safe"

    return {
        "prediction": prediction,
        "confidence": round(probability, 4),
        "risk_score": risk_score,
        "source": "python-model",
        "model_path": model_path,
        "features": features,
    }


def main():
    parser = argparse.ArgumentParser(description="Phishing URL inference")
    parser.add_argument("--url", required=True)
    args = parser.parse_args()

    base_dir = Path(__file__).resolve().parent
    url = args.url.strip()

    if not re.match(r"^https?://", url, re.IGNORECASE):
        print(
            json.dumps(
                {
                    "prediction": "suspicious",
                    "confidence": 0.75,
                    "risk_score": 75,
                    "source": "python-protocol-guard",
                    "reason": "URL is not HTTP or HTTPS.",
                }
            )
        )
        return

    result = model_prediction(url, base_dir)
    if result is None:
        result = heuristic_prediction(url)
        result["reason"] = "ML model unavailable; used Python heuristic fallback."

    result["url"] = url
    print(json.dumps(result))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(
            json.dumps(
                {
                    "prediction": "suspicious",
                    "confidence": 0.6,
                    "risk_score": 60,
                    "source": "python-error-fallback",
                    "reason": str(error),
                }
            )
        )
        sys.exit(0)
