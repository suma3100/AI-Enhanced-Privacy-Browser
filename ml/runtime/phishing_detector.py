import json
import math
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

import joblib
import numpy as np
import pandas as pd

MODEL_PATH = Path(__file__).resolve().with_name("best_phishing_detection_model.joblib")
PHISHING_LABEL = 1

WARN_THRESHOLD = 70
BLOCK_THRESHOLD = 90

SCALED_MODELS = {
    "Logistic Regression",
    "k-Nearest Neighbors",
    "Support Vector Classifier",
    "Naive Bayes",
}

KNOWN_BROWSER_TEST_DOMAINS = {
    "browserleaks.com",
}

SUSPICIOUS_WORDS = [
    "login",
    "logon",
    "signin",
    "verify",
    "verification",
    "update",
    "secure",
    "account",
    "bank",
    "wallet",
    "payment",
    "invoice",
    "billing",
    "recover",
    "confirm",
    "credential",
    "password",
    "reset",
    "alert",
    "support",
    "security",
    "authenticate",
    "unlock",
]

HIGH_RISK_HOST_HINTS = [
    "login",
    "verify",
    "secure",
    "account",
    "bank",
    "password",
    "wallet",
    "payment",
    "billing",
    "unlock",
]

SHORTENING_SERVICES = (
    r"bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|cli\.gs|"
    r"yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|su\.pr|twurl\.nl|snipurl\.com|"
    r"short\.to|budurl\.com|ping\.fm|post\.ly|bkite\.com|snipr\.com|fic\.kr|loopt\.us|"
    r"doiop\.com|short\.ie|kl\.am|wp\.me|rubyurl\.com|om\.ly|to\.ly|bit\.do|lnkd\.in|db\.tt|"
    r"qr\.ae|adf\.ly|bitly\.com|cur\.lv|ity\.im|q\.gs|po\.st|bc\.vc|u\.to|j\.mp|cutt\.us|"
    r"yourls\.org|prettylinkpro\.com|scrnch\.me|filoops\.info|vzturl\.com|qr\.net|1url\.com|v\.gd"
)

SUSPICIOUS_TLDS = {
    "zip",
    "review",
    "country",
    "kim",
    "cricket",
    "science",
    "work",
    "party",
    "gq",
    "link",
    "tk",
    "ml",
    "ga",
    "cf",
    "buzz",
    "top",
    "fit",
    "rest",
    "men",
}

BRAND_DOMAINS = {
    "paypal": {"paypal.com"},
    "google": {"google.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk"},
    "instagram": {"instagram.com"},
    "facebook": {"facebook.com", "fb.com", "meta.com", "messenger.com"},
    "netflix": {"netflix.com"},
    "bank": set(),
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "whatsapp": {"whatsapp.com"},
    "youtube": {"youtube.com", "youtu.be"},
    "github": {"github.com"},
}


def load_artifact():
    artifact = joblib.load(str(MODEL_PATH))

    return {
        "model_name": artifact.get("model_name", "Unknown"),
        "model": artifact["model"],
        "scaler": artifact.get("scaler"),
        "feature_columns": artifact["feature_columns"],
    }


ARTIFACT = load_artifact()
MODEL_NAME = ARTIFACT["model_name"]
MODEL = ARTIFACT["model"]
SCALER = ARTIFACT["scaler"]
FEATURE_COLUMNS = ARTIFACT["feature_columns"]


def normalize_url(url):
    url = str(url).strip()

    if not url:
        return ""

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url

    return url


def safe_parse(url):
    normalized = normalize_url(url)

    try:
        parsed = urlparse(normalized)
    except Exception:
        parsed = urlparse("http://invalid-url")

    return normalized, parsed


def get_hostname(parsed):
    return (parsed.netloc or "").split("@")[-1].split(":")[0].lower()


def get_registrable_domain(hostname):
    parts = [part for part in hostname.split(".") if part]

    if len(parts) >= 2:
        return ".".join(parts[-2:])

    return hostname


def is_ip_address(hostname):
    return int(bool(re.match(r"^(\d{1,3}\.){3}\d{1,3}$", hostname)))


def count_subdomains(hostname):
    if not hostname:
        return 0

    parts = [part for part in hostname.split(".") if part]
    return max(len(parts) - 2, 0) if len(parts) >= 2 else 0


def shannon_entropy(text):
    if not text:
        return 0.0

    counts = Counter(text)
    probabilities = [count / len(text) for count in counts.values()]
    return -sum(p * math.log2(p) for p in probabilities if p > 0)


def tokenize_text(text):
    return [token for token in re.split(r"[^a-zA-Z0-9]+", text.lower()) if token]


def count_matching_words(text, candidates):
    lowered = text.lower()
    return sum(1 for word in candidates if word in lowered)


def longest_digit_sequence(text):
    matches = re.findall(r"\d+", text)
    return max((len(match) for match in matches), default=0)


def is_known_browser_test_domain(hostname):
    registrable_domain = get_registrable_domain(hostname)
    return registrable_domain in KNOWN_BROWSER_TEST_DOMAINS


def extract_features(url):
    normalized, parsed = safe_parse(url)

    hostname = get_hostname(parsed)
    path = parsed.path or ""
    query = parsed.query or ""
    fragment = parsed.fragment or ""
    path_and_query_text = f"{hostname}{path}"

    domain_tokens = tokenize_text(hostname)
    path_tokens = tokenize_text(path)
    tld = hostname.split(".")[-1] if "." in hostname else ""

    digit_count = sum(char.isdigit() for char in normalized)
    letter_count = sum(char.isalpha() for char in normalized)
    special_char_count = sum(not char.isalnum() for char in normalized)
    total_length = len(normalized)

    suspicious_word_count = count_matching_words(path_and_query_text, SUSPICIOUS_WORDS)

    features = {
        "url_length": total_length,
        "domain_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "fragment_length": len(fragment),
        "dot_count": normalized.count("."),
        "hyphen_count": normalized.count("-"),
        "underscore_count": normalized.count("_"),
        "slash_count": normalized.count("/"),
        "question_count": normalized.count("?"),
        "equal_count": normalized.count("="),
        "ampersand_count": normalized.count("&"),
        "percent_count": normalized.count("%"),
        "digit_count": digit_count,
        "letter_count": letter_count,
        "special_char_count": special_char_count,
        "digit_ratio": digit_count / total_length if total_length else 0,
        "special_char_ratio": special_char_count / total_length if total_length else 0,
        "subdomain_count": count_subdomains(hostname),
        "has_ip_address": is_ip_address(hostname),
        "has_at_symbol": int("@" in normalized),
        "has_prefix_suffix": int("-" in hostname),
        "uses_https": int(parsed.scheme.lower() == "https"),
        "has_https_token_in_domain": int("https" in hostname),
        "has_redirection": int(normalized.rfind("//") > 7),
        "is_shortened": int(bool(re.search(SHORTENING_SERVICES, hostname))),
        "suspicious_word_count": suspicious_word_count,
        "brand_word_count": 0,
        "is_suspicious_tld": int(tld in SUSPICIOUS_TLDS),
        "domain_token_count": len(domain_tokens),
        "path_token_count": len(path_tokens),
        "avg_domain_token_length": np.mean([len(token) for token in domain_tokens]) if domain_tokens else 0,
        "avg_path_token_length": np.mean([len(token) for token in path_tokens]) if path_tokens else 0,
        "max_digit_sequence": longest_digit_sequence(normalized),
        "url_entropy": shannon_entropy(normalized),
        "has_port": int(":" in parsed.netloc and parsed.port is not None),
        "query_parameter_count": len([part for part in query.split("&") if part]),
        "double_slash_path_count": path.count("//"),
        "tilde_count": normalized.count("~"),
    }

    return features


def calculate_ml_risk_score(model, model_input):
    if hasattr(model, "predict_proba"):
        probabilities = model.predict_proba(model_input)[0]
        class_labels = list(model.classes_)

        if PHISHING_LABEL in class_labels:
            phishing_index = class_labels.index(PHISHING_LABEL)
            phishing_probability = probabilities[phishing_index]
        else:
            phishing_probability = 0.0

        return round(float(phishing_probability * 100), 2)

    prediction = model.predict(model_input)[0]
    return 100.0 if prediction == PHISHING_LABEL else 0.0


def calibrate_ml_score(ml_score, parsed, hostname, suspicious_word_count):
    adjusted = float(ml_score)
    reasons = []
    registrable_domain = get_registrable_domain(hostname)
    is_clean_https = parsed.scheme.lower() == "https" and suspicious_word_count == 0 and count_subdomains(hostname) <= 1

    if is_known_browser_test_domain(hostname):
        adjusted = min(adjusted, 12.0)
        reasons.append("Known browser security test domain reduced score.")

    elif is_clean_https and registrable_domain and parsed.query == "":
        adjusted = min(adjusted, 28.0)
        reasons.append("Calibrated down for a clean HTTPS domain with simple structure.")

    elif is_clean_https:
        adjusted = min(adjusted, 38.0)
        reasons.append("Calibrated down for clean HTTPS structure.")

    return adjusted, reasons


def adjust_risk_score(url, ml_score):
    normalized, parsed = safe_parse(url)
    hostname = get_hostname(parsed)
    registrable_domain = get_registrable_domain(hostname)
    features = extract_features(normalized)
    adjusted_score, reasons = calibrate_ml_score(
        ml_score=ml_score,
        parsed=parsed,
        hostname=hostname,
        suspicious_word_count=features["suspicious_word_count"],
    )

    heuristic_floor = 0.0
    general_text = f"{hostname}{parsed.path or ''}".lower()
    brand_hits = [brand for brand in BRAND_DOMAINS if brand in general_text]
    host_hint_count = count_matching_words(hostname, HIGH_RISK_HOST_HINTS)
    brand_impersonation = False

    if parsed.scheme.lower() == "http":
        adjusted_score += 18
        heuristic_floor = max(heuristic_floor, 48)
        reasons.append("Plain HTTP increased risk.")

    if features["is_suspicious_tld"]:
        adjusted_score += 16
        heuristic_floor = max(heuristic_floor, 74)
        reasons.append("Suspicious top-level domain increased risk.")

    if features["has_ip_address"]:
        adjusted_score += 22
        heuristic_floor = max(heuristic_floor, 88)
        reasons.append("IP-address host increased risk.")

    if features["subdomain_count"] >= 4:
        adjusted_score += 18
        heuristic_floor = max(heuristic_floor, 84)
        reasons.append("Many subdomains increased risk.")
    elif features["subdomain_count"] >= 2:
        adjusted_score += 10
        reasons.append("Multiple subdomains increased risk.")

    if features["is_shortened"]:
        adjusted_score += 16
        heuristic_floor = max(heuristic_floor, 78)
        reasons.append("URL shortener increased risk.")

    if features["suspicious_word_count"] >= 3:
        adjusted_score += 18
        heuristic_floor = max(heuristic_floor, 86)
        reasons.append("Multiple suspicious words increased risk.")
    elif features["suspicious_word_count"] >= 2:
        adjusted_score += 10
        heuristic_floor = max(heuristic_floor, 72)
        reasons.append("Suspicious word cluster increased risk.")
    elif features["suspicious_word_count"] == 1 and parsed.scheme.lower() == "http":
        adjusted_score += 8
        heuristic_floor = max(heuristic_floor, 72)
        reasons.append("Single suspicious word on plain HTTP increased risk.")

    for brand in brand_hits:
        allowed_domains = BRAND_DOMAINS.get(brand, set())

        if allowed_domains and registrable_domain not in allowed_domains:
            brand_impersonation = True
            break

    if brand_impersonation:
        adjusted_score += 20
        heuristic_floor = max(heuristic_floor, 90)
        reasons.append("Brand impersonation pattern increased risk.")

    if parsed.scheme.lower() == "http" and host_hint_count >= 1:
        heuristic_floor = max(heuristic_floor, 90)
        reasons.append("Plain HTTP host contains phishing-style lure terms.")

    if (
        parsed.scheme.lower() == "https"
        and features["suspicious_word_count"] == 0
        and features["subdomain_count"] == 0
        and not features["is_suspicious_tld"]
        and not features["has_ip_address"]
        and not features["is_shortened"]
    ):
        adjusted_score -= 12
        reasons.append("Clean HTTPS URL reduced risk.")

    final_score = max(adjusted_score, heuristic_floor)
    final_score = max(0.0, min(100.0, final_score))

    return round(final_score, 2), reasons, features


def classify_decision(risk_score):
    if risk_score >= BLOCK_THRESHOLD:
        return "phishing", "block", "High phishing risk detected after ML scoring and rule calibration."

    if risk_score >= WARN_THRESHOLD:
        return "suspicious", "warn", "Suspicious URL detected after ML scoring and rule calibration."

    return "legitimate", "allow", "Risk remained below warning threshold after calibration."


def detect_phishing_url(url):
    try:
        normalized_url = normalize_url(url)
        features = extract_features(normalized_url)
        features_df = pd.DataFrame([features])
        features_df = features_df.reindex(columns=FEATURE_COLUMNS, fill_value=0)
        features_df = features_df.replace([np.inf, -np.inf], np.nan).fillna(0)

        if MODEL_NAME in SCALED_MODELS and SCALER is not None:
            model_input = SCALER.transform(features_df)
        else:
            model_input = features_df

        ml_risk_score = calculate_ml_risk_score(MODEL, model_input)
        final_risk_score, adjustment_reasons, adjusted_features = adjust_risk_score(normalized_url, ml_risk_score)
        prediction, decision, base_reason = classify_decision(final_risk_score)

        reason = base_reason
        if adjustment_reasons:
            reason = f"{base_reason} {' '.join(adjustment_reasons)}"

        print(
            f"[DEBUG] URL: {normalized_url} | ML: {ml_risk_score} | Final: {final_risk_score} | Decision: {decision}",
            file=sys.stderr,
        )

        return {
            "url": normalized_url,
            "prediction": prediction,
            "risk_score": final_risk_score,
            "decision": decision,
            "reason": reason,
            "model_used": MODEL_NAME,
            "ml_risk_score": ml_risk_score,
            "adjustment_reasons": adjustment_reasons,
            "features": {
                "suspicious_word_count": adjusted_features["suspicious_word_count"],
                "subdomain_count": adjusted_features["subdomain_count"],
                "is_shortened": adjusted_features["is_shortened"],
                "is_suspicious_tld": adjusted_features["is_suspicious_tld"],
                "has_ip_address": adjusted_features["has_ip_address"],
                "uses_https": adjusted_features["uses_https"],
            },
        }

    except Exception as error:
        print(f"ERROR in phishing detection: {error}", file=sys.stderr)

        return {
            "url": str(url),
            "prediction": "unknown",
            "risk_score": 0,
            "decision": "allow",
            "reason": f"Safe fallback triggered: {error}",
            "model_used": MODEL_NAME if "MODEL_NAME" in globals() else "Unknown",
        }


if __name__ == "__main__":
    if len(sys.argv) > 1:
        test_url = sys.argv[1]
    else:
        test_url = "https://google.com"

    result = detect_phishing_url(test_url)
    print(json.dumps(result, indent=2))
