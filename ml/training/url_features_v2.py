"""Deterministic URL-only feature extraction for phishing detection V2."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import parse_qsl, unquote, urlsplit

import pandas as pd


SUSPICIOUS_TLDS = {
    "app", "bar", "biz", "buzz", "cc", "cf", "click", "club", "cn", "cfd",
    "fit", "ga", "gq", "icu", "info", "link", "live", "lol", "ml", "mom",
    "monster", "online", "pw", "rest", "ru", "shop", "site", "space", "tk",
    "top", "work", "xyz", "zip",
}
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at", "s.id", "rb.gy", "lnkd.in",
    "bitly.com", "tiny.cc",
}
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "account", "verify", "secure", "update", "payment",
    "bank", "password", "authentication", "support", "confirm", "wallet",
    "invoice", "limited", "suspended", "alert", "unlock",
]
BRAND_TERMS = [
    "google", "facebook", "microsoft", "apple", "amazon", "paypal", "netflix",
    "instagram", "whatsapp", "telegram", "bankofamerica", "chase", "wellsfargo",
    "allegro", "dhl", "fedex", "ups", "steam", "coinbase", "binance",
]
SPECIAL_CHARS = ["@", "-", "_", ".", "/", "?", "&", "=", "%", "~"]
TOKEN_RE = re.compile(r"[a-z0-9]+")


def extract_features(frame: pd.DataFrame) -> pd.DataFrame:
    """Extract deterministic URL-only numeric features from dataset rows."""

    rows = [features_for_row(row) for _, row in frame.iterrows()]
    features = pd.DataFrame(rows)
    return features.reindex(columns=feature_names(), fill_value=0)


def feature_names() -> list[str]:
    """Return stable feature names in training/runtime order."""

    names = [
        "url_length",
        "hostname_length",
        "path_length",
        "query_length",
        "dot_count",
        "subdomain_count",
        "hyphen_count",
        "digit_count",
        "digit_ratio",
        "path_segment_count",
        "query_parameter_count",
        "entropy",
        "is_ip_hostname",
        "has_explicit_port",
        "is_punycode",
        "is_https",
        "has_at_symbol",
        "has_double_slash_in_path",
        "is_suspicious_tld",
        "is_url_shortener",
        "suspicious_keyword_count",
        "brand_term_count",
        "brand_in_hostname_count",
        "brand_in_path_count",
        "encoded_character_ratio",
        "has_repeated_character_pattern",
        "hostname_token_count",
        "path_token_count",
        "max_hostname_token_length",
        "max_path_token_length",
        "vowel_ratio_hostname",
    ]
    names.extend(f"char_count_{safe_char_name(char)}" for char in SPECIAL_CHARS)
    names.extend(f"keyword_{keyword}" for keyword in SUSPICIOUS_KEYWORDS)
    names.extend(f"brand_{brand}" for brand in BRAND_TERMS)
    return names


def features_for_row(row: pd.Series) -> dict[str, float | int]:
    """Extract feature values for a single URL row."""

    url = str(row.get("normalized_url") or row.get("url") or "")
    hostname = str(row.get("hostname") or urlsplit(url).hostname or "").lower()
    registered_domain = str(row.get("registered_domain") or "").lower()
    parsed = urlsplit(url)
    path = parsed.path or "/"
    query = parsed.query
    decoded_url = unquote(url).lower()
    decoded_path_query = unquote(f"{path}?{query}" if query else path).lower()
    hostname_tokens = TOKEN_RE.findall(hostname)
    path_tokens = TOKEN_RE.findall(path.lower())
    tld = registered_domain.split(".")[-1] if "." in registered_domain else ""
    digit_count = sum(char.isdigit() for char in url)
    brand_hostname = sum(1 for brand in BRAND_TERMS if brand in hostname)
    brand_path = sum(1 for brand in BRAND_TERMS if brand in path.lower())

    features: dict[str, float | int] = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "dot_count": url.count("."),
        "subdomain_count": max(0, count_subdomains(hostname, registered_domain) - 1),
        "hyphen_count": url.count("-"),
        "digit_count": digit_count,
        "digit_ratio": ratio(digit_count, len(url)),
        "path_segment_count": len([segment for segment in path.split("/") if segment]),
        "query_parameter_count": len(parse_qsl(query, keep_blank_values=True)),
        "entropy": shannon_entropy(url),
        "is_ip_hostname": int(is_ip_hostname(hostname)),
        "has_explicit_port": int(has_explicit_port(parsed.netloc, parsed.scheme)),
        "is_punycode": int(any(label.startswith("xn--") for label in hostname.split("."))),
        "is_https": int(parsed.scheme.lower() == "https"),
        "has_at_symbol": int("@" in url),
        "has_double_slash_in_path": int("//" in path),
        "is_suspicious_tld": int(tld in SUSPICIOUS_TLDS),
        "is_url_shortener": int(registered_domain in SHORTENER_DOMAINS),
        "suspicious_keyword_count": sum(
            1 for keyword in SUSPICIOUS_KEYWORDS if keyword in decoded_path_query
        ),
        "brand_term_count": brand_hostname + brand_path,
        "brand_in_hostname_count": brand_hostname,
        "brand_in_path_count": brand_path,
        "encoded_character_ratio": ratio(url.count("%"), len(url)),
        "has_repeated_character_pattern": int(bool(re.search(r"(.)\1{3,}", url))),
        "hostname_token_count": len(hostname_tokens),
        "path_token_count": len(path_tokens),
        "max_hostname_token_length": max([len(token) for token in hostname_tokens] or [0]),
        "max_path_token_length": max([len(token) for token in path_tokens] or [0]),
        "vowel_ratio_hostname": ratio(
            sum(char in "aeiou" for char in hostname), len(hostname)
        ),
    }
    for char in SPECIAL_CHARS:
        features[f"char_count_{safe_char_name(char)}"] = url.count(char)
    for keyword in SUSPICIOUS_KEYWORDS:
        features[f"keyword_{keyword}"] = int(keyword in decoded_path_query)
    for brand in BRAND_TERMS:
        features[f"brand_{brand}"] = int(brand in decoded_url)
    return features


def count_subdomains(hostname: str, registered_domain: str) -> int:
    """Count hostname labels before registered domain."""

    if not hostname or not registered_domain:
        return 0
    if hostname == registered_domain:
        return 0
    if hostname.endswith(f".{registered_domain}"):
        prefix = hostname[: -(len(registered_domain) + 1)]
        return len([part for part in prefix.split(".") if part])
    return max(0, len(hostname.split(".")) - len(registered_domain.split(".")))


def has_explicit_port(netloc: str, scheme: str) -> bool:
    """Detect explicit non-default ports."""

    match = re.search(r":(\d+)$", netloc or "")
    if not match:
        return False
    port = int(match.group(1))
    return not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443))


def is_ip_hostname(hostname: str) -> bool:
    """Return whether hostname is an IP address."""

    try:
        ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        return False
    return True


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy for a string."""

    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return round(-sum((count / length) * math.log2(count / length) for count in counts.values()), 6)


def ratio(part: int | float, total: int | float) -> float:
    """Return a safe ratio."""

    return round(float(part) / float(total), 6) if total else 0.0


def safe_char_name(char: str) -> str:
    """Return feature-safe names for special characters."""

    return {
        "@": "at",
        "-": "hyphen",
        "_": "underscore",
        ".": "dot",
        "/": "slash",
        "?": "question",
        "&": "ampersand",
        "=": "equals",
        "%": "percent",
        "~": "tilde",
    }[char]
