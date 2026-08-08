"""Extract unverified legitimate URL candidates from the old benign dataset."""

from __future__ import annotations

import csv
import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit

import pandas as pd
import tldextract


MAX_CANDIDATES = 5_000
MAX_PER_REGISTERED_DOMAIN = 5
SOURCE = "old_benign_dataset"
VERIFICATION_STATUS = "candidate_unverified"
EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=None, cache_dir=None)
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
URL_COLUMNS = ("url", "URL", "link", "uri", "target")
OUTPUT_COLUMNS = [
    "url",
    "normalized_url",
    "hostname",
    "registered_domain",
    "scheme",
    "source",
    "category",
    "verification_status",
    "notes",
]
PREFERENCE_TERMS = {
    "login",
    "signin",
    "sign-in",
    "account",
    "auth",
    "authentication",
    "payment",
    "pay",
    "support",
    "password",
    "order",
    "cart",
    "checkout",
}
MALWARE_OR_PHISHING_TERMS = {
    "phish",
    "phishing",
    "malware",
    "trojan",
    "ransomware",
    "keylogger",
    "payload",
    "exploit",
    "virus",
    "scam",
}
LOW_QUALITY_OR_ABUSE_TERMS = {
    "torrent",
    "adult",
    "blackhat",
    "warez",
    "crack",
    "keygen",
    "pirate",
    "xxx",
    "porn",
    "sex",
    "casino",
    "gambling",
}
CATEGORY_TERMS = {
    "password_reset": ("password", "reset", "recover", "recovery", "forgot"),
    "authentication": ("auth", "authentication", "oauth", "sso", "2fa", "mfa"),
    "login": ("login", "log-in", "signin", "sign-in", "signon", "sign-on"),
    "account": ("account", "profile", "settings", "member"),
    "payment": ("payment", "payments", "billing", "invoice", "pay"),
    "shopping": ("shop", "shopping", "order", "cart", "checkout", "store"),
    "banking": ("bank", "banking", "loan", "credit", "mortgage"),
    "government": ("gov", "irs", "tax", "dmv", "passport"),
    "education": ("edu", "university", "college", "school", "course"),
    "support": ("support", "help", "contact", "faq", "customer-service"),
}
PRIVATE_HOSTS = {"localhost", "local", "broadcasthost"}


@dataclass(frozen=True)
class NormalizedUrl:
    """A normalized URL and derived fields."""

    url: str
    normalized_url: str
    hostname: str
    registered_domain: str
    scheme: str
    path: str
    query: str


def repo_root() -> Path:
    """Return the repository root from this script path."""

    return Path(__file__).resolve().parents[2]


def registered_domain_for(hostname: str) -> str:
    """Extract the registered domain using tldextract without runtime downloads."""

    extracted = EXTRACTOR(hostname)
    return extracted.top_domain_under_public_suffix.lower().rstrip(".")


def is_valid_domain(hostname: str) -> bool:
    """Validate a regular DNS hostname."""

    hostname = hostname.lower().rstrip(".")
    if not hostname or len(hostname) > 253 or "." not in hostname:
        return False
    return all(DOMAIN_LABEL_RE.match(label) for label in hostname.split("."))


def is_ip_hostname(hostname: str) -> bool:
    """Return whether the hostname is an IP address."""

    try:
        ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        return False
    return True


def is_private_or_local_hostname(hostname: str) -> bool:
    """Reject localhost and private-network hostnames."""

    lowered = hostname.lower().rstrip(".")
    if lowered in PRIVATE_HOSTS or lowered.endswith(".local"):
        return True
    try:
        address = ipaddress.ip_address(lowered.strip("[]"))
    except ValueError:
        return False
    return address.is_private or address.is_loopback or address.is_link_local


def normalize_url(raw_url: str) -> tuple[NormalizedUrl | None, str | None]:
    """Normalize a URL using the same rules as V2 dataset preparation."""

    original_url = str(raw_url).strip()
    if not original_url:
        return None, "blank_url"

    try:
        parsed = urlsplit(original_url)
    except ValueError as exc:
        return None, f"malformed_url: {exc}"

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return None, "unsupported_scheme"

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        return None, "missing_hostname"
    if is_ip_hostname(hostname):
        return None, "ip_hostname"
    if is_private_or_local_hostname(hostname):
        return None, "private_or_local_hostname"
    if not is_valid_domain(hostname):
        return None, "invalid_hostname"

    try:
        port = parsed.port
    except ValueError as exc:
        return None, f"invalid_port: {exc}"

    registered_domain = registered_domain_for(hostname)
    if not registered_domain or not is_valid_domain(registered_domain):
        return None, "empty_registered_domain"

    netloc = hostname
    if port is not None and not (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    ):
        netloc = f"{hostname}:{port}"

    path = parsed.path or "/"
    normalized_url = urlunsplit((scheme, netloc, path, parsed.query, ""))
    return (
        NormalizedUrl(
            url=original_url,
            normalized_url=normalized_url,
            hostname=hostname,
            registered_domain=registered_domain,
            scheme=scheme,
            path=path,
            query=parsed.query,
        ),
        None,
    )


def read_old_benign_urls(path: Path) -> list[str]:
    """Read URLs from the old benign dataset, with safe URL-column detection."""

    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        sample = handle.read(4096)
        handle.seek(0)
        has_header = csv.Sniffer().has_header(sample) if sample.strip() else False
        if has_header:
            reader = csv.DictReader(handle)
            if not reader.fieldnames:
                return []
            url_column = find_url_column(reader.fieldnames)
            return [row[url_column].strip() for row in reader if row.get(url_column, "").strip()]

        reader = csv.reader(handle)
        urls: list[str] = []
        for row in reader:
            if not row:
                continue
            if len(row) == 1:
                urls.append(row[0].strip())
                continue
            url_column_index = find_url_column_index(row)
            urls.append(row[url_column_index].strip())
        return [url for url in urls if url]


def find_url_column(columns: list[str]) -> str:
    """Find a likely URL column from header names."""

    lowered = {column.lower().strip(): column for column in columns}
    for candidate in URL_COLUMNS:
        if candidate.lower() in lowered:
            return lowered[candidate.lower()]
    for column in columns:
        if "url" in column.lower() or "link" in column.lower():
            return column
    raise ValueError(f"No URL column found in old benign dataset columns: {columns}")


def find_url_column_index(row: list[str]) -> int:
    """Find a URL-looking field in a headerless CSV row."""

    for index, value in enumerate(row):
        lowered = value.strip().lower()
        if lowered.startswith(("http://", "https://")):
            return index
    return 0


def read_phishtank_urls(path: Path) -> list[str]:
    """Read PhishTank URLs using safe URL-column detection."""

    frame = pd.read_csv(path, dtype=str, keep_default_na=False)
    url_column = find_url_column(list(frame.columns))
    return [url for url in frame[url_column].astype(str).tolist() if url.strip()]


def read_openphish_urls(path: Path) -> list[str]:
    """Read OpenPhish URLs, one per non-empty line."""

    return [
        line.strip()
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip()
    ]


def read_tranco_domains(path: Path) -> set[str]:
    """Read Tranco rank/domain or domain-only rows into a registered-domain set."""

    domains: set[str] = set()
    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        for row in csv.reader(handle):
            if not row:
                continue
            domain = row[1] if len(row) >= 2 and row[0].strip().isdigit() else row[0]
            domain = domain.strip().lower().rstrip(".")
            if domain:
                domains.add(domain)
    return domains


def build_phishing_overlap_sets(urls: list[str]) -> tuple[set[str], set[str], set[str]]:
    """Build normalized URL, hostname, and registered-domain sets from phishing feeds."""

    normalized_urls: set[str] = set()
    hostnames: set[str] = set()
    registered_domains: set[str] = set()
    for url in urls:
        normalized, _ = normalize_url(url)
        if normalized is None:
            continue
        normalized_urls.add(normalized.normalized_url)
        hostnames.add(normalized.hostname)
        registered_domains.add(normalized.registered_domain)
    return normalized_urls, hostnames, registered_domains


def has_obvious_malware_or_phishing_terms(normalized: NormalizedUrl) -> bool:
    """Reject URLs containing obvious malware or phishing-feed terms."""

    lowered = normalized.normalized_url.lower()
    return any(term in lowered for term in MALWARE_OR_PHISHING_TERMS)


def has_low_quality_or_abuse_terms(normalized: NormalizedUrl) -> bool:
    """Reject poor-quality manual candidates from adult, piracy, or abuse contexts."""

    lowered = normalized.normalized_url.lower()
    return any(term in lowered for term in LOW_QUALITY_OR_ABUSE_TERMS)


def has_preferred_pattern(normalized: NormalizedUrl) -> bool:
    """Return whether a URL has realistic hard-negative browsing patterns."""

    path_segments = [segment for segment in normalized.path.split("/") if segment]
    searchable = normalized.normalized_url.lower()
    return (
        normalized.path not in {"", "/"}
        or bool(normalized.query)
        or len(path_segments) >= 2
        or any(term in searchable for term in PREFERENCE_TERMS)
    )


def categorize(normalized: NormalizedUrl) -> str:
    """Assign one category to a candidate URL."""

    searchable = f"{normalized.normalized_url} {normalized.registered_domain}".lower()
    for category, terms in CATEGORY_TERMS.items():
        if any(term in searchable for term in terms):
            return category
    if normalized.query:
        return "query_url"
    return "general_path"


def extract_candidates(
    urls: list[str],
    tranco_domains: set[str],
    phishing_normalized_urls: set[str],
    phishing_hostnames: set[str],
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Extract filtered, deduplicated, capped legitimate candidates."""

    rows: list[dict[str, str]] = []
    seen_normalized_urls: set[str] = set()
    invalid_count = 0
    phishing_url_overlap_removals = 0
    phishing_hostname_overlap_removals = 0
    malware_term_removals = 0
    low_quality_term_removals = 0
    low_value_pattern_removals = 0
    duplicate_removals = 0
    non_tranco_domain_removals = 0
    per_domain_counts: dict[str, int] = {}

    for url in urls:
        normalized, reason = normalize_url(url)
        if normalized is None:
            invalid_count += 1
            continue
        if normalized.registered_domain not in tranco_domains:
            non_tranco_domain_removals += 1
            continue
        if normalized.normalized_url in phishing_normalized_urls:
            phishing_url_overlap_removals += 1
            continue
        if normalized.hostname in phishing_hostnames:
            phishing_hostname_overlap_removals += 1
            continue
        if has_obvious_malware_or_phishing_terms(normalized):
            malware_term_removals += 1
            continue
        if has_low_quality_or_abuse_terms(normalized):
            low_quality_term_removals += 1
            continue
        if not has_preferred_pattern(normalized):
            low_value_pattern_removals += 1
            continue
        if normalized.normalized_url in seen_normalized_urls:
            duplicate_removals += 1
            continue
        if per_domain_counts.get(normalized.registered_domain, 0) >= MAX_PER_REGISTERED_DOMAIN:
            continue

        category = categorize(normalized)
        seen_normalized_urls.add(normalized.normalized_url)
        per_domain_counts[normalized.registered_domain] = (
            per_domain_counts.get(normalized.registered_domain, 0) + 1
        )
        rows.append(
            {
                "url": normalized.url,
                "normalized_url": normalized.normalized_url,
                "hostname": normalized.hostname,
                "registered_domain": normalized.registered_domain,
                "scheme": normalized.scheme,
                "source": SOURCE,
                "category": category,
                "verification_status": VERIFICATION_STATUS,
                "notes": "Extracted from old benign dataset; manually verify before use.",
            }
        )
        if len(rows) >= MAX_CANDIDATES:
            break

    frame = pd.DataFrame(rows, columns=OUTPUT_COLUMNS)
    summary = {
        "input_count": len(urls),
        "valid_count": len(urls) - invalid_count,
        "invalid_count": invalid_count,
        "phishing_url_overlap_removals": phishing_url_overlap_removals,
        "phishing_hostname_overlap_removals": phishing_hostname_overlap_removals,
        "malware_or_phishing_term_removals": malware_term_removals,
        "low_quality_or_abuse_term_removals": low_quality_term_removals,
        "low_value_pattern_removals": low_value_pattern_removals,
        "non_tranco_domain_removals": non_tranco_domain_removals,
        "duplicate_removals": duplicate_removals,
        "final_candidate_count": int(len(frame)),
    }
    return frame, summary


def add_summary_stats(frame: pd.DataFrame, summary: dict[str, Any]) -> None:
    """Add distribution and URL-length statistics to the audit summary."""

    if frame.empty:
        summary.update(
            {
                "http_https_distribution": {},
                "path_query_distribution": {},
                "category_distribution": {},
                "top_registered_domains": {},
                "url_length_statistics": {},
            }
        )
        return

    path_is_non_root = frame["normalized_url"].map(lambda url: (urlsplit(url).path or "/") != "/")
    has_query = frame["normalized_url"].map(lambda url: bool(urlsplit(url).query))
    url_lengths = frame["url"].map(len)

    summary["http_https_distribution"] = value_counts(frame["scheme"])
    summary["path_query_distribution"] = {
        "non_root_path_count": int(path_is_non_root.sum()),
        "non_root_path_percent": pct(int(path_is_non_root.sum()), len(frame)),
        "query_count": int(has_query.sum()),
        "query_percent": pct(int(has_query.sum()), len(frame)),
    }
    summary["category_distribution"] = value_counts(frame["category"])
    summary["top_registered_domains"] = value_counts(frame["registered_domain"], limit=20)
    summary["url_length_statistics"] = {
        "average": round(float(url_lengths.mean()), 4),
        "median": round(float(url_lengths.median()), 4),
        "min": int(url_lengths.min()),
        "max": int(url_lengths.max()),
        "p25": round(float(url_lengths.quantile(0.25)), 4),
        "p75": round(float(url_lengths.quantile(0.75)), 4),
        "p90": round(float(url_lengths.quantile(0.90)), 4),
        "p95": round(float(url_lengths.quantile(0.95)), 4),
        "p99": round(float(url_lengths.quantile(0.99)), 4),
    }


def value_counts(series: pd.Series, limit: int | None = None) -> dict[str, int]:
    """Return JSON-friendly value counts."""

    counts = series.value_counts()
    if limit is not None:
        counts = counts.head(limit)
    return {str(key): int(value) for key, value in counts.items()}


def pct(part: int, total: int) -> float:
    """Return rounded percentage."""

    return round((part / total) * 100, 4) if total else 0.0


def write_outputs(root: Path, candidates: pd.DataFrame, summary: dict[str, Any]) -> None:
    """Write candidate CSV and audit JSON."""

    legitimate_dir = root / "ml" / "data" / "raw" / "legitimate"
    audit_dir = root / "ml" / "data" / "audit"
    legitimate_dir.mkdir(parents=True, exist_ok=True)
    audit_dir.mkdir(parents=True, exist_ok=True)
    candidates.to_csv(
        legitimate_dir / "legitimate_candidates_from_old.csv", index=False
    )
    (audit_dir / "legitimate_candidate_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
    )


def print_summary(summary: dict[str, Any], candidates: pd.DataFrame) -> None:
    """Print a clear extraction summary."""

    print("\nLegitimate Candidate Extraction Summary")
    print("=======================================")
    print(f"Input count: {summary['input_count']}")
    print(f"Valid count: {summary['valid_count']}")
    print(f"Invalid count: {summary['invalid_count']}")
    print(
        "Phishing URL overlap removals: "
        f"{summary['phishing_url_overlap_removals']}"
    )
    print(
        "Phishing hostname overlap removals: "
        f"{summary['phishing_hostname_overlap_removals']}"
    )
    print(f"Duplicate removals: {summary['duplicate_removals']}")
    print(f"Non-Tranco domain removals: {summary['non_tranco_domain_removals']}")
    print(
        "Low-quality or abuse-term removals: "
        f"{summary['low_quality_or_abuse_term_removals']}"
    )
    print(f"Final candidate count: {summary['final_candidate_count']}")
    print(f"HTTP/HTTPS distribution: {summary['http_https_distribution']}")
    print(f"Path/query distribution: {summary['path_query_distribution']}")
    print(f"Category distribution: {summary['category_distribution']}")
    print("Top 20 registered domains:")
    for domain, count in summary["top_registered_domains"].items():
        print(f"  {domain}: {count}")
    print(f"URL-length statistics: {summary['url_length_statistics']}")
    print("\nFirst 20 candidate rows:")
    if candidates.empty:
        print("  No candidates extracted.")
    else:
        print(candidates.head(20).to_string(index=False))


def main() -> None:
    """Extract legitimate candidates and write audit artifacts."""

    root = repo_root()
    old_benign_path = root / "ml" / "data" / "raw" / "old" / "1.Benign_list_big_final.csv"
    tranco_path = root / "ml" / "data" / "raw" / "legitimate" / "tranco_top_sites.csv"
    phishtank_path = root / "ml" / "data" / "raw" / "phishing" / "phishtank_verified.csv"
    openphish_path = root / "ml" / "data" / "raw" / "phishing" / "openphish_feed.txt"

    old_urls = read_old_benign_urls(old_benign_path)
    tranco_domains = read_tranco_domains(tranco_path)
    phishing_urls = read_phishtank_urls(phishtank_path) + read_openphish_urls(openphish_path)
    phishing_normalized_urls, phishing_hostnames, phishing_registered_domains = (
        build_phishing_overlap_sets(phishing_urls)
    )
    candidates, summary = extract_candidates(
        old_urls, tranco_domains, phishing_normalized_urls, phishing_hostnames
    )
    summary["tranco_domain_count"] = len(tranco_domains)
    summary["phishing_registered_domains_loaded"] = len(phishing_registered_domains)
    add_summary_stats(candidates, summary)
    write_outputs(root, candidates, summary)
    print_summary(summary, candidates)


if __name__ == "__main__":
    main()
