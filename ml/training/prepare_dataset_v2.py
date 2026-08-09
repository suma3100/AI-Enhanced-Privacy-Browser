"""Prepare the final V2 phishing dataset without training any model."""

from __future__ import annotations

import json
import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import pandas as pd
try:
    import tldextract
except Exception:  # pragma: no cover - environment-specific fallback
    tldextract = None


RANDOM_STATE = 42
MAX_PER_CLASS = 20_000
MAX_PHISHING_PER_DOMAIN = 5
TARGET_LEGITIMATE_NON_ROOT_PATH_PERCENT = 45.0
TARGET_LEGITIMATE_QUERY_PERCENT = 15.0
VALIDATED_PATHS_SOURCE = "validated_old_benign"
VALIDATED_INTERNAL_SOURCE = "tranco_internal_link"
VALIDATED_SUBDOMAIN_HOMEPAGE_SOURCE = "validated_subdomain_homepage"
VALIDATED_HARD_NEGATIVE_SOURCES = {
    VALIDATED_PATHS_SOURCE,
    VALIDATED_INTERNAL_SOURCE,
    VALIDATED_SUBDOMAIN_HOMEPAGE_SOURCE,
}
OUTPUT_COLUMNS = [
    "url",
    "normalized_url",
    "hostname",
    "registered_domain",
    "scheme",
    "label",
    "class_name",
    "source",
]
TRUTHY_VALUES = {"1", "true", "yes", "y", "online", "verified"}
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
COMMON_TWO_PART_SUFFIXES = {
    "ac.in", "ac.uk", "co.in", "co.jp", "co.uk", "com.au", "com.br", "com.cn",
    "com.mx", "com.tr", "com.tw", "com.ua", "edu.au", "gov.in", "gov.uk",
    "net.au", "net.in", "org.au", "org.in", "org.uk",
}


class _FallbackExtracted:
    def __init__(self, hostname: str) -> None:
        labels = [label for label in hostname.lower().rstrip(".").split(".") if label]
        suffix_len = 2 if len(labels) >= 3 and ".".join(labels[-2:]) in COMMON_TWO_PART_SUFFIXES else 1
        self.top_domain_under_public_suffix = (
            ".".join(labels[-(suffix_len + 1):]) if len(labels) > suffix_len else hostname
        )


class _FallbackTldExtract:
    def __call__(self, hostname: str) -> _FallbackExtracted:
        return _FallbackExtracted(hostname)


EXTRACTOR = (
    tldextract.TLDExtract(suffix_list_urls=None, cache_dir=None)
    if tldextract is not None and hasattr(tldextract, "TLDExtract")
    else _FallbackTldExtract()
)
KNOWN_SHARED_HOSTING_DOMAINS = {
    "blogspot.com",
    "firebaseapp.com",
    "github.io",
    "glitch.me",
    "googleusercontent.com",
    "netlify.app",
    "pages.dev",
    "replit.app",
    "vercel.app",
    "web.app",
    "weebly.com",
    "wixsite.com",
    "wixstudio.com",
}
DOWNLOAD_EXTENSIONS = {
    ".7z", ".apk", ".avi", ".bin", ".csv", ".dmg", ".doc", ".docx", ".exe",
    ".gz", ".iso", ".jpeg", ".jpg", ".mov", ".mp3", ".mp4", ".msi", ".pdf",
    ".png", ".ppt", ".pptx", ".rar", ".tar", ".tgz", ".wav", ".xls", ".xlsx",
    ".zip",
}
REJECT_TERMS = {
    "adult", "blackhat", "casino", "crack", "gambling", "keygen", "malware",
    "onlyfans", "phish", "phishing", "pirate", "porn", "redtube", "scam", "sex",
    "torrent", "warez", "xhamster", "xvideos", "xxx",
}
PLACEHOLDER_TERMS = {
    "domain-for-sale", "domain_for_sale", "parked", "placeholder", "coming-soon",
    "under-construction",
}
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at", "s.id", "rb.gy", "lnkd.in",
    "bitly.com", "tiny.cc",
}


@dataclass(frozen=True)
class RawRecord:
    """A source URL before URL normalization."""

    url: str
    label: int
    class_name: str
    source: str


def repo_root() -> Path:
    """Return the repository root from this script path."""

    return Path(__file__).resolve().parents[2]


def is_truthy(value: Any) -> bool:
    """Return whether a source flag should be treated as enabled."""

    return str(value).strip().lower() in TRUTHY_VALUES


def is_valid_domain(hostname: str) -> bool:
    """Validate a DNS hostname or registered domain."""

    hostname = hostname.strip().lower().rstrip(".")
    if not hostname or len(hostname) > 253 or "." not in hostname:
        return False
    labels = hostname.split(".")
    return all(DOMAIN_LABEL_RE.match(label) for label in labels)


def is_ip_hostname(hostname: str) -> bool:
    """Return whether a hostname is an IP address."""

    try:
        ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        return False
    return True


def is_private_or_local_hostname(hostname: str) -> bool:
    """Return whether a hostname is localhost or private-network address."""

    lowered = hostname.lower().rstrip(".")
    if lowered in {"localhost", "local", "broadcasthost"} or lowered.endswith(".local"):
        return True
    try:
        address = ipaddress.ip_address(lowered.strip("[]"))
    except ValueError:
        return False
    return address.is_private or address.is_loopback or address.is_link_local


def registered_domain_for(hostname: str) -> str:
    """Extract a registered domain without downloading the suffix list."""

    extracted = EXTRACTOR(hostname)
    return extracted.top_domain_under_public_suffix.lower().rstrip(".")


def normalize_url(raw_url: str) -> tuple[dict[str, Any] | None, str | None]:
    """Normalize a URL and return a record fragment or an invalid reason."""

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

    return {
        "url": original_url,
        "normalized_url": normalized_url,
        "hostname": hostname,
        "registered_domain": registered_domain,
        "scheme": scheme,
    }, None


def read_csv_text(path: Path) -> pd.DataFrame:
    """Read a text CSV with strings and clear error context."""

    try:
        return pd.read_csv(
            path, dtype=str, keep_default_na=False, sep=None, engine="python"
        )
    except pd.errors.EmptyDataError:
        return pd.DataFrame()
    except Exception as exc:  # pragma: no cover - preserves useful CLI context
        raise RuntimeError(f"Failed to read {path}: {exc}") from exc


def find_url_column(columns: list[str]) -> str:
    """Find a likely URL column while avoiding detail or metadata URL columns."""

    lowered = {column.lower().strip(): column for column in columns}
    for candidate in ("url", "phish_url"):
        if candidate in lowered:
            return lowered[candidate]

    url_columns = [
        column
        for column in columns
        if "url" in column.lower() and "detail" not in column.lower()
    ]
    if not url_columns:
        raise ValueError("No URL column found in PhishTank input.")
    return url_columns[0]


def load_phishtank(path: Path, summary: dict[str, Any]) -> list[RawRecord]:
    """Load verified and online PhishTank URLs."""

    frame = read_csv_text(path)
    summary["input_counts"]["phishtank"] = int(len(frame))
    if frame.empty:
        return []

    url_column = find_url_column(list(frame.columns))
    for flag in ("verified", "online"):
        matching_columns = [column for column in frame.columns if column.lower() == flag]
        if matching_columns:
            frame = frame[frame[matching_columns[0]].map(is_truthy)]

    summary["retained_input_counts"]["phishtank"] = int(len(frame))
    return [
        RawRecord(url=url, label=1, class_name="phishing", source="phishtank")
        for url in frame[url_column].tolist()
    ]


def load_openphish(path: Path, summary: dict[str, Any]) -> list[RawRecord]:
    """Load one OpenPhish URL per non-empty line."""

    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    urls = [line.strip() for line in lines if line.strip()]
    summary["input_counts"]["openphish"] = len(lines)
    summary["retained_input_counts"]["openphish"] = len(urls)
    return [
        RawRecord(url=url, label=1, class_name="phishing", source="openphish")
        for url in urls
    ]


def load_tranco(path: Path, summary: dict[str, Any]) -> list[RawRecord]:
    """Load Tranco rank/domain or domain-only CSV data."""

    records: list[RawRecord] = []
    invalid_domains = 0
    total = 0

    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            total += 1
            parts = [part.strip() for part in line.split(",")]
            domain = parts[1] if len(parts) >= 2 and parts[0].isdigit() else parts[0]
            domain = domain.lower().rstrip(".")
            if not is_valid_domain(domain) or not registered_domain_for(domain):
                invalid_domains += 1
                continue
            records.append(
                RawRecord(
                    url=f"https://{domain}/",
                    label=0,
                    class_name="legitimate",
                    source="tranco",
                )
            )

    summary["input_counts"]["tranco"] = total
    summary["retained_input_counts"]["tranco"] = len(records)
    summary["invalid_tranco_domains"] = invalid_domains
    return records


def read_tranco_domains(path: Path) -> set[str]:
    """Read Tranco domains into a set."""

    domains: set[str] = set()
    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            parts = [part.strip() for part in line.split(",")]
            domain = parts[1] if len(parts) >= 2 and parts[0].isdigit() else parts[0]
            domain = domain.lower().rstrip(".")
            if domain and is_valid_domain(domain):
                registered = registered_domain_for(domain)
                if registered:
                    domains.add(registered)
    return domains


def load_legitimate_paths(root: Path, summary: dict[str, Any]) -> list[RawRecord]:
    """Load optional manually curated legitimate URLs."""

    csv_path = root / "ml" / "data" / "raw" / "legitimate" / "legitimate_paths.csv"
    fallback_path = root / "ml" / "data" / "raw" / "legitimate" / "legitimate_paths.xls"
    path = csv_path if csv_path.exists() else fallback_path

    if not path.exists():
        summary["input_counts"]["legitimate_paths"] = 0
        summary["retained_input_counts"]["legitimate_paths"] = 0
        summary["legitimate_paths_file"] = str(csv_path)
        return []

    frame = read_csv_text(path)
    summary["input_counts"]["legitimate_paths"] = int(len(frame))
    summary["legitimate_paths_file"] = str(path)
    if frame.empty:
        summary["retained_input_counts"]["legitimate_paths"] = 0
        return []

    normalized_columns = {column.lower().strip(): column for column in frame.columns}
    missing = {"url", "source"} - set(normalized_columns)
    if missing:
        raise ValueError(f"{path} is missing expected columns: {sorted(missing)}")

    url_column = normalized_columns["url"]
    source_column = normalized_columns["source"]
    records = [
        RawRecord(
            url=row[url_column],
            label=0,
            class_name="legitimate",
            source=str(row[source_column]).strip() or "legitimate_paths",
        )
        for _, row in frame.iterrows()
        if str(row[url_column]).strip()
    ]
    summary["retained_input_counts"]["legitimate_paths"] = len(records)
    return records


def load_validated_hard_negatives(
    path: Path,
    source_name: str,
    tranco_domains: set[str],
    phishing_urls: set[str],
    phishing_hostnames: set[str],
    summary: dict[str, Any],
) -> tuple[list[RawRecord], pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Load and quality-filter programmatically validated legitimate URLs."""

    if not path.exists():
        summary["input_counts"][source_name] = 0
        summary["retained_input_counts"][source_name] = 0
        summary.setdefault("validated_hard_negative_excluded_reasons", {})[
            f"{source_name}:missing_input_file"
        ] = 1
        empty = pd.DataFrame()
        return [], empty, empty, empty

    frame = read_csv_text(path)
    summary["input_counts"][source_name] = int(len(frame))
    if frame.empty:
        summary["retained_input_counts"][source_name] = 0
        empty = pd.DataFrame()
        return [], empty, empty, empty

    normalized_columns = {column.lower().strip(): column for column in frame.columns}
    required = {
        "normalized_url",
        "verification_status",
        "scheme",
        "status_code",
        "content_type",
        "registered_domain",
        "hostname",
    }
    missing = required - set(normalized_columns)
    if missing:
        raise ValueError(f"{path} is missing expected columns: {sorted(missing)}")

    approved_rows: list[pd.Series] = []
    rejected_rows: list[dict[str, Any]] = []
    needs_review_rows: list[dict[str, Any]] = []
    excluded_reasons = summary.setdefault("validated_hard_negative_excluded_reasons", {})

    for _, row in frame.iterrows():
        url = str(row[normalized_columns["normalized_url"]]).strip()
        normalized, reason = normalize_url(url)
        reason = quality_rejection_reason(
            row,
            normalized,
            normalized_columns,
            tranco_domains,
            phishing_urls,
            phishing_hostnames,
        ) or reason
        if reason:
            rejected_rows.append(
                {
                    "url": url,
                    "source": source_name,
                    "reason": reason,
                    "registered_domain": str(row[normalized_columns["registered_domain"]]),
                    "hostname": str(row[normalized_columns["hostname"]]),
                }
            )
            excluded_reasons[f"{source_name}:{reason}"] = (
                excluded_reasons.get(f"{source_name}:{reason}", 0) + 1
            )
            continue
        if is_suspicious_hostname(normalized["hostname"]):
            needs_review_rows.append(
                {
                    "url": url,
                    "source": source_name,
                    "reason": "suspicious_hostname_pattern",
                    "registered_domain": normalized["registered_domain"],
                    "hostname": normalized["hostname"],
                }
            )
            excluded_reasons[f"{source_name}:suspicious_hostname_pattern"] = (
                excluded_reasons.get(f"{source_name}:suspicious_hostname_pattern", 0) + 1
            )
            continue
        approved_rows.append(row)

    approved_frame = pd.DataFrame(approved_rows) if approved_rows else pd.DataFrame()
    approved_frame = (
        approved_frame.drop_duplicates(subset=[normalized_columns["normalized_url"]])
        if not approved_frame.empty
        else approved_frame
    )
    if not approved_frame.empty:
        approved_frame = approved_frame.groupby(
            normalized_columns["registered_domain"], group_keys=False
        ).head(3 if source_name == VALIDATED_INTERNAL_SOURCE else 5)

    summary["retained_input_counts"][source_name] = int(len(approved_frame))
    return [
        RawRecord(
            url=row[normalized_columns["normalized_url"]],
            label=0,
            class_name="legitimate",
            source=source_name,
        )
        for _, row in approved_frame.iterrows()
        if str(row[normalized_columns["normalized_url"]]).strip()
    ], approved_frame, pd.DataFrame(rejected_rows), pd.DataFrame(needs_review_rows)


def quality_rejection_reason(
    row: pd.Series,
    normalized: dict[str, Any] | None,
    columns: dict[str, str],
    tranco_domains: set[str],
    phishing_urls: set[str],
    phishing_hostnames: set[str],
) -> str | None:
    """Return a quality rejection reason for a validated legitimate row."""

    if normalized is None:
        return "invalid_url"
    url = normalized["normalized_url"]
    hostname = normalized["hostname"]
    registered_domain = normalized["registered_domain"]
    content_type = str(row[columns["content_type"]]).lower()
    status_code = str(row[columns["status_code"]]).strip()
    verification_status = str(row[columns["verification_status"]]).strip().lower()
    scheme = str(row[columns["scheme"]]).strip().lower()
    lowered_url = url.lower()
    path = urlsplit(url).path.lower()

    if verification_status != "programmatically_validated":
        return "verification_status_not_programmatically_validated"
    if scheme != "https" or normalized["scheme"] != "https":
        return "not_https"
    if status_code != "200":
        return "status_code_not_200"
    if "text/html" not in content_type and "application/xhtml+xml" not in content_type:
        return "non_html_content_type"
    if registered_domain not in tranco_domains:
        return "registered_domain_not_in_tranco"
    if url in phishing_urls:
        return "phishing_normalized_url_overlap"
    if hostname in phishing_hostnames:
        return "phishing_hostname_overlap"
    if any(path.endswith(extension) for extension in DOWNLOAD_EXTENSIONS):
        return "download_link"
    if registered_domain in SHORTENER_DOMAINS:
        return "url_shortener_domain"
    if any(term in lowered_url for term in REJECT_TERMS):
        return "unsafe_term"
    if any(term in lowered_url for term in PLACEHOLDER_TERMS):
        return "placeholder_or_parked"
    return None


def is_suspicious_hostname(hostname: str) -> bool:
    """Detect clearly machine-generated or suspicious hostname patterns."""

    labels = hostname.split(".")
    for label in labels:
        if len(label) >= 24 and sum(char.isdigit() for char in label) / len(label) > 0.45:
            return True
        if len(label) >= 32:
            return True
    return False


def normalize_records(
    records: list[RawRecord], summary: dict[str, Any]
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Normalize raw records and collect invalid URL audit rows."""

    valid_rows: list[dict[str, Any]] = []
    invalid_rows: list[dict[str, Any]] = []
    valid_by_source: dict[str, int] = {}
    invalid_by_source: dict[str, int] = {}

    for record in records:
        normalized, reason = normalize_url(record.url)
        if normalized is None:
            invalid_rows.append(
                {
                    "url": record.url,
                    "label": record.label,
                    "class_name": record.class_name,
                    "source": record.source,
                    "reason": reason,
                }
            )
            invalid_by_source[record.source] = invalid_by_source.get(record.source, 0) + 1
            continue

        valid_rows.append(
            {
                **normalized,
                "label": record.label,
                "class_name": record.class_name,
                "source": record.source,
            }
        )
        valid_by_source[record.source] = valid_by_source.get(record.source, 0) + 1

    summary["valid_counts"] = valid_by_source
    summary["invalid_counts"] = invalid_by_source
    return pd.DataFrame(valid_rows, columns=OUTPUT_COLUMNS), pd.DataFrame(invalid_rows)


def remove_duplicates_and_conflicts(
    frame: pd.DataFrame, summary: dict[str, Any]
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Remove duplicates and unsafe conflicts, returning audit frames."""

    removed_duplicates: list[pd.DataFrame] = []
    removed_conflicts: list[pd.DataFrame] = []
    conflict_decisions: list[pd.DataFrame] = []

    exact_mask = frame.duplicated(subset=OUTPUT_COLUMNS, keep="first")
    exact_duplicates = frame[exact_mask].copy()
    if not exact_duplicates.empty:
        exact_duplicates["duplicate_type"] = "exact"
        removed_duplicates.append(exact_duplicates)
    frame = frame[~exact_mask].copy()

    normalized_conflict_urls = frame.groupby("normalized_url")["label"].nunique()
    normalized_conflict_urls = normalized_conflict_urls[normalized_conflict_urls > 1].index
    normalized_conflicts = frame[frame["normalized_url"].isin(normalized_conflict_urls)].copy()
    if not normalized_conflicts.empty:
        normalized_conflicts["conflict_type"] = "normalized_url_label"
        normalized_conflicts["conflict_action"] = "removed"
        normalized_conflicts["conflict_reason"] = (
            "same normalized_url appeared with both labels"
        )
        removed_conflicts.append(normalized_conflicts)
        conflict_decisions.append(normalized_conflicts.copy())
        frame = frame[~frame["normalized_url"].isin(normalized_conflict_urls)].copy()

    normalized_duplicate_mask = frame.duplicated(subset=["normalized_url"], keep="first")
    normalized_duplicates = frame[normalized_duplicate_mask].copy()
    if not normalized_duplicates.empty:
        normalized_duplicates["duplicate_type"] = "normalized_url"
        removed_duplicates.append(normalized_duplicates)
    frame = frame[~normalized_duplicate_mask].copy()

    hostname_labels = frame.groupby("hostname")["label"].nunique()
    conflicting_hostnames = hostname_labels[hostname_labels > 1].index
    hostnames_to_remove: set[str] = set()
    hostnames_retained: set[str] = set()
    for hostname in conflicting_hostnames:
        hostname_rows = frame[frame["hostname"] == hostname]
        if is_shared_hosting_hostname_conflict(frame, hostname_rows):
            hostnames_retained.add(str(hostname))
            retained = hostname_rows.copy()
            retained["conflict_type"] = "hostname_label"
            retained["conflict_action"] = "retained"
            retained["conflict_reason"] = (
                "hostname conflict retained because registered domain appears "
                "to represent shared hosting or many independent sites"
            )
            conflict_decisions.append(retained)
        else:
            hostnames_to_remove.add(str(hostname))

    if hostnames_to_remove:
        hostname_conflicts = frame[frame["hostname"].isin(hostnames_to_remove)].copy()
        hostname_conflicts["conflict_type"] = "hostname_label"
        hostname_conflicts["conflict_action"] = "removed"
        hostname_conflicts["conflict_reason"] = (
            "same hostname appeared with both labels on a normal single-site domain"
        )
        removed_conflicts.append(hostname_conflicts)
        conflict_decisions.append(hostname_conflicts.copy())
        frame = frame[~frame["hostname"].isin(hostnames_to_remove)].copy()

    domain_labels = frame.groupby("registered_domain")["label"].nunique()
    conflicting_domains = domain_labels[domain_labels > 1].index
    domain_conflicts = frame[frame["registered_domain"].isin(conflicting_domains)].copy()
    if not domain_conflicts.empty:
        domain_conflicts["conflict_type"] = "registered_domain_label"
        domain_conflicts["conflict_action"] = "retained"
        domain_conflicts["conflict_reason"] = (
            "registered domain appears with both labels; retained because split "
            "allocation is registered-domain separated"
        )
        conflict_decisions.append(domain_conflicts)

    duplicate_frame = (
        pd.concat(removed_duplicates, ignore_index=True)
        if removed_duplicates
        else pd.DataFrame(columns=OUTPUT_COLUMNS + ["duplicate_type"])
    )
    conflict_frame = (
        pd.concat(removed_conflicts, ignore_index=True)
        if removed_conflicts
        else pd.DataFrame(columns=OUTPUT_COLUMNS + ["conflict_type", "conflict_action", "conflict_reason"])
    )
    conflict_decision_frame = (
        pd.concat(conflict_decisions, ignore_index=True)
        if conflict_decisions
        else pd.DataFrame(
            columns=OUTPUT_COLUMNS + ["conflict_type", "conflict_action", "conflict_reason"]
        )
    )

    summary["duplicate_counts"] = {
        "exact": int((duplicate_frame.get("duplicate_type") == "exact").sum()),
        "normalized_url": int(
            (duplicate_frame.get("duplicate_type") == "normalized_url").sum()
        ),
        "total_removed": int(len(duplicate_frame)),
    }
    summary["conflict_counts"] = {
        "normalized_url_label_records": int(
            (conflict_frame.get("conflict_type") == "normalized_url_label").sum()
        ),
        "hostname_label_removed_records": int(
            (
                (conflict_frame.get("conflict_type") == "hostname_label")
                & (conflict_frame.get("conflict_action") == "removed")
            ).sum()
        ),
        "hostname_label_retained_records": int(
            (
                (conflict_decision_frame.get("conflict_type") == "hostname_label")
                & (conflict_decision_frame.get("conflict_action") == "retained")
            ).sum()
        ),
        "registered_domain_label_retained_records": int(
            (
                (conflict_decision_frame.get("conflict_type") == "registered_domain_label")
                & (conflict_decision_frame.get("conflict_action") == "retained")
            ).sum()
        ),
        "total_removed_records": int(len(conflict_frame)),
        "total_retained_conflict_records": int(
            (conflict_decision_frame.get("conflict_action") == "retained").sum()
        ),
        "conflicting_registered_domains": int(len(conflicting_domains)),
        "conflicting_normalized_urls": int(len(normalized_conflict_urls)),
        "conflicting_hostnames_removed": int(len(hostnames_to_remove)),
        "conflicting_hostnames_retained": int(len(hostnames_retained)),
    }
    return (
        frame.reset_index(drop=True),
        duplicate_frame,
        conflict_frame,
        conflict_decision_frame,
    )


def is_shared_hosting_hostname_conflict(
    frame: pd.DataFrame, hostname_rows: pd.DataFrame
) -> bool:
    """Heuristically identify hostname conflicts that should be retained."""

    registered_domain = str(hostname_rows["registered_domain"].iloc[0])
    if registered_domain in KNOWN_SHARED_HOSTING_DOMAINS:
        return True

    domain_rows = frame[frame["registered_domain"] == registered_domain]
    unique_hostnames = int(domain_rows["hostname"].nunique())
    unique_urls = int(domain_rows["normalized_url"].nunique())
    unique_sources = int(domain_rows["source"].nunique())
    return unique_hostnames >= 10 or (unique_urls >= 25 and unique_sources >= 2)


def limit_phishing_per_domain(frame: pd.DataFrame, summary: dict[str, Any]) -> pd.DataFrame:
    """Keep at most five phishing URLs per registered domain."""

    phishing = frame[frame["label"] == 1]
    legitimate = frame[frame["label"] == 0]
    if phishing.empty:
        limited_phishing = phishing
    else:
        phishing_shuffled = phishing.sample(frac=1, random_state=RANDOM_STATE).copy()
        per_domain_index = phishing_shuffled.groupby("registered_domain").cumcount()
        limited_phishing = phishing_shuffled[per_domain_index < MAX_PHISHING_PER_DOMAIN]
    oversized_domains = phishing.groupby("registered_domain").size()
    removed_by_limit = int(
        oversized_domains[oversized_domains > MAX_PHISHING_PER_DOMAIN].sub(
            MAX_PHISHING_PER_DOMAIN
        ).sum()
    )
    summary["phishing_domain_limit"] = {
        "max_urls_per_registered_domain": MAX_PHISHING_PER_DOMAIN,
        "records_removed": removed_by_limit,
    }
    return pd.concat([limited_phishing, legitimate], ignore_index=True)


def balance_classes(frame: pd.DataFrame, summary: dict[str, Any]) -> pd.DataFrame:
    """Balance classes while targeting realistic legitimate path/query coverage."""

    class_counts = frame["label"].value_counts().to_dict()
    if set(class_counts) != {0, 1}:
        raise ValueError(f"Both labels are required after cleaning; got {class_counts}")

    phishing = frame[frame["label"] == 1]
    legitimate = frame[frame["label"] == 0]
    validated_all = legitimate[legitimate["source"].isin(VALIDATED_HARD_NEGATIVE_SOURCES)]
    validated_shape = url_shape_counts(validated_all)
    target_limit_by_non_root = (
        int(validated_shape["non_root_path_count"] / (TARGET_LEGITIMATE_NON_ROOT_PATH_PERCENT / 100))
        if TARGET_LEGITIMATE_NON_ROOT_PATH_PERCENT
        else MAX_PER_CLASS
    )
    target_limit_by_query = (
        int(validated_shape["query_string_count"] / (TARGET_LEGITIMATE_QUERY_PERCENT / 100))
        if TARGET_LEGITIMATE_QUERY_PERCENT
        else MAX_PER_CLASS
    )
    phishing_target = min(
        len(phishing),
        MAX_PER_CLASS,
        target_limit_by_non_root,
        target_limit_by_query,
    )
    if phishing_target <= 0:
        raise ValueError("Validated legitimate path/query records are insufficient.")
    selected_phishing = phishing.sample(
        n=phishing_target, random_state=RANDOM_STATE, replace=False
    )

    target_size = min(phishing_target, len(legitimate), MAX_PER_CLASS)
    selected_validated = select_validated_hard_negatives(
        validated_all,
        target_size,
        TARGET_LEGITIMATE_NON_ROOT_PATH_PERCENT,
        TARGET_LEGITIMATE_QUERY_PERCENT,
    )
    selected_subdomain_homepages = select_validated_subdomain_homepages(
        validated_all,
        selected_validated,
        target_size,
    )
    selected_validated = pd.concat(
        [selected_validated, selected_subdomain_homepages], ignore_index=True
    )
    tranco_homepages = legitimate[legitimate["source"] == "tranco"]
    other_legitimate = legitimate[
        ~legitimate["source"].isin([*VALIDATED_HARD_NEGATIVE_SOURCES, "tranco"])
    ]

    remaining = target_size - len(selected_validated)
    selected_other = other_legitimate.sample(
        n=min(len(other_legitimate), remaining),
        random_state=RANDOM_STATE,
        replace=False,
    )
    remaining -= len(selected_other)
    selected_tranco = tranco_homepages.sample(
        n=min(len(tranco_homepages), remaining),
        random_state=RANDOM_STATE,
        replace=False,
    )

    selected_legitimate = pd.concat(
        [selected_validated, selected_other, selected_tranco], ignore_index=True
    )
    if len(selected_legitimate) != target_size:
        raise ValueError(
            f"Could not build legitimate class of size {target_size}; "
            f"selected {len(selected_legitimate)}"
        )

    balanced = pd.concat([selected_phishing, selected_legitimate], ignore_index=True)
    balanced = balanced.sample(frac=1, random_state=RANDOM_STATE).reset_index(drop=True)
    summary["balancing"] = {
        "pre_balance_class_distribution": {
            str(key): int(value) for key, value in class_counts.items()
        },
        "target_per_class": int(target_size),
        "max_per_class": MAX_PER_CLASS,
        "validated_hard_negatives_selected_before_tranco_fill": int(
            len(selected_validated)
        ),
        "validated_subdomain_homepages_selected_before_tranco_fill": int(
            len(selected_subdomain_homepages)
        ),
        "tranco_homepages_selected_after_hard_negatives": int(len(selected_tranco)),
        "validated_available_shape": validated_shape,
        "legitimate_non_root_target_percent": TARGET_LEGITIMATE_NON_ROOT_PATH_PERCENT,
        "legitimate_query_target_percent": TARGET_LEGITIMATE_QUERY_PERCENT,
    }
    return balanced


def select_validated_hard_negatives(
    validated: pd.DataFrame,
    target_size: int,
    non_root_percent: float,
    query_percent: float,
) -> pd.DataFrame:
    """Sample validated legitimate internal URLs to meet shape targets."""

    if validated.empty or target_size <= 0:
        return validated.iloc[0:0].copy()

    parsed = validated["normalized_url"].map(urlsplit)
    with_shape = validated.copy()
    with_shape["_has_query"] = parsed.map(lambda item: bool(item.query))
    with_shape["_non_root"] = parsed.map(lambda item: (item.path or "/") != "/")
    with_shape["_url_length"] = with_shape["normalized_url"].str.len()
    with_shape["_domain_rank"] = with_shape.groupby("registered_domain").cumcount()

    target_query = min(
        int(round(target_size * query_percent / 100)),
        int(with_shape["_has_query"].sum()),
    )
    target_non_root = min(
        int(round(target_size * non_root_percent / 100)),
        int(with_shape["_non_root"].sum()),
    )
    target_non_root = max(target_non_root, target_query)

    query_rows = (
        with_shape[with_shape["_has_query"]]
        .sort_values(["_domain_rank", "_url_length"], ascending=[True, False])
        .head(target_query)
    )
    remaining = with_shape.drop(index=query_rows.index)
    non_query_non_root_needed = max(target_non_root - len(query_rows), 0)
    non_query_non_root = (
        remaining[remaining["_non_root"]]
        .sort_values(["_domain_rank", "_url_length"], ascending=[True, False])
        .head(non_query_non_root_needed)
    )
    selected = pd.concat([query_rows, non_query_non_root], ignore_index=False)

    selected = selected.drop(columns=["_has_query", "_non_root", "_url_length", "_domain_rank"])
    return selected.sample(frac=1, random_state=RANDOM_STATE).reset_index(drop=True)


def select_validated_subdomain_homepages(
    validated: pd.DataFrame,
    already_selected: pd.DataFrame,
    target_size: int,
) -> pd.DataFrame:
    """Select validated subdomain homepages to replace generic homepage fill."""

    if validated.empty or target_size <= 0:
        return validated.iloc[0:0].copy()
    parsed = validated["normalized_url"].map(urlsplit)
    candidates = validated[
        (validated["source"] == VALIDATED_SUBDOMAIN_HOMEPAGE_SOURCE)
        & parsed.map(lambda item: (item.path or "/") == "/" and not item.query)
        & ~validated["normalized_url"].isin(set(already_selected["normalized_url"]))
    ].copy()
    if candidates.empty:
        return candidates
    candidates["_domain_rank"] = candidates.groupby("registered_domain").cumcount()
    target_count = min(len(candidates), max(50, int(round(target_size * 0.12))))
    selected = (
        candidates.sort_values(["_domain_rank", "hostname"], ascending=[True, True])
        .head(target_count)
        .drop(columns=["_domain_rank"])
    )
    return selected.sample(frac=1, random_state=RANDOM_STATE).reset_index(drop=True)


def url_shape_counts(frame: pd.DataFrame) -> dict[str, int]:
    """Count non-root and query URLs in a frame."""

    if frame.empty:
        return {"non_root_path_count": 0, "query_string_count": 0}
    parsed = frame["normalized_url"].map(urlsplit)
    non_root = parsed.map(lambda item: (item.path or "/") != "/")
    has_query = parsed.map(lambda item: bool(item.query))
    return {
        "non_root_path_count": int(non_root.sum()),
        "query_string_count": int(has_query.sum()),
    }


def create_domain_separated_splits(
    frame: pd.DataFrame, summary: dict[str, Any]
) -> dict[str, pd.DataFrame]:
    """Split rows globally by registered domain, keeping each domain in one split."""

    split_domains = allocate_domains_globally(frame)

    splits = {
        split_name: frame[frame["registered_domain"].isin(domains)]
        .sample(frac=1, random_state=RANDOM_STATE)
        .reset_index(drop=True)
        for split_name, domains in split_domains.items()
    }
    verify_no_leakage(splits, summary)
    verify_split_requirements(splits, frame, summary)
    return splits


def allocate_domains_globally(frame: pd.DataFrame) -> dict[str, set[str]]:
    """Allocate registered domains approximately 70/15/15 by row count."""

    split_names = ["train", "validation", "test"]
    targets = {
        "train": len(frame) * 0.70,
        "validation": len(frame) * 0.15,
        "test": len(frame) * 0.15,
    }
    split_domains: dict[str, set[str]] = {split_name: set() for split_name in split_names}
    split_sizes = {split_name: 0 for split_name in split_names}

    domain_stats = (
        frame.groupby("registered_domain")
        .agg(
            row_count=("normalized_url", "size"),
            phishing_count=("label", lambda labels: int((labels == 1).sum())),
            legitimate_count=("label", lambda labels: int((labels == 0).sum())),
            hard_negative_count=(
                "source",
                lambda sources: int(sources.isin(VALIDATED_HARD_NEGATIVE_SOURCES).sum()),
            ),
        )
        .reset_index()
        .sample(frac=1, random_state=RANDOM_STATE)
    )
    domain_row_counts = {
        str(row["registered_domain"]): int(row["row_count"])
        for _, row in domain_stats.iterrows()
    }

    def assign_domain(domain: str, split_name: str) -> None:
        if any(domain in domains for domains in split_domains.values()):
            return
        split_domains[split_name].add(domain)
        split_sizes[split_name] += domain_row_counts[domain]

    hard_domains = domain_stats[domain_stats["hard_negative_count"] > 0]
    if len(hard_domains) >= 3:
        for split_name, (_, row) in zip(split_names, hard_domains.iterrows()):
            assign_domain(str(row["registered_domain"]), split_name)

    phishing_domains = domain_stats[domain_stats["phishing_count"] > 0]
    for split_name in split_names:
        if not any(
            domain in set(phishing_domains["registered_domain"])
            for domain in split_domains[split_name]
        ):
            for _, row in phishing_domains.iterrows():
                domain = str(row["registered_domain"])
                if not any(domain in domains for domains in split_domains.values()):
                    assign_domain(domain, split_name)
                    break

    legitimate_domains = domain_stats[domain_stats["legitimate_count"] > 0]
    for split_name in split_names:
        if not any(
            domain in set(legitimate_domains["registered_domain"])
            for domain in split_domains[split_name]
        ):
            for _, row in legitimate_domains.iterrows():
                domain = str(row["registered_domain"])
                if not any(domain in domains for domains in split_domains.values()):
                    assign_domain(domain, split_name)
                    break

    for _, row in domain_stats.iterrows():
        domain = str(row["registered_domain"])
        if any(domain in domains for domains in split_domains.values()):
            continue
        split_name = min(
            split_names,
            key=lambda name: split_sizes[name] / targets[name] if targets[name] else 0,
        )
        assign_domain(domain, split_name)

    return split_domains


def verify_no_leakage(splits: dict[str, pd.DataFrame], summary: dict[str, Any]) -> None:
    """Assert no registered-domain or normalized-URL overlap between splits."""

    pairs = [
        ("train", "validation"),
        ("train", "test"),
        ("validation", "test"),
    ]
    domain_overlap: dict[str, int] = {}
    url_overlap: dict[str, int] = {}
    for left, right in pairs:
        domain_count = len(
            set(splits[left]["registered_domain"]) & set(splits[right]["registered_domain"])
        )
        url_count = len(
            set(splits[left]["normalized_url"]) & set(splits[right]["normalized_url"])
        )
        domain_overlap[f"{left}_vs_{right}"] = domain_count
        url_overlap[f"{left}_vs_{right}"] = url_count

    if any(domain_overlap.values()):
        raise AssertionError(f"Registered-domain leakage detected: {domain_overlap}")
    if any(url_overlap.values()):
        raise AssertionError(f"Normalized-URL leakage detected: {url_overlap}")

    summary["domain_overlap_verification"] = domain_overlap
    summary["normalized_url_overlap_verification"] = url_overlap


def verify_split_requirements(
    splits: dict[str, pd.DataFrame], frame: pd.DataFrame, summary: dict[str, Any]
) -> None:
    """Assert labels, hard negatives, and opposite-label URL constraints."""

    missing_labels: dict[str, list[str]] = {}
    hard_negative_counts: dict[str, int] = {}
    for split_name, split_frame in splits.items():
        labels = set(split_frame["label"].astype(int))
        missing = sorted(str(label) for label in ({0, 1} - labels))
        if missing:
            missing_labels[split_name] = missing
        hard_negative_counts[split_name] = int(
            (split_frame["source"].isin(VALIDATED_HARD_NEGATIVE_SOURCES)).sum()
        )

    if missing_labels:
        raise AssertionError(f"Each split must contain both labels: {missing_labels}")

    hard_negative_domain_count = int(
        frame[frame["source"].isin(VALIDATED_HARD_NEGATIVE_SOURCES)][
            "registered_domain"
        ].nunique()
    )
    if hard_negative_domain_count >= 3 and any(
        count == 0 for count in hard_negative_counts.values()
    ):
        raise AssertionError(
            "Each split must contain validated hard negatives when at least "
            f"three hard-negative domains exist: {hard_negative_counts}"
        )

    opposite_label_urls = frame.groupby("normalized_url")["label"].nunique()
    remaining_conflicts = opposite_label_urls[opposite_label_urls > 1]
    if not remaining_conflicts.empty:
        raise AssertionError(
            f"Opposite-label normalized URLs remain: {len(remaining_conflicts)}"
        )

    summary["split_contains_both_labels_verification"] = {
        split_name: True for split_name in splits
    }
    summary["hard_negative_split_verification"] = {
        "hard_negative_distinct_registered_domains": hard_negative_domain_count,
        "hard_negative_counts_by_split": hard_negative_counts,
        "require_each_split": hard_negative_domain_count >= 3,
        "passed": True,
    }
    summary["opposite_label_normalized_url_verification"] = {
        "remaining_conflicting_normalized_urls": 0,
        "passed": True,
    }


def distribution(frame: pd.DataFrame, column: str) -> dict[str, int]:
    """Return JSON-friendly value counts for a column."""

    return {str(key): int(value) for key, value in frame[column].value_counts().items()}


def pct(part: int | float, total: int | float) -> float:
    """Return a rounded percentage."""

    return round((float(part) / float(total)) * 100, 4) if total else 0.0


def add_final_statistics(
    frame: pd.DataFrame,
    splits: dict[str, pd.DataFrame],
    duplicate_frame: pd.DataFrame,
    conflict_frame: pd.DataFrame,
    summary: dict[str, Any],
) -> None:
    """Add final dataset and split statistics to the summary."""

    for source_name in summary["input_counts"]:
        summary["valid_counts"].setdefault(source_name, 0)
        summary["invalid_counts"].setdefault(source_name, 0)
        summary["retained_input_counts"].setdefault(source_name, 0)

    summary["final_class_distribution"] = distribution(frame, "class_name")
    summary["source_distribution"] = distribution(frame, "source")
    summary["http_https_distribution_by_class"] = {
        class_name: distribution(group, "scheme")
        for class_name, group in frame.groupby("class_name")
    }
    summary["unique_hostname_count"] = int(frame["hostname"].nunique())
    summary["unique_registered_domain_count"] = int(frame["registered_domain"].nunique())
    summary["split_sizes"] = {
        split_name: int(len(split_frame)) for split_name, split_frame in splits.items()
    }
    summary["split_label_distribution"] = {
        split_name: distribution(split_frame, "class_name")
        for split_name, split_frame in splits.items()
    }
    summary["split_source_distribution"] = {
        split_name: distribution(split_frame, "source")
        for split_name, split_frame in splits.items()
    }
    summary["hard_negative_distribution_by_split"] = {
        split_name: int(
            (split_frame["source"].isin(VALIDATED_HARD_NEGATIVE_SOURCES)).sum()
        )
        for split_name, split_frame in splits.items()
    }
    add_legitimate_shape_statistics(frame, summary)
    add_validated_hard_negative_statistics(
        frame, duplicate_frame, conflict_frame, summary
    )


def add_legitimate_shape_statistics(
    frame: pd.DataFrame, summary: dict[str, Any]
) -> None:
    """Report homepage/path/query shape for legitimate and phishing classes."""

    class_shape: dict[str, dict[str, int | float]] = {}
    for class_name, group in frame.groupby("class_name"):
        parsed = group["normalized_url"].map(urlsplit)
        non_root = parsed.map(lambda item: (item.path or "/") != "/")
        has_query = parsed.map(lambda item: bool(item.query))
        homepage = ~(non_root | has_query)
        class_shape[class_name] = {
            "homepage_only_count": int(homepage.sum()),
            "homepage_only_percent": pct(int(homepage.sum()), len(group)),
            "non_root_path_count": int(non_root.sum()),
            "non_root_path_percent": pct(int(non_root.sum()), len(group)),
            "query_string_count": int(has_query.sum()),
            "query_string_percent": pct(int(has_query.sum()), len(group)),
        }

    summary["url_shape_by_class"] = class_shape
    legitimate = class_shape.get("legitimate", {})
    summary["legitimate_homepage_count"] = int(
        legitimate.get("homepage_only_count", 0)
    )
    summary["legitimate_non_root_path_count"] = int(
        legitimate.get("non_root_path_count", 0)
    )
    summary["legitimate_query_string_count"] = int(
        legitimate.get("query_string_count", 0)
    )


def add_validated_hard_negative_statistics(
    frame: pd.DataFrame,
    duplicate_frame: pd.DataFrame,
    conflict_frame: pd.DataFrame,
    summary: dict[str, Any],
) -> None:
    """Report included and excluded validated hard-negative counts."""

    included = int((frame["source"].isin(VALIDATED_HARD_NEGATIVE_SOURCES)).sum())
    duplicate_removed = int(
        (duplicate_frame.get("source").isin(VALIDATED_HARD_NEGATIVE_SOURCES)).sum()
    )
    conflict_removed = int(
        (conflict_frame.get("source").isin(VALIDATED_HARD_NEGATIVE_SOURCES)).sum()
    )
    valid_count = int(
        sum(summary["valid_counts"].get(source, 0) for source in VALIDATED_HARD_NEGATIVE_SOURCES)
    )
    invalid_count = int(
        sum(summary["invalid_counts"].get(source, 0) for source in VALIDATED_HARD_NEGATIVE_SOURCES)
    )
    balance_excluded = max(
        valid_count - duplicate_removed - conflict_removed - included, 0
    )
    reasons = summary.setdefault("validated_hard_negative_excluded_reasons", {})
    reasons["invalid_url_after_normalization"] = invalid_count
    reasons["duplicate_removed"] = duplicate_removed
    reasons["conflict_removed"] = conflict_removed
    reasons["not_selected_during_balancing"] = balance_excluded

    summary["validated_hard_negative_count_included"] = included
    summary["validated_hard_negative_count_excluded"] = int(sum(reasons.values()))


def write_outputs(
    root: Path,
    frame: pd.DataFrame,
    splits: dict[str, pd.DataFrame],
    duplicate_frame: pd.DataFrame,
    conflict_frame: pd.DataFrame,
    conflict_decision_frame: pd.DataFrame,
    invalid_frame: pd.DataFrame,
    legitimate_approved_frame: pd.DataFrame,
    legitimate_rejected_frame: pd.DataFrame,
    legitimate_needs_review_frame: pd.DataFrame,
    summary: dict[str, Any],
) -> None:
    """Write processed data, split data, and audit files."""

    processed_dir = root / "ml" / "data" / "processed"
    splits_dir = root / "ml" / "data" / "splits"
    audit_dir = root / "ml" / "data" / "audit"
    for directory in (processed_dir, splits_dir, audit_dir):
        directory.mkdir(parents=True, exist_ok=True)

    frame[OUTPUT_COLUMNS].to_csv(
        processed_dir / "phishing_dataset_v2_final.csv", index=False
    )
    for split_name, split_frame in splits.items():
        split_frame[OUTPUT_COLUMNS].to_csv(splits_dir / f"{split_name}_v2.csv", index=False)

    conflict_frame.to_csv(audit_dir / "removed_conflicts.csv", index=False)
    conflict_decision_frame.to_csv(audit_dir / "conflict_decisions.csv", index=False)
    conflict_frame.to_csv(audit_dir / "removed_conflicts_v2_final.csv", index=False)
    conflict_decision_frame.to_csv(
        audit_dir / "conflict_decisions_v2_final.csv", index=False
    )
    duplicate_frame.to_csv(audit_dir / "removed_duplicates.csv", index=False)
    invalid_frame.to_csv(audit_dir / "invalid_urls.csv", index=False)
    legitimate_approved_frame.to_csv(
        audit_dir / "approved_legitimate_validated_v2_final.csv", index=False
    )
    legitimate_rejected_frame.to_csv(
        audit_dir / "rejected_legitimate_validated_v2_final.csv", index=False
    )
    legitimate_needs_review_frame.to_csv(
        audit_dir / "needs_review_legitimate_validated_v2_final.csv", index=False
    )
    (audit_dir / "dataset_v2_final_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
    )


def print_summary(summary: dict[str, Any]) -> None:
    """Print the important dataset statistics in a readable form."""

    print("\nDataset V2 preparation complete")
    print("=" * 39)
    print(f"Input counts: {summary['input_counts']}")
    print(f"Valid counts: {summary['valid_counts']}")
    print(f"Invalid counts: {summary['invalid_counts']}")
    print(f"Duplicate counts: {summary['duplicate_counts']}")
    print(f"Conflict counts: {summary['conflict_counts']}")
    print(f"Final class distribution: {summary['final_class_distribution']}")
    print(f"Source distribution: {summary['source_distribution']}")
    print(
        "Validated hard negatives included: "
        f"{summary['validated_hard_negative_count_included']}"
    )
    print(
        "Validated hard negatives excluded: "
        f"{summary['validated_hard_negative_count_excluded']} "
        f"{summary['validated_hard_negative_excluded_reasons']}"
    )
    print(f"URL shape by class: {summary['url_shape_by_class']}")
    print(
        "HTTP/HTTPS distribution by class: "
        f"{summary['http_https_distribution_by_class']}"
    )
    print(f"Unique hostnames: {summary['unique_hostname_count']}")
    print(f"Unique registered domains: {summary['unique_registered_domain_count']}")
    print(f"Split sizes: {summary['split_sizes']}")
    print(f"Split label distribution: {summary['split_label_distribution']}")
    print(f"Split source distribution: {summary['split_source_distribution']}")
    print(
        "Hard-negative distribution by split: "
        f"{summary['hard_negative_distribution_by_split']}"
    )
    print(
        "Domain overlap verification: "
        f"{summary['domain_overlap_verification']}"
    )
    print(
        "Normalized URL overlap verification: "
        f"{summary['normalized_url_overlap_verification']}"
    )


def main() -> None:
    """Build the V2 dataset and audit artifacts."""

    root = repo_root()
    summary: dict[str, Any] = {
        "input_counts": {},
        "retained_input_counts": {},
        "random_state": RANDOM_STATE,
    }

    phishing_dir = root / "ml" / "data" / "raw" / "phishing"
    legitimate_dir = root / "ml" / "data" / "raw" / "legitimate"
    records: list[RawRecord] = []
    phishing_records = load_phishtank(phishing_dir / "phishtank_verified.csv", summary)
    phishing_records.extend(load_openphish(phishing_dir / "openphish_feed.txt", summary))
    phishing_normalized, phishing_invalid = normalize_records(phishing_records, {"valid_counts": {}, "invalid_counts": {}})
    phishing_urls = set(phishing_normalized["normalized_url"]) if not phishing_normalized.empty else set()
    phishing_hostnames = set(phishing_normalized["hostname"]) if not phishing_normalized.empty else set()
    tranco_domains = read_tranco_domains(legitimate_dir / "tranco_top_sites.csv")

    records.extend(phishing_records)
    records.extend(load_tranco(legitimate_dir / "tranco_top_sites.csv", summary))
    legitimate_audits: list[pd.DataFrame] = []
    legitimate_rejections: list[pd.DataFrame] = []
    legitimate_reviews: list[pd.DataFrame] = []
    for path, source_name in (
        (legitimate_dir / "legitimate_paths_validated.csv", VALIDATED_PATHS_SOURCE),
        (legitimate_dir / "legitimate_internal_urls.csv", VALIDATED_INTERNAL_SOURCE),
        (
            legitimate_dir / "legitimate_subdomain_homepages_validated.csv",
            VALIDATED_SUBDOMAIN_HOMEPAGE_SOURCE,
        ),
    ):
        loaded, approved, rejected, needs_review = load_validated_hard_negatives(
            path,
            source_name,
            tranco_domains,
            phishing_urls,
            phishing_hostnames,
            summary,
        )
        records.extend(loaded)
        if not approved.empty:
            legitimate_audits.append(approved)
        if not rejected.empty:
            legitimate_rejections.append(rejected)
        if not needs_review.empty:
            legitimate_reviews.append(needs_review)

    legitimate_approved_frame = (
        pd.concat(legitimate_audits, ignore_index=True)
        if legitimate_audits
        else pd.DataFrame()
    )
    legitimate_rejected_frame = (
        pd.concat(legitimate_rejections, ignore_index=True)
        if legitimate_rejections
        else pd.DataFrame(columns=["url", "source", "reason", "registered_domain", "hostname"])
    )
    legitimate_needs_review_frame = (
        pd.concat(legitimate_reviews, ignore_index=True)
        if legitimate_reviews
        else pd.DataFrame(columns=["url", "source", "reason", "registered_domain", "hostname"])
    )

    normalized_frame, invalid_frame = normalize_records(records, summary)
    if normalized_frame.empty:
        raise ValueError("No valid URLs were produced from the raw inputs.")

    (
        cleaned_frame,
        duplicate_frame,
        conflict_frame,
        conflict_decision_frame,
    ) = remove_duplicates_and_conflicts(normalized_frame, summary)
    cleaned_frame = limit_phishing_per_domain(cleaned_frame, summary)
    balanced_frame = balance_classes(cleaned_frame, summary)
    splits = create_domain_separated_splits(balanced_frame, summary)
    add_final_statistics(
        balanced_frame, splits, duplicate_frame, conflict_frame, summary
    )
    write_outputs(
        root,
        balanced_frame,
        splits,
        duplicate_frame,
        conflict_frame,
        conflict_decision_frame,
        invalid_frame,
        legitimate_approved_frame,
        legitimate_rejected_frame,
        legitimate_needs_review_frame,
        summary,
    )
    print_summary(summary)


if __name__ == "__main__":
    main()
