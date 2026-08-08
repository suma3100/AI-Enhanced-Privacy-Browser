"""Validate legitimate URL candidates with safe, bounded network requests."""

from __future__ import annotations

import csv
import ipaddress
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

import pandas as pd
import requests
import tldextract


MAX_WORKERS = 5
MAX_REDIRECTS = 5
MAX_BODY_BYTES = 64 * 1024
MAX_PER_REGISTERED_DOMAIN = 5
REQUEST_DELAY_SECONDS = 0.2
TIMEOUT = (5, 10)
USER_AGENT = (
    "AI-Enhanced-Privacy-Browser-DatasetValidator/1.0 "
    "(safe validation; no forms; contact: local-research)"
)
EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=None, cache_dir=None)
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
OUTPUT_COLUMNS = [
    "url",
    "normalized_url",
    "hostname",
    "registered_domain",
    "scheme",
    "source",
    "category",
    "verification_status",
    "status_code",
    "content_type",
    "redirect_count",
    "validation_timestamp",
    "notes",
]
REJECT_COLUMNS = [
    "url",
    "normalized_url",
    "hostname",
    "registered_domain",
    "category",
    "attempted_url",
    "final_url",
    "status_code",
    "content_type",
    "redirect_count",
    "rejection_reason",
    "validation_timestamp",
]
SOFT_ERROR_PATTERNS = (
    "domain for sale",
    "this domain is for sale",
    "buy this domain",
    "parked domain",
    "parking page",
    "coming soon",
    "under construction",
    "page not found",
    "404 not found",
    "not found",
    "access denied",
    "service unavailable",
)
LOW_QUALITY_OR_ABUSE_TERMS = {
    "adult",
    "blackhat",
    "casino",
    "chaturbate",
    "crack",
    "gambling",
    "keygen",
    "pirate",
    "porn",
    "sex",
    "torrent",
    "warez",
    "onlyfans",
    "pornhub",
    "redtube",
    "xhamster",
    "xvideos",
    "xxx",
}


@dataclass(frozen=True)
class NormalizedUrl:
    """Normalized URL fields used for request safety checks."""

    normalized_url: str
    hostname: str
    registered_domain: str
    scheme: str
    path: str
    query: str


@dataclass(frozen=True)
class ValidationResult:
    """Validation outcome for one candidate URL."""

    accepted: bool
    output_row: dict[str, Any]
    reject_row: dict[str, Any] | None
    counters: dict[str, Any]


def repo_root() -> Path:
    """Return the repository root from this script path."""

    return Path(__file__).resolve().parents[2]


def read_csv_required(path: Path, required_columns: set[str]) -> pd.DataFrame:
    """Read CSV data and verify required columns exist."""

    if not path.exists():
        raise FileNotFoundError(f"Missing input file: {path}")
    frame = pd.read_csv(path, dtype=str, keep_default_na=False)
    missing = required_columns - set(frame.columns)
    if missing:
        raise ValueError(f"{path} is missing columns: {sorted(missing)}")
    return frame


def read_tranco_domains(path: Path) -> set[str]:
    """Read Tranco domains from rank/domain or domain-only CSV rows."""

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


def read_phishtank_urls(path: Path) -> list[str]:
    """Read PhishTank URLs using safe URL-column detection."""

    frame = pd.read_csv(path, dtype=str, keep_default_na=False)
    lowered = {column.lower().strip(): column for column in frame.columns}
    if "url" in lowered:
        url_column = lowered["url"]
    else:
        matches = [
            column
            for column in frame.columns
            if "url" in column.lower() and "detail" not in column.lower()
        ]
        if not matches:
            raise ValueError(f"No URL column found in {path}")
        url_column = matches[0]
    return [url for url in frame[url_column].astype(str).tolist() if url.strip()]


def read_openphish_urls(path: Path) -> list[str]:
    """Read OpenPhish URLs, one per non-empty line."""

    return [
        line.strip()
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip()
    ]


def registered_domain_for(hostname: str) -> str:
    """Extract registered domain without runtime suffix-list downloads."""

    return EXTRACTOR(hostname).top_domain_under_public_suffix.lower().rstrip(".")


def normalize_url(raw_url: str) -> tuple[NormalizedUrl | None, str | None]:
    """Normalize HTTP(S) URLs and reject unsafe hostnames."""

    raw_url = str(raw_url).strip()
    if not raw_url:
        return None, "blank_url"
    try:
        parsed = urlsplit(raw_url)
    except ValueError as exc:
        return None, f"malformed_url: {exc}"

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return None, "unsupported_scheme"

    hostname = (parsed.hostname or "").lower().rstrip(".")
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
            normalized_url=normalized_url,
            hostname=hostname,
            registered_domain=registered_domain,
            scheme=scheme,
            path=path,
            query=parsed.query,
        ),
        None,
    )


def is_valid_domain(hostname: str) -> bool:
    """Validate a DNS hostname."""

    hostname = hostname.lower().rstrip(".")
    if not hostname or len(hostname) > 253 or "." not in hostname:
        return False
    return all(DOMAIN_LABEL_RE.match(label) for label in hostname.split("."))


def is_ip_hostname(hostname: str) -> bool:
    """Return whether hostname is an IPv4 or IPv6 address."""

    try:
        ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        return False
    return True


def is_private_or_local_hostname(hostname: str) -> bool:
    """Reject localhost and private network hostnames."""

    lowered = hostname.lower().rstrip(".")
    if lowered in {"localhost", "local", "broadcasthost"} or lowered.endswith(".local"):
        return True
    try:
        address = ipaddress.ip_address(lowered.strip("[]"))
    except ValueError:
        return False
    return address.is_private or address.is_loopback or address.is_link_local


def build_phishing_sets(urls: list[str]) -> tuple[set[str], set[str]]:
    """Build normalized URL and hostname sets from phishing feeds."""

    normalized_urls: set[str] = set()
    hostnames: set[str] = set()
    for url in urls:
        normalized, _ = normalize_url(url)
        if normalized is None:
            continue
        normalized_urls.add(normalized.normalized_url)
        hostnames.add(normalized.hostname)
    return normalized_urls, hostnames


def https_attempt_url(candidate_url: str) -> tuple[str, bool]:
    """Prefer HTTPS for HTTP candidates while preserving host/path/query."""

    parsed = urlsplit(candidate_url)
    if parsed.scheme.lower() != "http":
        return candidate_url, False
    attempted = urlunsplit(("https", parsed.netloc, parsed.path or "/", parsed.query, ""))
    return attempted, True


def validate_candidate(
    row: dict[str, Any],
    tranco_domains: set[str],
    phishing_normalized_urls: set[str],
    phishing_hostnames: set[str],
) -> ValidationResult:
    """Validate one candidate URL using bounded streamed GET requests."""

    timestamp = datetime.now(timezone.utc).isoformat()
    candidate_url = row["url"]
    base_reject = {
        "url": candidate_url,
        "normalized_url": row.get("normalized_url", ""),
        "hostname": row.get("hostname", ""),
        "registered_domain": row.get("registered_domain", ""),
        "category": row.get("category", ""),
        "attempted_url": "",
        "final_url": "",
        "status_code": "",
        "content_type": "",
        "redirect_count": "",
        "rejection_reason": "",
        "validation_timestamp": timestamp,
    }

    candidate_normalized, reason = normalize_url(candidate_url)
    if candidate_normalized is None:
        return rejected(base_reject, reason or "invalid_candidate_url")
    if candidate_normalized.registered_domain not in tranco_domains:
        return rejected(base_reject, "candidate_registered_domain_not_in_tranco")
    if (
        candidate_normalized.normalized_url in phishing_normalized_urls
        or candidate_normalized.hostname in phishing_hostnames
    ):
        return rejected(base_reject, "candidate_phishing_overlap")
    if has_low_quality_or_abuse_terms(candidate_normalized.normalized_url):
        return rejected(base_reject, "low_quality_or_abuse_terms")

    attempted_url, upgraded = https_attempt_url(candidate_normalized.normalized_url)
    attempt_counters = {"https_attempt": True}
    base_reject["attempted_url"] = attempted_url
    attempted_normalized, reason = normalize_url(attempted_url)
    if attempted_normalized is None:
        return rejected(base_reject, reason or "invalid_attempted_url", attempt_counters)
    if attempted_normalized.normalized_url in phishing_normalized_urls:
        return rejected(base_reject, "attempted_url_phishing_overlap", attempt_counters)
    if attempted_normalized.hostname in phishing_hostnames:
        return rejected(base_reject, "attempted_hostname_phishing_overlap", attempt_counters)

    try:
        response, final_url, body_sample = fetch_with_redirects(
            attempted_url, tranco_domains, phishing_normalized_urls, phishing_hostnames
        )
    except requests.Timeout:
        return rejected(base_reject, "timeout_or_network_failure", attempt_counters)
    except requests.RequestException as exc:
        return rejected(
            base_reject,
            f"timeout_or_network_failure: {type(exc).__name__}",
            attempt_counters,
        )
    except ValueError as exc:
        return rejected(base_reject, str(exc), attempt_counters)

    final_normalized, reason = normalize_url(final_url)
    response_counters = {
        **attempt_counters,
        "status_200": response.status_code == 200,
        "redirect_count": len(response.history),
    }
    base_reject.update(
        {
            "final_url": final_url,
            "status_code": response.status_code,
            "content_type": response.headers.get("Content-Type", ""),
            "redirect_count": len(response.history),
        }
    )
    if final_normalized is None:
        return rejected(base_reject, reason or "invalid_final_url", response_counters)
    if response.status_code != 200:
        return rejected(
            base_reject, f"rejected_status_code:{response.status_code}", response_counters
        )
    if final_normalized.scheme != "https":
        return rejected(base_reject, "final_scheme_not_https", response_counters)
    if final_normalized.registered_domain not in tranco_domains:
        return rejected(base_reject, "non_tranco_redirect", response_counters)
    if (
        final_normalized.normalized_url in phishing_normalized_urls
        or final_normalized.hostname in phishing_hostnames
    ):
        return rejected(base_reject, "final_phishing_overlap", response_counters)

    content_type = response.headers.get("Content-Type", "")
    if not is_html_content_type(content_type):
        return rejected(
            base_reject, f"rejected_content_type:{content_type}", response_counters
        )
    if is_soft_error_page(body_sample):
        return rejected(base_reject, "soft_error_or_parked_page", response_counters)

    output_row = {
        "url": final_normalized.normalized_url,
        "normalized_url": final_normalized.normalized_url,
        "hostname": final_normalized.hostname,
        "registered_domain": final_normalized.registered_domain,
        "scheme": final_normalized.scheme,
        "source": "validated_old_benign",
        "category": row.get("category", "general_path"),
        "verification_status": "programmatically_validated",
        "status_code": response.status_code,
        "content_type": content_type.split(";")[0].strip().lower(),
        "redirect_count": len(response.history),
        "validation_timestamp": timestamp,
        "notes": (
            "Programmatically validated with streamed HTTPS request; "
            "manual review still recommended."
        ),
    }
    counters = {
        "https_attempt": True,
        "http_to_https_upgrade": upgraded and final_normalized.scheme == "https",
        "status_200": True,
        "redirect_count": len(response.history),
    }
    return ValidationResult(True, output_row, None, counters)


def has_low_quality_or_abuse_terms(url: str) -> bool:
    """Reject adult, piracy, gambling, or abuse contexts from validation."""

    lowered = url.lower()
    return any(term in lowered for term in LOW_QUALITY_OR_ABUSE_TERMS)


def fetch_with_redirects(
    url: str,
    tranco_domains: set[str],
    phishing_normalized_urls: set[str],
    phishing_hostnames: set[str],
) -> tuple[requests.Response, str, bytes]:
    """Fetch a URL with manual safe redirect handling and a 64 KB body cap."""

    session = requests.Session()
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
    }
    current_url = url
    history: list[requests.Response] = []

    for _ in range(MAX_REDIRECTS + 1):
        normalized, reason = normalize_url(current_url)
        if normalized is None:
            raise ValueError(reason or "unsafe_request_url")
        if normalized.registered_domain not in tranco_domains:
            raise ValueError("non_tranco_redirect")
        if (
            normalized.normalized_url in phishing_normalized_urls
            or normalized.hostname in phishing_hostnames
        ):
            raise ValueError("redirect_phishing_overlap")

        with session.get(
            current_url,
            headers=headers,
            timeout=TIMEOUT,
            allow_redirects=False,
            stream=True,
        ) as response:
            response.history = list(history)
            if is_redirect(response.status_code):
                location = response.headers.get("Location", "")
                if not location:
                    raise ValueError("redirect_without_location")
                next_url = urljoin(current_url, location)
                next_normalized, reason = normalize_url(next_url)
                if next_normalized is None:
                    raise ValueError(reason or "unsafe_redirect_url")
                if next_normalized.scheme not in {"http", "https"}:
                    raise ValueError("unsupported_redirect_scheme")
                if next_normalized.registered_domain not in tranco_domains:
                    raise ValueError("non_tranco_redirect")
                if (
                    next_normalized.normalized_url in phishing_normalized_urls
                    or next_normalized.hostname in phishing_hostnames
                ):
                    raise ValueError("redirect_phishing_overlap")
                history.append(clone_response_metadata(response))
                current_url = next_normalized.normalized_url
                continue

            body_sample = read_limited_body(response)
            response.history = list(history)
            return response, current_url, body_sample

    raise ValueError("too_many_redirects")


def clone_response_metadata(response: requests.Response) -> requests.Response:
    """Clone minimal response metadata for redirect-count history."""

    clone = requests.Response()
    clone.status_code = response.status_code
    clone.url = response.url
    clone.headers = response.headers
    return clone


def is_redirect(status_code: int) -> bool:
    """Return whether a status code is an HTTP redirect."""

    return status_code in {301, 302, 303, 307, 308}


def read_limited_body(response: requests.Response) -> bytes:
    """Read at most MAX_BODY_BYTES from a streamed response."""

    chunks: list[bytes] = []
    total = 0
    for chunk in response.iter_content(chunk_size=8192):
        if not chunk:
            continue
        remaining = MAX_BODY_BYTES - total
        chunks.append(chunk[:remaining])
        total += min(len(chunk), remaining)
        if total >= MAX_BODY_BYTES:
            break
    return b"".join(chunks)


def is_html_content_type(content_type: str) -> bool:
    """Return whether content type is HTML or XHTML."""

    lowered = content_type.lower()
    return "text/html" in lowered or "application/xhtml+xml" in lowered


def is_soft_error_page(body: bytes) -> bool:
    """Detect obvious parked, placeholder, or error pages from a small body sample."""

    text = body[:MAX_BODY_BYTES].decode("utf-8", errors="ignore").lower()
    return any(pattern in text for pattern in SOFT_ERROR_PATTERNS)


def rejected(
    base_reject: dict[str, Any], reason: str, counters: dict[str, Any] | None = None
) -> ValidationResult:
    """Create a rejected validation result."""

    reject_row = dict(base_reject)
    reject_row["rejection_reason"] = reason
    result_counters = dict(counters or {})
    result_counters["rejection_reason"] = reason
    return ValidationResult(False, {}, reject_row, result_counters)


def validate_all(
    candidates: pd.DataFrame,
    tranco_domains: set[str],
    phishing_normalized_urls: set[str],
    phishing_hostnames: set[str],
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Validate candidates concurrently with capped request starts."""

    candidates = candidates.groupby("registered_domain", group_keys=False).head(
        MAX_PER_REGISTERED_DOMAIN
    )
    accepted_rows: list[dict[str, Any]] = []
    rejected_rows: list[dict[str, Any]] = []
    counters: dict[str, Any] = {
        "input_candidate_count": int(len(candidates)),
        "https_attempts": 0,
        "successful_status_200_pages": 0,
        "http_to_https_upgrades": 0,
        "redirect_count_distribution": {},
        "rejected_phishing_overlaps": 0,
        "rejected_non_tranco_redirects": 0,
        "rejected_status_codes": {},
        "rejected_content_types": {},
        "timeout_network_failures": 0,
        "deduplicate_final_url_removals": 0,
        "final_domain_cap_removals": 0,
    }
    lock = Lock()

    def record_result(result: ValidationResult) -> None:
        with lock:
            if result.accepted:
                accepted_rows.append(result.output_row)
                counters["http_to_https_upgrades"] += int(
                    bool(result.counters.get("http_to_https_upgrade"))
                )
            counters["https_attempts"] += int(bool(result.counters.get("https_attempt")))
            counters["successful_status_200_pages"] += int(
                bool(result.counters.get("status_200"))
            )
            if "redirect_count" in result.counters:
                redirect_count = str(result.counters.get("redirect_count", 0))
                counters["redirect_count_distribution"][redirect_count] = (
                    counters["redirect_count_distribution"].get(redirect_count, 0) + 1
                )
            if result.accepted:
                return

            if result.reject_row is not None:
                rejected_rows.append(result.reject_row)
            reason = str(result.counters.get("rejection_reason", "unknown"))
            if "phishing_overlap" in reason:
                counters["rejected_phishing_overlaps"] += 1
            if "non_tranco" in reason:
                counters["rejected_non_tranco_redirects"] += 1
            if reason.startswith("rejected_status_code:"):
                code = reason.split(":", 1)[1]
                counters["rejected_status_codes"][code] = (
                    counters["rejected_status_codes"].get(code, 0) + 1
                )
            if reason.startswith("rejected_content_type:"):
                content_type = reason.split(":", 1)[1].split(";", 1)[0].strip().lower()
                counters["rejected_content_types"][content_type] = (
                    counters["rejected_content_types"].get(content_type, 0) + 1
                )
            if reason.startswith("timeout_or_network_failure"):
                counters["timeout_network_failures"] += 1

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = []
        for row in candidates.to_dict(orient="records"):
            futures.append(
                executor.submit(
                    validate_candidate,
                    row,
                    tranco_domains,
                    phishing_normalized_urls,
                    phishing_hostnames,
                )
            )
            time.sleep(REQUEST_DELAY_SECONDS)
        for future in as_completed(futures):
            record_result(future.result())

    accepted = pd.DataFrame(accepted_rows, columns=OUTPUT_COLUMNS)
    rejected_frame = pd.DataFrame(rejected_rows, columns=REJECT_COLUMNS)
    accepted, dedupe_removals = dedupe_and_cap_accepted(accepted)
    counters["deduplicate_final_url_removals"] = dedupe_removals
    counters["final_validated_url_count"] = int(len(accepted))
    add_final_summary_stats(accepted, counters)
    return accepted, rejected_frame, counters


def dedupe_and_cap_accepted(frame: pd.DataFrame) -> tuple[pd.DataFrame, int]:
    """Deduplicate accepted rows by final normalized URL and cap domains."""

    if frame.empty:
        return frame, 0
    before = len(frame)
    frame = frame.drop_duplicates(subset=["normalized_url"], keep="first")
    frame = frame.groupby("registered_domain", group_keys=False).head(
        MAX_PER_REGISTERED_DOMAIN
    )
    return frame.reset_index(drop=True), before - len(frame)


def add_final_summary_stats(frame: pd.DataFrame, summary: dict[str, Any]) -> None:
    """Add requested final validated URL statistics."""

    if frame.empty:
        summary.update(
            {
                "category_distribution": {},
                "path_query_distribution": {},
                "url_length_statistics": {},
                "top_20_registered_domains": {},
            }
        )
        return

    parsed = frame["normalized_url"].map(urlsplit)
    non_root = parsed.map(lambda item: (item.path or "/") != "/")
    has_query = parsed.map(lambda item: bool(item.query))
    lengths = frame["normalized_url"].map(len)
    summary["category_distribution"] = value_counts(frame["category"])
    summary["path_query_distribution"] = {
        "non_root_path_count": int(non_root.sum()),
        "non_root_path_percent": pct(int(non_root.sum()), len(frame)),
        "query_count": int(has_query.sum()),
        "query_percent": pct(int(has_query.sum()), len(frame)),
    }
    summary["url_length_statistics"] = {
        "average": round(float(lengths.mean()), 4),
        "median": round(float(lengths.median()), 4),
        "min": int(lengths.min()),
        "max": int(lengths.max()),
        "p25": round(float(lengths.quantile(0.25)), 4),
        "p75": round(float(lengths.quantile(0.75)), 4),
        "p90": round(float(lengths.quantile(0.90)), 4),
        "p95": round(float(lengths.quantile(0.95)), 4),
        "p99": round(float(lengths.quantile(0.99)), 4),
    }
    summary["top_20_registered_domains"] = value_counts(
        frame["registered_domain"], limit=20
    )


def value_counts(series: pd.Series, limit: int | None = None) -> dict[str, int]:
    """Return JSON-friendly value counts."""

    counts = series.value_counts()
    if limit is not None:
        counts = counts.head(limit)
    return {str(key): int(value) for key, value in counts.items()}


def pct(part: int, total: int) -> float:
    """Return a rounded percentage."""

    return round((part / total) * 100, 4) if total else 0.0


def write_outputs(
    root: Path,
    accepted: pd.DataFrame,
    rejected_frame: pd.DataFrame,
    summary: dict[str, Any],
) -> None:
    """Write validated rows, rejected rows, and summary JSON."""

    legitimate_dir = root / "ml" / "data" / "raw" / "legitimate"
    audit_dir = root / "ml" / "data" / "audit"
    legitimate_dir.mkdir(parents=True, exist_ok=True)
    audit_dir.mkdir(parents=True, exist_ok=True)
    accepted.to_csv(legitimate_dir / "legitimate_paths_validated.csv", index=False)
    rejected_frame.to_csv(audit_dir / "rejected_legitimate_candidates.csv", index=False)
    (audit_dir / "legitimate_validation_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
    )


def print_summary(summary: dict[str, Any]) -> None:
    """Print the final validation summary."""

    print("\nLegitimate Candidate Validation Summary")
    print("=======================================")
    print(f"Input candidate count: {summary['input_candidate_count']}")
    print(f"HTTPS attempts: {summary['https_attempts']}")
    print(f"Successful status-200 pages: {summary['successful_status_200_pages']}")
    print(f"HTTP-to-HTTPS upgrades: {summary['http_to_https_upgrades']}")
    print(f"Redirect count distribution: {summary['redirect_count_distribution']}")
    print(f"Rejected phishing overlaps: {summary['rejected_phishing_overlaps']}")
    print(f"Rejected non-Tranco redirects: {summary['rejected_non_tranco_redirects']}")
    print(f"Rejected status codes: {summary['rejected_status_codes']}")
    print(f"Rejected content types: {summary['rejected_content_types']}")
    print(f"Timeout/network failures: {summary['timeout_network_failures']}")
    print(f"Final validated URL count: {summary['final_validated_url_count']}")
    print(f"Category distribution: {summary['category_distribution']}")
    print(f"Path/query distribution: {summary['path_query_distribution']}")
    print(f"URL-length statistics: {summary['url_length_statistics']}")
    print("Top 20 registered domains:")
    for domain, count in summary["top_20_registered_domains"].items():
        print(f"  {domain}: {count}")
    print(
        "\nEarlier URL-length note: the previous candidate summary used the "
        "original candidate `url` field; this validation summary calculates "
        "lengths directly from `normalized_url` as requested."
    )


def main() -> None:
    """Validate candidate URLs and write validation outputs."""

    root = repo_root()
    candidates = read_csv_required(
        root
        / "ml"
        / "data"
        / "raw"
        / "legitimate"
        / "legitimate_candidates_from_old.csv",
        {
            "url",
            "normalized_url",
            "hostname",
            "registered_domain",
            "category",
        },
    )
    tranco_domains = read_tranco_domains(
        root / "ml" / "data" / "raw" / "legitimate" / "tranco_top_sites.csv"
    )
    phishing_urls = read_phishtank_urls(
        root / "ml" / "data" / "raw" / "phishing" / "phishtank_verified.csv"
    ) + read_openphish_urls(
        root / "ml" / "data" / "raw" / "phishing" / "openphish_feed.txt"
    )
    phishing_normalized_urls, phishing_hostnames = build_phishing_sets(phishing_urls)
    accepted, rejected_frame, summary = validate_all(
        candidates, tranco_domains, phishing_normalized_urls, phishing_hostnames
    )
    write_outputs(root, accepted, rejected_frame, summary)
    print_summary(summary)


if __name__ == "__main__":
    main()
