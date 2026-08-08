"""Collect current legitimate same-site internal URLs from Tranco domains."""

from __future__ import annotations

import csv
import ipaddress
import json
import os
import random
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser

import pandas as pd
import requests
import tldextract
from bs4 import BeautifulSoup


RANDOM_STATE = 42
MAX_DOMAINS = int(os.environ.get("COLLECT_MAX_DOMAINS", "3000"))
MAX_WORKERS = 5
MAX_REDIRECTS = 5
MAX_BODY_BYTES = 128 * 1024
MAX_CANDIDATES_PER_DOMAIN = 3
MAX_FINAL_PER_DOMAIN = 3
TARGET_VALIDATED_URLS = 6_000
REQUEST_DELAY_SECONDS = float(os.environ.get("COLLECT_REQUEST_DELAY_SECONDS", "0.1"))
TIMEOUT = (5, 10)
USER_AGENT = (
    "AI-Enhanced-Privacy-Browser-InternalURLCollector/1.0 "
    "(safe HTML-only validation; no forms; no authentication)"
)
EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=None, cache_dir=None)
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
DOWNLOAD_EXTENSIONS = {
    ".7z",
    ".apk",
    ".avi",
    ".bin",
    ".csv",
    ".dmg",
    ".doc",
    ".docx",
    ".exe",
    ".gz",
    ".iso",
    ".jpeg",
    ".jpg",
    ".mov",
    ".mp3",
    ".mp4",
    ".msi",
    ".pdf",
    ".png",
    ".ppt",
    ".pptx",
    ".rar",
    ".tar",
    ".tgz",
    ".wav",
    ".xls",
    ".xlsx",
    ".zip",
}
ACTION_TERMS = {
    "logout",
    "log-out",
    "signout",
    "sign-out",
    "delete",
    "unsubscribe",
    "remove",
    "purchase-confirmation",
    "purchase_confirmation",
    "confirm-purchase",
    "place-order",
    "submit",
    "cancel",
    "checkout/complete",
}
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
    "registered_domain",
    "stage",
    "rejection_reason",
    "status_code",
    "content_type",
    "redirect_count",
]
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
    "search": ("search", "query", "find", "results"),
    "article": ("article", "news", "story", "blog", "post"),
    "product": ("product", "item", "sku", "catalog"),
    "documentation": ("docs", "documentation", "developer", "guide", "manual", "api"),
}


@dataclass(frozen=True)
class NormalizedUrl:
    """Normalized URL fields."""

    normalized_url: str
    hostname: str
    registered_domain: str
    scheme: str
    path: str
    query: str


@dataclass
class DomainResult:
    """Collection result for one registered domain."""

    accepted_rows: list[dict[str, Any]]
    rejected_rows: list[dict[str, Any]]
    counters: dict[str, Any]


def repo_root() -> Path:
    """Return repository root from this script path."""

    return Path(__file__).resolve().parents[2]


def read_tranco(path: Path) -> list[tuple[int, str]]:
    """Read Tranco rank/domain or domain-only rows."""

    rows: list[tuple[int, str]] = []
    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        for index, row in enumerate(csv.reader(handle), start=1):
            if not row:
                continue
            if len(row) >= 2 and row[0].strip().isdigit():
                rank = int(row[0].strip())
                domain = row[1].strip().lower().rstrip(".")
            else:
                rank = index
                domain = row[0].strip().lower().rstrip(".")
            if domain and is_valid_domain(domain):
                rows.append((rank, domain))
    return rows


def select_domains(tranco_rows: list[tuple[int, str]], phishing_domains: set[str]) -> list[str]:
    """Sample domains across ranking ranges using RANDOM_STATE."""

    seen: set[str] = set()
    distinct = []
    for rank, domain in tranco_rows:
        registered_domain = registered_domain_for(domain)
        if (
            not registered_domain
            or registered_domain in seen
            or registered_domain in phishing_domains
        ):
            continue
        seen.add(registered_domain)
        distinct.append((rank, registered_domain))

    rng = random.Random(RANDOM_STATE)
    bins: dict[int, list[str]] = {}
    for rank, domain in distinct:
        bin_index = min(rank // 10_000, 99)
        bins.setdefault(bin_index, []).append(domain)

    selected: list[str] = []
    per_bin_target = max(1, MAX_DOMAINS // max(1, len(bins)))
    for bin_index in sorted(bins):
        choices = bins[bin_index]
        rng.shuffle(choices)
        selected.extend(choices[:per_bin_target])

    if len(selected) < MAX_DOMAINS:
        remaining = [domain for _, domain in distinct if domain not in set(selected)]
        rng.shuffle(remaining)
        selected.extend(remaining[: MAX_DOMAINS - len(selected)])

    rng.shuffle(selected)
    return selected[:MAX_DOMAINS]


def read_phishtank_urls(path: Path) -> list[str]:
    """Read PhishTank URL column safely."""

    frame = pd.read_csv(path, dtype=str, keep_default_na=False)
    lowered = {column.lower().strip(): column for column in frame.columns}
    if "url" in lowered:
        column = lowered["url"]
    else:
        matches = [c for c in frame.columns if "url" in c.lower() and "detail" not in c.lower()]
        if not matches:
            raise ValueError(f"No URL column found in {path}")
        column = matches[0]
    return [url for url in frame[column].astype(str).tolist() if url.strip()]


def read_openphish_urls(path: Path) -> list[str]:
    """Read OpenPhish URL lines."""

    return [
        line.strip()
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip()
    ]


def build_phishing_sets(urls: list[str]) -> tuple[set[str], set[str], set[str]]:
    """Build normalized URL, hostname, and registered-domain sets."""

    normalized_urls: set[str] = set()
    hostnames: set[str] = set()
    domains: set[str] = set()
    for url in urls:
        normalized, _ = normalize_url(url)
        if normalized is None:
            continue
        normalized_urls.add(normalized.normalized_url)
        hostnames.add(normalized.hostname)
        domains.add(normalized.registered_domain)
    return normalized_urls, hostnames, domains


def normalize_url(raw_url: str) -> tuple[NormalizedUrl | None, str | None]:
    """Normalize HTTP(S) URLs with V2-compatible rules."""

    raw_url = str(raw_url).strip()
    if not raw_url:
        return None, "blank_url"
    try:
        parsed = urlsplit(raw_url)
    except ValueError as exc:
        return None, f"malformed_url:{exc}"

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
        return None, f"invalid_port:{exc}"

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
        NormalizedUrl(normalized_url, hostname, registered_domain, scheme, path, parsed.query),
        None,
    )


def registered_domain_for(hostname: str) -> str:
    """Extract registered domain without runtime suffix-list downloads."""

    return EXTRACTOR(hostname).top_domain_under_public_suffix.lower().rstrip(".")


def is_valid_domain(hostname: str) -> bool:
    """Validate a DNS hostname."""

    hostname = hostname.lower().rstrip(".")
    if not hostname or len(hostname) > 253 or "." not in hostname:
        return False
    return all(DOMAIN_LABEL_RE.match(label) for label in hostname.split("."))


def is_ip_hostname(hostname: str) -> bool:
    """Return whether hostname is an IP address."""

    try:
        ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        return False
    return True


def is_private_or_local_hostname(hostname: str) -> bool:
    """Reject localhost and private-network hostnames."""

    lowered = hostname.lower().rstrip(".")
    if lowered in {"localhost", "local", "broadcasthost"} or lowered.endswith(".local"):
        return True
    try:
        address = ipaddress.ip_address(lowered.strip("[]"))
    except ValueError:
        return False
    return address.is_private or address.is_loopback or address.is_link_local


def collect_domain(
    domain: str,
    tranco_domains: set[str],
    phishing_urls: set[str],
    phishing_hosts: set[str],
) -> DomainResult:
    """Collect and validate same-site internal URLs for one domain."""

    counters = {
        "domains_requested": 1,
        "successful_homepages": 0,
        "failed_homepages": 0,
        "internal_links_discovered": 0,
        "links_rejected_before_validation": 0,
        "candidate_links_validated": 0,
        "phishing_overlap_rejections": 0,
        "timeout_network_failures": 0,
        "redirect_rejection_counts": {},
        "rejected_status_codes": {},
        "rejected_content_types": {},
    }
    rejected_rows: list[dict[str, Any]] = []
    accepted_rows: list[dict[str, Any]] = []
    homepage = f"https://{domain}/"

    if domain in phishing_hosts or domain in phishing_urls:
        counters["failed_homepages"] += 1
        rejected_rows.append(reject(homepage, domain, "homepage", "phishing_overlap"))
        counters["phishing_overlap_rejections"] += 1
        return DomainResult(accepted_rows, rejected_rows, counters)

    if not robots_allowed(domain, homepage):
        counters["failed_homepages"] += 1
        rejected_rows.append(reject(homepage, domain, "homepage", "robots_disallow"))
        return DomainResult(accepted_rows, rejected_rows, counters)

    try:
        homepage_response, homepage_final_url, homepage_body = fetch_html(
            homepage, domain, tranco_domains, phishing_urls, phishing_hosts
        )
    except requests.Timeout:
        counters["failed_homepages"] += 1
        counters["timeout_network_failures"] += 1
        rejected_rows.append(reject(homepage, domain, "homepage", "timeout_network_failure"))
        return DomainResult(accepted_rows, rejected_rows, counters)
    except requests.RequestException as exc:
        counters["failed_homepages"] += 1
        counters["timeout_network_failures"] += 1
        rejected_rows.append(
            reject(homepage, domain, "homepage", f"timeout_network_failure:{type(exc).__name__}")
        )
        return DomainResult(accepted_rows, rejected_rows, counters)
    except ValueError as exc:
        counters["failed_homepages"] += 1
        reason = str(exc)
        if "redirect" in reason:
            bump(counters["redirect_rejection_counts"], reason)
        rejected_rows.append(reject(homepage, domain, "homepage", reason))
        return DomainResult(accepted_rows, rejected_rows, counters)

    if homepage_response.status_code != 200:
        counters["failed_homepages"] += 1
        bump(counters["rejected_status_codes"], str(homepage_response.status_code))
        rejected_rows.append(
            reject(
                homepage,
                domain,
                "homepage",
                f"rejected_status_code:{homepage_response.status_code}",
                homepage_response.status_code,
                homepage_response.headers.get("Content-Type", ""),
                len(homepage_response.history),
            )
        )
        return DomainResult(accepted_rows, rejected_rows, counters)
    if not is_html_content_type(homepage_response.headers.get("Content-Type", "")):
        counters["failed_homepages"] += 1
        content_type = homepage_response.headers.get("Content-Type", "")
        bump(counters["rejected_content_types"], content_type.split(";", 1)[0].lower())
        rejected_rows.append(
            reject(homepage, domain, "homepage", f"rejected_content_type:{content_type}")
        )
        return DomainResult(accepted_rows, rejected_rows, counters)

    counters["successful_homepages"] += 1
    candidate_links = extract_internal_candidates(
        homepage_final_url,
        homepage_body,
        domain,
        phishing_urls,
        phishing_hosts,
        rejected_rows,
        counters,
    )

    for candidate_url in candidate_links[:MAX_CANDIDATES_PER_DOMAIN]:
        if not robots_allowed(domain, candidate_url):
            counters["links_rejected_before_validation"] += 1
            rejected_rows.append(reject(candidate_url, domain, "candidate", "robots_disallow"))
            continue
        counters["candidate_links_validated"] += 1
        try:
            response, final_url, _ = fetch_html(
                candidate_url, domain, tranco_domains, phishing_urls, phishing_hosts
            )
        except requests.Timeout:
            counters["timeout_network_failures"] += 1
            rejected_rows.append(
                reject(candidate_url, domain, "validation", "timeout_network_failure")
            )
            continue
        except requests.RequestException as exc:
            counters["timeout_network_failures"] += 1
            rejected_rows.append(
                reject(
                    candidate_url,
                    domain,
                    "validation",
                    f"timeout_network_failure:{type(exc).__name__}",
                )
            )
            continue
        except ValueError as exc:
            reason = str(exc)
            if "redirect" in reason:
                bump(counters["redirect_rejection_counts"], reason)
            if "phishing" in reason:
                counters["phishing_overlap_rejections"] += 1
            rejected_rows.append(reject(candidate_url, domain, "validation", reason))
            continue

        final_normalized, reason = normalize_url(final_url)
        content_type = response.headers.get("Content-Type", "")
        if final_normalized is None:
            rejected_rows.append(reject(candidate_url, domain, "validation", reason or "invalid_final"))
            continue
        if response.status_code != 200:
            bump(counters["rejected_status_codes"], str(response.status_code))
            rejected_rows.append(
                reject(
                    candidate_url,
                    domain,
                    "validation",
                    f"rejected_status_code:{response.status_code}",
                    response.status_code,
                    content_type,
                    len(response.history),
                )
            )
            continue
        if final_normalized.scheme != "https":
            rejected_rows.append(reject(candidate_url, domain, "validation", "final_scheme_not_https"))
            continue
        if final_normalized.registered_domain != domain:
            rejected_rows.append(reject(candidate_url, domain, "validation", "outside_same_registered_domain"))
            continue
        if (
            final_normalized.normalized_url in phishing_urls
            or final_normalized.hostname in phishing_hosts
        ):
            counters["phishing_overlap_rejections"] += 1
            rejected_rows.append(reject(candidate_url, domain, "validation", "phishing_overlap"))
            continue
        if not is_html_content_type(content_type):
            bump(counters["rejected_content_types"], content_type.split(";", 1)[0].lower())
            rejected_rows.append(
                reject(candidate_url, domain, "validation", f"rejected_content_type:{content_type}")
            )
            continue
        if (final_normalized.path or "/") == "/" and not final_normalized.query:
            rejected_rows.append(reject(candidate_url, domain, "validation", "root_url"))
            continue

        timestamp = datetime.now(timezone.utc).isoformat()
        accepted_rows.append(
            {
                "url": final_normalized.normalized_url,
                "normalized_url": final_normalized.normalized_url,
                "hostname": final_normalized.hostname,
                "registered_domain": final_normalized.registered_domain,
                "scheme": final_normalized.scheme,
                "source": "tranco_internal_link",
                "category": categorize(final_normalized),
                "verification_status": "programmatically_validated",
                "status_code": response.status_code,
                "content_type": content_type.split(";", 1)[0].strip().lower(),
                "redirect_count": len(response.history),
                "validation_timestamp": timestamp,
                "notes": "Collected from Tranco homepage same-site link with safe streamed GET validation.",
            }
        )
        if len(accepted_rows) >= MAX_FINAL_PER_DOMAIN:
            break

    return DomainResult(accepted_rows, rejected_rows, counters)


def robots_allowed(domain: str, url: str) -> bool:
    """Check robots.txt where practical; allow when robots cannot be fetched."""

    robots_url = f"https://{domain}/robots.txt"
    parser = RobotFileParser()
    parser.set_url(robots_url)
    try:
        response = requests.get(
            robots_url,
            headers={"User-Agent": USER_AGENT, "Accept": "text/plain,*/*;q=0.1"},
            timeout=TIMEOUT,
            allow_redirects=True,
            stream=True,
        )
        if response.status_code >= 400:
            return True
        lines = response.text[:MAX_BODY_BYTES].splitlines()
        parser.parse(lines)
        return parser.can_fetch(USER_AGENT, url)
    except requests.RequestException:
        return True


def fetch_html(
    url: str,
    expected_domain: str,
    tranco_domains: set[str],
    phishing_urls: set[str],
    phishing_hosts: set[str],
) -> tuple[requests.Response, str, bytes]:
    """Fetch a URL with manual redirect checks and capped body reading."""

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
            raise ValueError(reason or "unsafe_url")
        if normalized.registered_domain not in tranco_domains:
            raise ValueError("redirect_outside_tranco")
        if normalized.registered_domain != expected_domain:
            raise ValueError("redirect_outside_same_registered_domain")
        if normalized.normalized_url in phishing_urls or normalized.hostname in phishing_hosts:
            raise ValueError("redirect_phishing_overlap")

        with session.get(
            current_url,
            headers=headers,
            timeout=TIMEOUT,
            allow_redirects=False,
            stream=True,
        ) as response:
            response.history = list(history)
            if response.status_code in {301, 302, 303, 307, 308}:
                location = response.headers.get("Location", "")
                if not location:
                    raise ValueError("redirect_without_location")
                next_url = urljoin(current_url, location)
                next_normalized, reason = normalize_url(next_url)
                if next_normalized is None:
                    raise ValueError(reason or "unsafe_redirect")
                if next_normalized.registered_domain not in tranco_domains:
                    raise ValueError("redirect_outside_tranco")
                if next_normalized.registered_domain != expected_domain:
                    raise ValueError("redirect_outside_same_registered_domain")
                if (
                    next_normalized.normalized_url in phishing_urls
                    or next_normalized.hostname in phishing_hosts
                ):
                    raise ValueError("redirect_phishing_overlap")
                history.append(clone_response(response))
                current_url = next_normalized.normalized_url
                continue
            body = read_limited_body(response)
            response.history = list(history)
            return response, current_url, body
    raise ValueError("too_many_redirects")


def clone_response(response: requests.Response) -> requests.Response:
    """Clone minimal redirect metadata."""

    clone = requests.Response()
    clone.status_code = response.status_code
    clone.url = response.url
    clone.headers = response.headers
    return clone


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
    """Return whether a response is HTML/XHTML."""

    lowered = content_type.lower()
    return "text/html" in lowered or "application/xhtml+xml" in lowered


def extract_internal_candidates(
    homepage_url: str,
    body: bytes,
    domain: str,
    phishing_urls: set[str],
    phishing_hosts: set[str],
    rejected_rows: list[dict[str, Any]],
    counters: dict[str, Any],
) -> list[str]:
    """Parse homepage HTML with BeautifulSoup and collect safe candidate links."""

    soup = BeautifulSoup(body, "html.parser")
    candidates: list[str] = []
    seen: set[str] = set()
    for element in soup.find_all("a", href=True):
        href = str(element.get("href", "")).strip()
        resolved = urljoin(homepage_url, href)
        normalized, reason = normalize_url(resolved)
        if normalized is None:
            counters["links_rejected_before_validation"] += 1
            rejected_rows.append(reject(resolved, domain, "discovery", reason or "invalid_link"))
            continue
        counters["internal_links_discovered"] += 1
        if normalized.registered_domain != domain:
            counters["links_rejected_before_validation"] += 1
            continue
        if normalized.normalized_url in phishing_urls or normalized.hostname in phishing_hosts:
            counters["phishing_overlap_rejections"] += 1
            counters["links_rejected_before_validation"] += 1
            rejected_rows.append(reject(normalized.normalized_url, domain, "discovery", "phishing_overlap"))
            continue
        if is_download_url(normalized) or has_action_term(normalized):
            counters["links_rejected_before_validation"] += 1
            rejected_rows.append(reject(normalized.normalized_url, domain, "discovery", "unsafe_or_download_link"))
            continue
        if (normalized.path or "/") == "/" and not normalized.query:
            counters["links_rejected_before_validation"] += 1
            continue
        if normalized.normalized_url in seen:
            counters["links_rejected_before_validation"] += 1
            continue
        seen.add(normalized.normalized_url)
        candidates.append(normalized.normalized_url)
    return rank_candidates(candidates)


def rank_candidates(urls: list[str]) -> list[str]:
    """Prefer varied realistic paths, query URLs, and longer internal URLs."""

    def score(url: str) -> tuple[int, int]:
        parsed = urlsplit(url)
        searchable = url.lower()
        category_bonus = 1 if categorize(normalize_url(url)[0]) != "general_path" else 0
        return (
            category_bonus + int(bool(parsed.query)) + min(len(parsed.path.split("/")), 4),
            len(url),
        )

    return sorted(urls, key=score, reverse=True)


def is_download_url(normalized: NormalizedUrl) -> bool:
    """Reject links that appear to point to downloadable files."""

    path = normalized.path.lower()
    return any(path.endswith(extension) for extension in DOWNLOAD_EXTENSIONS)


def has_action_term(normalized: NormalizedUrl) -> bool:
    """Reject links likely to trigger state-changing or account actions."""

    searchable = normalized.normalized_url.lower()
    return any(term in searchable for term in ACTION_TERMS)


def categorize(normalized: NormalizedUrl | None) -> str:
    """Categorize by path/query/domain terms."""

    if normalized is None:
        return "general_path"
    searchable = f"{normalized.normalized_url} {normalized.registered_domain}".lower()
    for category, terms in CATEGORY_TERMS.items():
        if any(term in searchable for term in terms):
            return category
    if normalized.query:
        return "query_url"
    return "general_path"


def reject(
    url: str,
    domain: str,
    stage: str,
    reason: str,
    status_code: Any = "",
    content_type: str = "",
    redirect_count: Any = "",
) -> dict[str, Any]:
    """Build a rejected URL audit row."""

    return {
        "url": url,
        "registered_domain": domain,
        "stage": stage,
        "rejection_reason": reason,
        "status_code": status_code,
        "content_type": content_type,
        "redirect_count": redirect_count,
    }


def bump(counter: dict[str, int], key: str) -> None:
    """Increment a string-keyed counter."""

    counter[str(key)] = counter.get(str(key), 0) + 1


def aggregate_results(results: list[DomainResult]) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Aggregate domain-level results and produce final summary."""

    accepted_rows: list[dict[str, Any]] = []
    rejected_rows: list[dict[str, Any]] = []
    summary: dict[str, Any] = {
        "domains_requested": 0,
        "successful_homepages": 0,
        "failed_homepages": 0,
        "internal_links_discovered": 0,
        "links_rejected_before_validation": 0,
        "candidate_links_validated": 0,
        "phishing_overlap_rejections": 0,
        "timeout_network_failures": 0,
        "redirect_rejection_counts": {},
        "rejected_status_codes": {},
        "rejected_content_types": {},
    }

    for result in results:
        accepted_rows.extend(result.accepted_rows)
        rejected_rows.extend(result.rejected_rows)
        for key in (
            "domains_requested",
            "successful_homepages",
            "failed_homepages",
            "internal_links_discovered",
            "links_rejected_before_validation",
            "candidate_links_validated",
            "phishing_overlap_rejections",
            "timeout_network_failures",
        ):
            summary[key] += int(result.counters.get(key, 0))
        merge_counts(summary["redirect_rejection_counts"], result.counters.get("redirect_rejection_counts", {}))
        merge_counts(summary["rejected_status_codes"], result.counters.get("rejected_status_codes", {}))
        merge_counts(summary["rejected_content_types"], result.counters.get("rejected_content_types", {}))

    accepted = pd.DataFrame(accepted_rows, columns=OUTPUT_COLUMNS)
    before = len(accepted)
    if not accepted.empty:
        accepted = (
            accepted.drop_duplicates(subset=["normalized_url"], keep="first")
            .groupby("registered_domain", group_keys=False)
            .head(MAX_FINAL_PER_DOMAIN)
            .head(TARGET_VALIDATED_URLS)
            .reset_index(drop=True)
        )
    summary["deduplicated_final_url_removals"] = before - len(accepted)
    summary["final_validated_url_count"] = int(len(accepted))
    add_final_stats(accepted, summary)
    rejected = pd.DataFrame(rejected_rows, columns=REJECT_COLUMNS)
    return accepted, rejected, summary


def merge_counts(target: dict[str, int], source: dict[str, int]) -> None:
    """Merge integer counters."""

    for key, value in source.items():
        target[str(key)] = target.get(str(key), 0) + int(value)


def add_final_stats(frame: pd.DataFrame, summary: dict[str, Any]) -> None:
    """Add requested final output statistics."""

    if frame.empty:
        summary.update(
            {
                "category_distribution": {},
                "http_https_distribution": {},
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
    summary["http_https_distribution"] = value_counts(frame["scheme"])
    summary["path_query_distribution"] = {
        "non_root_path_count": int(non_root.sum()),
        "non_root_path_percent": pct(int(non_root.sum()), len(frame)),
        "query_count": int(has_query.sum()),
        "query_percent": pct(int(has_query.sum()), len(frame)),
    }
    summary["url_length_statistics"] = {
        "average": round(float(lengths.mean()), 4),
        "median": round(float(lengths.median()), 4),
        "p25": round(float(lengths.quantile(0.25)), 4),
        "p50": round(float(lengths.quantile(0.50)), 4),
        "p75": round(float(lengths.quantile(0.75)), 4),
        "p90": round(float(lengths.quantile(0.90)), 4),
        "p95": round(float(lengths.quantile(0.95)), 4),
        "p99": round(float(lengths.quantile(0.99)), 4),
        "min": int(lengths.min()),
        "max": int(lengths.max()),
    }
    summary["top_20_registered_domains"] = value_counts(frame["registered_domain"], 20)


def value_counts(series: pd.Series, limit: int | None = None) -> dict[str, int]:
    """Return JSON-friendly value counts."""

    counts = series.value_counts()
    if limit is not None:
        counts = counts.head(limit)
    return {str(key): int(value) for key, value in counts.items()}


def pct(part: int, total: int) -> float:
    """Return rounded percentage."""

    return round((part / total) * 100, 4) if total else 0.0


def write_outputs(root: Path, accepted: pd.DataFrame, rejected: pd.DataFrame, summary: dict[str, Any]) -> None:
    """Write collected URLs and audit artifacts."""

    legitimate_dir = root / "ml" / "data" / "raw" / "legitimate"
    audit_dir = root / "ml" / "data" / "audit"
    legitimate_dir.mkdir(parents=True, exist_ok=True)
    audit_dir.mkdir(parents=True, exist_ok=True)
    accepted.to_csv(legitimate_dir / "legitimate_internal_urls.csv", index=False)
    rejected.to_csv(audit_dir / "rejected_internal_urls.csv", index=False)
    (audit_dir / "legitimate_internal_collection_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
    )


def print_summary(summary: dict[str, Any]) -> None:
    """Print the complete collection summary."""

    print("\nLegitimate Internal URL Collection Summary")
    print("==========================================")
    for key in (
        "tranco_domains_considered",
        "domains_requested",
        "successful_homepages",
        "failed_homepages",
        "internal_links_discovered",
        "links_rejected_before_validation",
        "candidate_links_validated",
        "final_validated_url_count",
    ):
        print(f"{key}: {summary.get(key)}")
    print(f"category_distribution: {summary['category_distribution']}")
    print(f"http_https_distribution: {summary['http_https_distribution']}")
    print(f"path_query_distribution: {summary['path_query_distribution']}")
    print(f"url_length_statistics: {summary['url_length_statistics']}")
    print(f"top_20_registered_domains: {summary['top_20_registered_domains']}")
    print(f"phishing_overlap_rejections: {summary['phishing_overlap_rejections']}")
    print(f"timeout_network_failures: {summary['timeout_network_failures']}")
    print(f"rejected_status_codes: {summary['rejected_status_codes']}")
    print(f"rejected_content_types: {summary['rejected_content_types']}")
    print(f"redirect_rejection_counts: {summary['redirect_rejection_counts']}")


def main() -> None:
    """Collect and validate legitimate internal URLs."""

    root = repo_root()
    tranco_rows = read_tranco(root / "ml" / "data" / "raw" / "legitimate" / "tranco_top_sites.csv")
    phishing_normalized_urls, phishing_hostnames, phishing_domains = build_phishing_sets(
        read_phishtank_urls(root / "ml" / "data" / "raw" / "phishing" / "phishtank_verified.csv")
        + read_openphish_urls(root / "ml" / "data" / "raw" / "phishing" / "openphish_feed.txt")
    )
    selected_domains = select_domains(tranco_rows, phishing_domains)
    tranco_domains = {registered_domain_for(domain) for _, domain in tranco_rows}

    results: list[DomainResult] = []
    lock = Lock()
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = []
        for domain in selected_domains:
            futures.append(
                executor.submit(
                    collect_domain,
                    domain,
                    tranco_domains,
                    phishing_normalized_urls,
                    phishing_hostnames,
                )
            )
            time.sleep(REQUEST_DELAY_SECONDS)
        for future in as_completed(futures):
            result = future.result()
            with lock:
                results.append(result)

    accepted, rejected, summary = aggregate_results(results)
    summary["tranco_domains_considered"] = len(selected_domains)
    summary["random_state"] = RANDOM_STATE
    write_outputs(root, accepted, rejected, summary)
    print_summary(summary)


if __name__ == "__main__":
    main()
