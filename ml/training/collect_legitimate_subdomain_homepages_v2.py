"""Validate legitimate HTTPS subdomain homepages from existing hard negatives."""

from __future__ import annotations

import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler

import pandas as pd


USER_AGENT = "SecureSphere legitimate subdomain homepage validator/2.0"
MAX_WORKERS = 5
MAX_HOSTNAMES = 1000
MAX_BYTES = 64 * 1024
REQUEST_DELAY_SECONDS = 0.15
TIMEOUT = (5, 10)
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


class SafeRedirectHandler(HTTPRedirectHandler):
    """Redirect handler that permits only HTTP(S) redirects."""

    max_redirections = 5

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        scheme = urlsplit(newurl).scheme.lower()
        if scheme not in {"http", "https"}:
            raise ValueError("unsupported_redirect_scheme")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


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


def read_phishing_urls(root: Path) -> list[str]:
    phishing_dir = root / "ml" / "data" / "raw" / "phishing"
    urls: list[str] = []
    phishtank = read_csv(phishing_dir / "phishtank_verified.csv")
    if not phishtank.empty:
        url_cols = [col for col in phishtank.columns if col.lower() in {"url", "phish_url"}]
        if url_cols:
            urls.extend(phishtank[url_cols[0]].astype(str).tolist())
    openphish = phishing_dir / "openphish_feed.txt"
    if openphish.exists():
        urls.extend(
            line.strip()
            for line in openphish.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip()
        )
    return urls


def build_phishing_sets(urls: list[str]) -> tuple[set[str], set[str]]:
    from prepare_dataset_v2 import normalize_url

    normalized_urls: set[str] = set()
    hostnames: set[str] = set()
    for url in urls:
        normalized, _ = normalize_url(url)
        if normalized:
            normalized_urls.add(normalized["normalized_url"])
            hostnames.add(normalized["hostname"])
    return normalized_urls, hostnames


def read_tranco_domains(root: Path) -> set[str]:
    from prepare_dataset_v2 import read_tranco_domains as read_domains

    return read_domains(root / "ml" / "data" / "raw" / "legitimate" / "tranco_top_sites.csv")


def candidate_hostnames(root: Path, tranco_domains: set[str], phishing_hosts: set[str]) -> pd.DataFrame:
    frames = [
        read_csv(root / "ml" / "data" / "raw" / "legitimate" / "legitimate_internal_urls.csv"),
        read_csv(root / "ml" / "data" / "raw" / "legitimate" / "legitimate_paths_validated.csv"),
    ]
    frame = pd.concat([item for item in frames if not item.empty], ignore_index=True)
    if frame.empty:
        return frame
    required = {"hostname", "registered_domain", "verification_status", "category", "normalized_url"}
    missing = required - set(frame.columns)
    if missing:
        raise ValueError(f"Validated legitimate inputs missing columns: {sorted(missing)}")
    frame = frame[frame["verification_status"] == "programmatically_validated"].copy()
    frame = frame[frame["registered_domain"].isin(tranco_domains)].copy()
    frame = frame[~frame["hostname"].isin(phishing_hosts)].copy()
    frame = frame[frame["hostname"] != frame["registered_domain"]].copy()
    frame["_subdomain_depth"] = frame.apply(
        lambda row: subdomain_depth(str(row["hostname"]), str(row["registered_domain"])),
        axis=1,
    )
    frame = frame[frame["_subdomain_depth"] >= 1].copy()
    frame["_priority"] = frame["normalized_url"].str.lower().str.contains(
        "login|signin|account|auth|password|support|payment|checkout|search|query",
        regex=True,
    )
    frame["_url_length"] = frame["normalized_url"].str.len()
    frame = frame.sort_values(["_priority", "_subdomain_depth", "_url_length"], ascending=[False, True, False])
    frame = frame.drop_duplicates("hostname").head(MAX_HOSTNAMES)
    return frame[["hostname", "registered_domain", "category"]].reset_index(drop=True)


def subdomain_depth(hostname: str, registered_domain: str) -> int:
    if hostname == registered_domain:
        return 0
    if hostname.endswith(f".{registered_domain}"):
        prefix = hostname[: -(len(registered_domain) + 1)]
        return len([part for part in prefix.split(".") if part])
    return max(0, len(hostname.split(".")) - len(registered_domain.split(".")))


def normalize_candidate(url: str) -> tuple[dict[str, Any] | None, str | None]:
    from prepare_dataset_v2 import normalize_url

    return normalize_url(url)


def is_html(content_type: str) -> bool:
    lowered = content_type.lower()
    return "text/html" in lowered or "application/xhtml+xml" in lowered


def read_limited(response: Any) -> bytes:
    return response.read(MAX_BYTES)


def validate_one(
    row: dict[str, str],
    tranco_domains: set[str],
    phishing_urls: set[str],
    phishing_hosts: set[str],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    from prepare_dataset_v2 import is_ip_hostname, is_private_or_local_hostname

    hostname = row["hostname"]
    attempted_url = f"https://{hostname}/"
    base_reject = {
        "url": attempted_url,
        "hostname": hostname,
        "registered_domain": row["registered_domain"],
        "reason": "",
    }
    normalized, reason = normalize_candidate(attempted_url)
    if normalized is None:
        return None, {**base_reject, "reason": reason or "invalid_url"}
    if normalized["normalized_url"] in phishing_urls or normalized["hostname"] in phishing_hosts:
        return None, {**base_reject, "reason": "phishing_overlap"}

    try:
        time.sleep(REQUEST_DELAY_SECONDS)
        request = Request(
            attempted_url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml",
            },
        )
        opener = build_opener(SafeRedirectHandler, HTTPSHandler)
        response = opener.open(request, timeout=TIMEOUT[0] + TIMEOUT[1])
        body = read_limited(response)
    except (HTTPError, URLError, OSError, ValueError) as exc:
        return None, {**base_reject, "reason": f"network_error:{type(exc).__name__}"}

    final_url = response.geturl()
    final_normalized, final_reason = normalize_candidate(final_url)
    if final_normalized is None:
        return None, {**base_reject, "reason": final_reason or "invalid_final_url"}
    final_host = final_normalized["hostname"]
    if (
        final_normalized["scheme"] != "https"
        or final_normalized["registered_domain"] not in tranco_domains
        or final_normalized["registered_domain"] != normalized["registered_domain"]
        or final_normalized["normalized_url"] in phishing_urls
        or final_host in phishing_hosts
        or is_ip_hostname(final_host)
        or is_private_or_local_hostname(final_host)
    ):
        return None, {**base_reject, "reason": "unsafe_redirect_or_overlap"}
    content_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
    status_code = int(response.status)
    if status_code != 200:
        return None, {**base_reject, "reason": f"status_code:{status_code}"}
    if not is_html(content_type):
        return None, {**base_reject, "reason": f"content_type:{content_type or 'unknown'}"}
    lowered_body = body[:4096].decode("utf-8", errors="ignore").lower()
    if any(term in lowered_body for term in ["domain for sale", "parked domain", "coming soon"]):
        return None, {**base_reject, "reason": "soft_error_or_parked"}

    return {
        "url": final_normalized["normalized_url"],
        "normalized_url": final_normalized["normalized_url"],
        "hostname": final_normalized["hostname"],
        "registered_domain": final_normalized["registered_domain"],
        "scheme": final_normalized["scheme"],
        "source": "validated_subdomain_homepage",
        "category": row.get("category") or "subdomain_homepage",
        "verification_status": "programmatically_validated",
        "status_code": status_code,
        "content_type": content_type,
        "redirect_count": 0 if final_url == attempted_url else 1,
        "validation_timestamp": datetime.now(UTC).isoformat(),
        "notes": "HTTPS subdomain homepage validated from existing legitimate hard-negative hostname.",
    }, None


def main() -> None:
    root = repo_root()
    configure_imports(root)
    tranco_domains = read_tranco_domains(root)
    phishing_urls, phishing_hosts = build_phishing_sets(read_phishing_urls(root))
    candidates = candidate_hostnames(root, tranco_domains, phishing_hosts)

    accepted: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = [
            executor.submit(
                validate_one,
                row,
                tranco_domains,
                phishing_urls,
                phishing_hosts,
            )
            for row in candidates.to_dict(orient="records")
        ]
        for future in as_completed(futures):
            accepted_row, rejected_row = future.result()
            if accepted_row:
                accepted.append(accepted_row)
            if rejected_row:
                rejected.append(rejected_row)

    accepted_frame = pd.DataFrame(accepted, columns=OUTPUT_COLUMNS).drop_duplicates("normalized_url")
    rejected_frame = pd.DataFrame(rejected)
    output_dir = root / "ml" / "data" / "raw" / "legitimate"
    audit_dir = root / "ml" / "data" / "audit"
    output_dir.mkdir(parents=True, exist_ok=True)
    audit_dir.mkdir(parents=True, exist_ok=True)
    accepted_frame.to_csv(output_dir / "legitimate_subdomain_homepages_validated.csv", index=False)
    rejected_frame.to_csv(audit_dir / "rejected_legitimate_subdomain_homepages_v2.csv", index=False)
    summary = {
        "candidate_hostnames": int(len(candidates)),
        "validated_count": int(len(accepted_frame)),
        "rejected_count": int(len(rejected_frame)),
        "category_distribution": accepted_frame["category"].value_counts().to_dict()
        if not accepted_frame.empty
        else {},
        "rejection_reasons": rejected_frame["reason"].value_counts().to_dict()
        if not rejected_frame.empty and "reason" in rejected_frame
        else {},
    }
    (audit_dir / "legitimate_subdomain_homepages_summary_v2.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
    )
    print("\nLegitimate subdomain homepage validation")
    print("========================================")
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
