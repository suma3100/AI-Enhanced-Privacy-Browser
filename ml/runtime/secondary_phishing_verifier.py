"""Safe secondary phishing verification for Stage-1 suspicious URLs."""

from __future__ import annotations

import csv
import ipaddress
import json
import re
import sys
import os
import socket
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener
from urllib.parse import urljoin, urlsplit
from http.client import IncompleteRead

from bs4 import BeautifulSoup

try:
    import socks
except ImportError:  # pragma: no cover
    socks = None

try:
    from .phishing_detector_v2 import normalize_url, registered_domain_for
except ImportError:
    from phishing_detector_v2 import normalize_url, registered_domain_for


USER_AGENT = "SecureSphere-SecondaryVerifier/2.0 (+non-rendering security scan)"
CONNECT_TIMEOUT_SECONDS = 5
READ_TIMEOUT_SECONDS = 10
MAX_REDIRECTS = 5
MAX_BYTES = 256 * 1024
HTML_TYPES = ("text/html", "application/xhtml+xml")
GENERIC_CAUTION_REASON = "Multiple URL and destination signals require additional caution."
PHISHING_FEEDS = (
    Path("ml/data/raw/phishing/phishtank_verified.csv"),
    Path("ml/data/raw/phishing/openphish_feed.txt"),
)
HOSTNAME_MATCH_MAX_DISTINCT_FEED_URLS = 3
PHISHING_ROUTE_ENV = "SECURESPHERE_PHISHING_ROUTE"
PHISHING_SOCKS_HOST_ENV = "SECURESPHERE_PHISHING_SOCKS_HOST"
PHISHING_SOCKS_PORT_ENV = "SECURESPHERE_PHISHING_SOCKS_PORT"


@dataclass(frozen=True)
class NetworkRoute:
    mode: str
    host: str = ""
    port: int | None = None


def network_route_from_environment(
    env: dict[str, str] | None = None,
) -> NetworkRoute:
    env = env or os.environ

    mode = str(
        env.get(PHISHING_ROUTE_ENV, "direct")
    ).strip().lower()

    if mode == "direct":
        return NetworkRoute(mode="direct")

    if mode != "socks5":
        raise ValueError(
            f"Unsupported Stage-2 network route: {mode}"
        )

    host = str(
        env.get(PHISHING_SOCKS_HOST_ENV, "")
    ).strip()

    port_text = str(
        env.get(PHISHING_SOCKS_PORT_ENV, "")
    ).strip()

    if host not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError(
            "Stage-2 SOCKS5 proxy must use a loopback endpoint."
        )

    try:
        port = int(port_text)
    except ValueError as exc:
        raise ValueError(
            "Stage-2 SOCKS5 proxy port is invalid."
        ) from exc

    if not 1 <= port <= 65535:
        raise ValueError(
            "Stage-2 SOCKS5 proxy port must be between 1 and 65535."
        )

    return NetworkRoute(
        mode="socks5",
        host=host,
        port=port,
    )


@contextmanager
def network_route_context(route: NetworkRoute):
    if route.mode == "direct":
        yield
        return

    if route.mode != "socks5":
        raise RuntimeError(
            f"Unsupported Stage-2 route: {route.mode}"
        )

    if socks is None:
        raise RuntimeError(
            "PySocks is required for protected Stage-2 verification."
        )

    original_socket = socket.socket

    try:
        # rdns=True is important:
        # hostname resolution occurs through the SOCKS proxy instead
        # of leaking DNS through the machine's normal resolver.
        socks.set_default_proxy(
            socks.SOCKS5,
            route.host,
            route.port,
            rdns=True,
        )

        socket.socket = socks.socksocket

        yield

    finally:
        socket.socket = original_socket

        # Clear the process-global PySocks default.
        socks.set_default_proxy()


@dataclass
class Signal:
    name: str
    severity: str
    reason: str


@dataclass
class ScanState:
    signals: list[Signal] = field(default_factory=list)
    redirects: list[str] = field(default_factory=list)
    feed_match: bool = False
    exact_url_match: bool = False
    exact_hostname_match: bool = False
    error: str | None = None

    def add(self, name: str, severity: str, reason: str) -> None:
        self.signals.append(Signal(name=name, severity=severity, reason=reason))


class NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass
class SimpleResponse:
    url: str
    status_code: int
    headers: dict[str, str]
    encoding: str = "utf-8"


@dataclass
class FeedIndex:
    urls: set[str] = field(default_factory=set)
    hostnames: set[str] = field(default_factory=set)
    url_only_hostnames: set[str] = field(default_factory=set)


def repo_root() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)

    return Path(__file__).resolve().parents[2]


def registered_domain(hostname: str) -> str:
    return registered_domain_for(hostname or "")


def is_ip_hostname(hostname: str) -> bool:
    try:
        ipaddress.ip_address((hostname or "").strip("[]"))
    except ValueError:
        return False
    return True


def is_private_or_local(hostname: str) -> bool:
    host = (hostname or "").lower().strip("[]")
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved


def normalize_for_feed(url: str) -> str | None:
    normalized, _ = normalize_url(url)
    return normalized["normalized_url"] if normalized else None


def load_feed_sets(root: Path | None = None) -> FeedIndex:
    root = root or repo_root()
    urls: set[str] = set()
    hostname_to_urls: dict[str, set[str]] = {}

    phishtank = root / PHISHING_FEEDS[0]
    if phishtank.exists():
        with phishtank.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                raw = (row.get("url") or "").strip()
                add_feed_url(raw, urls, hostname_to_urls)

    openphish = root / PHISHING_FEEDS[1]
    if openphish.exists():
        with openphish.open("r", encoding="utf-8") as handle:
            for line in handle:
                add_feed_url(line.strip(), urls, hostname_to_urls)

    hostnames = {
        hostname
        for hostname, hostname_urls in hostname_to_urls.items()
        if len(hostname_urls) <= HOSTNAME_MATCH_MAX_DISTINCT_FEED_URLS
    }
    url_only_hostnames = set(hostname_to_urls) - hostnames
    return FeedIndex(urls=urls, hostnames=hostnames, url_only_hostnames=url_only_hostnames)


def add_feed_url(raw: str, urls: set[str], hostname_to_urls: dict[str, set[str]]) -> None:
    if not raw:
        return
    normalized = normalize_for_feed(raw)
    if not normalized:
        return
    urls.add(normalized)
    hostname = urlsplit(normalized).hostname
    if hostname:
        hostname_to_urls.setdefault(hostname.lower().rstrip("."), set()).add(normalized)


def normalize_feed_index(value: FeedIndex | tuple[set[str], set[str]] | tuple[set[str], set[str], set[str]]) -> FeedIndex:
    if isinstance(value, FeedIndex):
        return value
    if isinstance(value, tuple) and len(value) >= 2:
        return FeedIndex(
            urls=set(value[0]),
            hostnames=set(value[1]),
            url_only_hostnames=set(value[2]) if len(value) >= 3 else set(),
        )
    return FeedIndex()


def apply_feed_match(state: ScanState, normalized: str | None, hostname: str, feed_index: FeedIndex, prefix: str = "") -> None:
    hostname = (hostname or "").lower().rstrip(".")
    if normalized and normalized in feed_index.urls:
        state.feed_match = True
        state.exact_url_match = True
        signal_name = f"{prefix}exact_feed_url_match" if prefix else "exact_feed_url_match"
        state.add(signal_name, "high", "The normalized URL exactly matches a local phishing feed URL.")
    if hostname and hostname in feed_index.hostnames:
        state.feed_match = True
        state.exact_hostname_match = True
        signal_name = f"{prefix}exact_feed_hostname_match" if prefix else "exact_feed_hostname_match"
        state.add(signal_name, "high", "The hostname exactly matches a local phishing feed hostname.")


def validate_request_target(url: str) -> tuple[str | None, str | None]:
    normalized, error = normalize_url(url)
    if normalized is None:
        return None, error
    hostname = normalized["hostname"]
    if is_ip_hostname(hostname):
        return None, "IP-address hostnames are not scanned by secondary verification."
    if is_private_or_local(hostname):
        return None, "Localhost and private-network destinations are not scanned."
    return normalized["normalized_url"], None


def read_limited_body(handle) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        try:
            chunk = handle.read(min(8192, MAX_BYTES - total))
        except IncompleteRead as exc:
            chunk = exc.partial or b""
            if chunk:
                total += len(chunk)
                chunks.append(chunk)
            break
        if not chunk:
            break
        total += len(chunk)
        chunks.append(chunk)
        if total >= MAX_BYTES:
            break
    return b"".join(chunks)


def response_from_handle(url: str, handle, status_code: int | None = None) -> tuple[SimpleResponse, bytes]:
    headers = {key: value for key, value in handle.headers.items()}
    content_type = headers.get("Content-Type", "")
    encoding = "utf-8"
    match = re.search(r"charset=([^;\s]+)", content_type, re.I)
    if match:
        encoding = match.group(1).strip("\"'")
    response = SimpleResponse(
        url=url,
        status_code=int(status_code if status_code is not None else handle.getcode()),
        headers=headers,
        encoding=encoding,
    )
    return response, read_limited_body(handle)


def fetch_safely(url: str, state: ScanState) -> tuple[SimpleResponse | None, bytes]:
    opener = build_opener(NoRedirectHandler)
    current = url
    body = b""

    for _redirect_count in range(MAX_REDIRECTS + 1):
        request = Request(
            current,
            headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1"},
        )
        try:
            handle = opener.open(request, timeout=CONNECT_TIMEOUT_SECONDS + READ_TIMEOUT_SECONDS)
            response, body = response_from_handle(current, handle)
        except HTTPError as exc:
            response, body = response_from_handle(current, exc, exc.code)
        except TimeoutError:
            raise
        except URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                raise TimeoutError() from exc
            raise

        if response.status_code in {301, 302, 303, 307, 308}:
            location = response.headers.get("Location", "")
            next_url = urljoin(current, location)
            normalized_next, error = validate_request_target(next_url)
            if error:
                state.add("unsupported_or_private_redirect", "high", f"Redirect target was rejected: {error}")
                state.error = error
                return response, body

            previous_host = urlsplit(current).hostname or ""
            next_host = urlsplit(normalized_next or "").hostname or ""
            if registered_domain(previous_host) != registered_domain(next_host):
                state.add("cross_domain_redirect", "medium", "The redirect chain crosses registered domains.")
            if urlsplit(current).scheme == "https" and urlsplit(normalized_next or "").scheme == "http":
                state.add("https_to_http_redirect", "high", "The redirect chain downgrades from HTTPS to HTTP.")
            if urlsplit(current).scheme == "http" and urlsplit(normalized_next or "").scheme == "https":
                state.add("http_to_https_redirect", "info", "The redirect chain upgrades from HTTP to HTTPS.")

            state.redirects.append(normalized_next or next_url)
            current = normalized_next or next_url
            continue

        return response, body

    state.add("excessive_redirects", "high", "The page used more redirects than the verifier allows.")
    state.error = "Too many redirects."
    return None, body


def is_html(content_type: str) -> bool:
    lower = (content_type or "").lower()
    return any(kind in lower for kind in HTML_TYPES)


def decode_body(body: bytes, response: SimpleResponse) -> str:
    encoding = response.encoding or "utf-8"
    return body.decode(encoding, errors="replace")


def has_invisible_style(value: str) -> bool:
    style = (value or "").replace(" ", "").lower()
    return "display:none" in style or "visibility:hidden" in style or "opacity:0" in style


def inspect_html(html: str, final_url: str, state: ScanState) -> None:
    soup = BeautifulSoup(html, "html.parser")
    final_host = urlsplit(final_url).hostname or ""
    final_domain = registered_domain(final_host)
    title = (soup.title.string if soup.title and soup.title.string else "").strip()
    title_lower = title.lower()
    text_lower = soup.get_text(" ", strip=True).lower()
    login_terms = ("login", "sign in", "signin", "account", "password", "credential")
    payment_terms = ("payment", "wallet", "crypto", "bank", "verify", "verification")

    password_inputs = soup.find_all("input", attrs={"type": re.compile("^password$", re.I)})
    forms = soup.find_all("form")
    if password_inputs:
        state.add("password_field", "medium", "The page contains password input fields.")
    if password_inputs and any(term in text_lower or term in title_lower for term in login_terms):
        state.add("credential_form_language", "medium", "The page combines credential fields with login/account wording.")

    for form in forms:
        action = (form.get("action") or "").strip()
        if not action or action in {"#", "?"} or action.lower().startswith("javascript:"):
            state.add("empty_or_suspicious_form_action", "medium", "A form has an empty or suspicious action.")
            continue
        action_url = urljoin(final_url, action)
        action_host = urlsplit(action_url).hostname or ""
        if action_host and registered_domain(action_host) != final_domain:
            state.add("cross_domain_form_action", "high", "A form submits to a different registered domain.")

    for iframe in soup.find_all("iframe"):
        if has_invisible_style(iframe.get("style", "")) or iframe.has_attr("hidden"):
            state.add("hidden_iframe", "high", "The page contains a hidden iframe.")

    invisible_count = sum(
        1
        for tag in soup.find_all(True)
        if tag.has_attr("hidden") or has_invisible_style(tag.get("style", ""))
    )
    if invisible_count >= 5:
        state.add("many_invisible_elements", "medium", "The page contains several hidden or invisible elements.")

    scripts = soup.find_all("script")
    script_text = " ".join(script.string or "" for script in scripts)
    obfuscation_patterns = [
        r"\beval\s*\(",
        r"\batob\s*\(",
        r"fromcharcode\s*\(",
        r"\bunescape\s*\(",
        r"document\.write\s*\(",
        r"\\x[0-9a-f]{2}",
        r"\\u[0-9a-f]{4}",
    ]
    obfuscation_hits = sum(1 for pattern in obfuscation_patterns if re.search(pattern, script_text, re.I))
    if len(script_text) > 50000 and obfuscation_hits >= 2:
        state.add("encoded_script_obfuscation", "medium", "The page contains multiple JavaScript obfuscation indicators.")
    elif obfuscation_hits >= 2:
        state.add("javascript_obfuscation", "medium", "The page contains JavaScript obfuscation indicators.")

    refresh = soup.find("meta", attrs={"http-equiv": re.compile("^refresh$", re.I)})
    if refresh:
        content = refresh.get("content", "")
        match = re.search(r"url\s*=\s*([^;]+)$", content, re.I)
        if match:
            refresh_url = urljoin(final_url, match.group(1).strip(" '\""))
            refresh_host = urlsplit(refresh_url).hostname or ""
            if is_ip_hostname(refresh_host) or is_private_or_local(refresh_host):
                state.add("meta_refresh_unsafe_target", "high", "The page uses a meta-refresh redirect to an unsafe destination.")
            elif refresh_host and registered_domain(refresh_host) != final_domain:
                state.add("meta_refresh_cross_domain", "medium", "The page uses a meta-refresh redirect to another registered domain.")

    if any(term in title_lower for term in (*login_terms, *payment_terms)):
        state.add("sensitive_page_title", "medium", "The page title contains login, account, or payment language.")

    external_scripts = 0
    total_scripts = 0
    for script in scripts:
        src = script.get("src")
        if not src:
            continue
        total_scripts += 1
        src_host = urlsplit(urljoin(final_url, src)).hostname or ""
        if src_host and registered_domain(src_host) != final_domain:
            external_scripts += 1
    if total_scripts >= 4 and external_scripts / total_scripts >= 0.75:
        state.add("external_script_concentration", "medium", "Most script resources load from external domains.")

    icon_domains = set()
    for icon in soup.find_all("link", rel=True):
        rel_values = " ".join(icon.get("rel") or []).lower()
        if "icon" not in rel_values:
            continue
        href = icon.get("href")
        if not href:
            continue
        icon_host = urlsplit(urljoin(final_url, href)).hostname or ""
        icon_domain = registered_domain(icon_host)
        if icon_domain and icon_domain != final_domain:
            icon_domains.add(icon_domain)
    if icon_domains:
        state.add("favicon_domain_mismatch", "medium", "The favicon loads from a different registered domain.")

    downloadable_re = re.compile(r"\.(exe|msi|dmg|pkg|zip|rar|7z|scr|bat|cmd|js)$", re.I)
    if any(downloadable_re.search(urlsplit(urljoin(final_url, a.get("href", ""))).path) for a in soup.find_all("a")):
        state.add("download_link", "medium", "The page links to executable or archive downloads.")

    urgent_terms = (
        "urgent",
        "suspended",
        "locked",
        "verify your account",
        "confirm your account",
    )
    has_urgent_account_wording = any(
        term in text_lower
        for term in urgent_terms
    )
    has_credential_context = (
        bool(password_inputs)
        or any(
            signal.name in {
                "credential_form_language",
                "sensitive_page_title",
            "cross_domain_form_action",
            }
            for signal in state.signals
        )
   )
    if has_urgent_account_wording and has_credential_context:
        state.add(
            "urgent_account_wording",
            "medium",
            "The page uses urgent account-verification wording."
        )

    if password_inputs and final_domain and len(final_domain.split(".")) >= 2:
        host_tokens = set(re.findall(r"[a-z0-9]+", final_domain))
        if any(brand in title_lower for brand in ("google", "microsoft", "amazon", "paypal", "apple", "github")):
            title_brands = set(
                brand
                for brand in ("google", "microsoft", "amazon", "paypal", "apple", "github")
                if brand in title_lower
            )
            if title_brands.isdisjoint(host_tokens):
                state.add("brand_domain_mismatch", "high", "Authentication branding appears inconsistent with the hostname.")

    if password_inputs and any(signal.name == "cross_domain_form_action" for signal in state.signals):
        state.add("credential_domain_mismatch", "high", "A credential form submits to an unrelated domain.")
    if any(term in text_lower for term in ("wallet", "seed phrase", "crypto", "payment")) and not any(
        token in final_domain for token in ("wallet", "pay", "bank", "crypto")
    ):
        state.add("payment_content_domain_mismatch", "medium", "Payment or wallet wording appears on an unrelated hostname.")


def summarize_verdict(state: ScanState, response: SimpleResponse | None, content_type: str) -> tuple[str, float]:
    high = sum(1 for signal in state.signals if signal.severity == "high")
    medium = sum(1 for signal in state.signals if signal.severity == "medium")

    if state.feed_match:
        return "unsafe", 1.0
    if high >= 2 or (high >= 1 and medium >= 2):
        return "unsafe", min(0.95, 0.72 + high * 0.08 + medium * 0.03)
    if state.error:
        return "uncertain", 0.35
    if response is None:
        return "uncertain", 0.25
    if response.status_code != 200:
        return "uncertain", 0.4
    if not is_html(content_type):
        return "uncertain", 0.35
    if high >= 1 or medium >= 4:
        return "uncertain", 0.55
    return "safe", 0.7


def verify(url: str, *, root: Path | None = None) -> dict[str, Any]:
    original_url = str(url)
    normalized_url, error = validate_request_target(original_url)
    if error:
        return build_result(False, "uncertain", 0.0, original_url, None, 0, None, "", False, False, False, [], [error], error)

    feed_index = normalize_feed_index(load_feed_sets(root))
    original_host = urlsplit(normalized_url or "").hostname or ""
    state = ScanState()
    apply_feed_match(state, normalized_url, original_host, feed_index)

    response = None
    body = b""
    try:
        network_route = network_route_from_environment()
    except ValueError as exc:
        state.error = (
        f"Secondary verification routing failure: {exc}"
    )
    else:
        try:
            with network_route_context(network_route):
                response, body = fetch_safely(
                    normalized_url or original_url,
                    state,
                )
        except TimeoutError:
            state.error = "Secondary verification timed out."

        except (HTTPError, URLError, OSError) as exc:
            state.error = (
                "Secondary verification network failure: "
                f"{exc.__class__.__name__}."
            )

        except RuntimeError as exc:
            state.error = (
                f"Secondary verification routing failure: {exc}"
            )

    final_url = response.url if response is not None else (state.redirects[-1] if state.redirects else normalized_url)
    final_host = urlsplit(final_url or "").hostname or ""
    content_type = response.headers.get("Content-Type", "") if response is not None else ""
    status_code = response.status_code if response is not None else None

    final_normalized = normalize_for_feed(final_url or "") if final_url else None
    apply_feed_match(state, final_normalized, final_host, feed_index, prefix="final_")

    if response is not None and status_code == 200 and is_html(content_type):
        inspect_html(decode_body(body, response), final_url or normalized_url or original_url, state)

    verdict, confidence = summarize_verdict(
    state,
    response,
    content_type,
)

# A successful same-domain PDF response does not contain HTML
# for Stage-2 to inspect. Treat it as having no strong phishing
# evidence only when all independent safety checks also passed.
#
# This is a phishing verdict only; it does not claim that the
# downloaded file itself is malware-free.
    if (
        verdict == "uncertain"
        and response is not None
        and status_code == 200
            and content_type.lower().split(";", 1)[0].strip()
                == "application/pdf"
            and not state.error
            and not state.feed_match
            and not state.signals
            and original_host
            and final_host
            and registered_domain(original_host)
                == registered_domain(final_host)
    ):

            verdict = "safe"
            confidence = 0.65

    reasons = concise_reasons(state)

    if not reasons:
        reasons = [GENERIC_CAUTION_REASON] if verdict != "safe" else []

    return build_result(
        True,
        verdict,
        confidence,
        original_url,
        final_url,
        len(state.redirects),
        status_code,
        content_type,
        state.feed_match,
        state.exact_url_match,
        state.exact_hostname_match,
        [signal.__dict__ for signal in state.signals],
        reasons,
        state.error,
    )


def concise_reasons(state: ScanState) -> list[str]:
    seen: set[str] = set()
    reasons: list[str] = []
    severity_order = {"high": 3, "medium": 2, "info": 1}
    for signal in sorted(state.signals, key=lambda item: severity_order.get(item.severity, 0), reverse=True):
        if signal.reason not in seen:
            reasons.append(signal.reason)
            seen.add(signal.reason)
        if len(reasons) == 3:
            break
    return reasons


def build_result(
    valid: bool,
    verdict: str,
    confidence: float,
    original_url: str,
    final_url: str | None,
    redirect_count: int,
    status_code: int | None,
    content_type: str,
    feed_match: bool,
    exact_url_match: bool,
    exact_hostname_match: bool,
    signals: list[dict[str, str]],
    reasons: list[str],
    error: str | None,
) -> dict[str, Any]:
    final_host = urlsplit(final_url or "").hostname or ""
    return {
        "valid": valid,
        "verdict": verdict,
        "confidence": round(float(confidence), 6),
        "originalUrl": original_url,
        "finalUrl": final_url,
        "finalHostname": final_host,
        "finalRegisteredDomain": registered_domain(final_host) if final_host else "",
        "redirectCount": redirect_count,
        "statusCode": status_code,
        "contentType": content_type.split(";", 1)[0].strip().lower() if content_type else "",
        "feedMatch": feed_match,
        "exactUrlMatch": exact_url_match,
        "exactHostnameMatch": exact_hostname_match,
        "signals": signals,
        "reasons": reasons,
        "error": error,
    }


def main() -> int:
    if len(sys.argv) != 2:
        print(json.dumps({"valid": False, "verdict": "uncertain", "error": "Expected exactly one URL argument."}))
        return 2
    print(json.dumps(verify(sys.argv[1]), separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
