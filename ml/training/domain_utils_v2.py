"""Shared registered-domain parsing for SecureSphere Phishing V2."""

from __future__ import annotations

try:
    import tldextract
except Exception:  # pragma: no cover
    tldextract = None


COMMON_TWO_PART_SUFFIXES = {
    "ac.in",
    "ac.uk",
    "co.in",
    "co.jp",
    "co.uk",
    "com.au",
    "com.br",
    "com.cn",
    "com.mx",
    "com.tr",
    "com.tw",
    "com.ua",
    "edu.au",
    "gov.in",
    "gov.uk",
    "net.au",
    "net.in",
    "org.au",
    "org.in",
    "org.uk",
}


class _FallbackExtracted:
    def __init__(self, hostname: str) -> None:
        labels = [
            label
            for label in hostname.lower().rstrip(".").split(".")
            if label
        ]

        suffix_len = (
            2
            if (
                len(labels) >= 3
                and ".".join(labels[-2:]) in COMMON_TWO_PART_SUFFIXES
            )
            else 1
        )

        self.top_domain_under_public_suffix = (
            ".".join(labels[-(suffix_len + 1):])
            if len(labels) > suffix_len
            else hostname
        )


class _FallbackTldExtract:
    def __call__(self, hostname: str) -> _FallbackExtracted:
        return _FallbackExtracted(hostname)


EXTRACTOR = (
    tldextract.TLDExtract(
        suffix_list_urls=None,
        cache_dir=None,
    )
    if tldextract is not None
    and hasattr(tldextract, "TLDExtract")
    else _FallbackTldExtract()
)


def registered_domain_for(hostname: str) -> str:
    """Return the registered domain using the same logic everywhere."""

    normalized = str(hostname or "").lower().rstrip(".")

    if not normalized:
        return ""

    extracted = EXTRACTOR(normalized)

    return (
        extracted.top_domain_under_public_suffix
        .lower()
        .rstrip(".")
    )