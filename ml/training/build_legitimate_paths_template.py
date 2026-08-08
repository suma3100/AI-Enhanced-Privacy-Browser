"""Build a manual-verification template for legitimate hard-negative URLs."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path


OUTPUT_COLUMNS = [
    "url",
    "source",
    "category",
    "registered_domain",
    "verification_status",
    "notes",
]
VERIFICATION_STATUS = "needs_manual_check"


@dataclass(frozen=True)
class StarterUrl:
    """A conservative official URL candidate for manual verification."""

    url: str
    source: str
    category: str
    registered_domain: str
    notes: str


STARTER_URLS = [
    StarterUrl(
        url="https://accounts.google.com/",
        source="conservative_starter_list:official_google_accounts_domain",
        category="login",
        registered_domain="google.com",
        notes="Official Google Accounts login domain; manually verify before use.",
    ),
    StarterUrl(
        url="https://accounts.google.com/signin/recovery",
        source="conservative_starter_list:official_google_accounts_domain",
        category="password_reset",
        registered_domain="google.com",
        notes="Official Google account recovery path; manually verify before use.",
    ),
    StarterUrl(
        url="https://login.microsoftonline.com/",
        source="conservative_starter_list:official_microsoft_login_domain",
        category="authentication",
        registered_domain="microsoftonline.com",
        notes="Official Microsoft identity platform domain; manually verify before use.",
    ),
    StarterUrl(
        url="https://account.microsoft.com/",
        source="conservative_starter_list:official_microsoft_account_domain",
        category="account",
        registered_domain="microsoft.com",
        notes="Official Microsoft account domain; manually verify before use.",
    ),
    StarterUrl(
        url="https://appleid.apple.com/",
        source="conservative_starter_list:official_apple_id_domain",
        category="account",
        registered_domain="apple.com",
        notes="Official Apple ID domain; manually verify before use.",
    ),
    StarterUrl(
        url="https://www.amazon.com/ap/signin",
        source="conservative_starter_list:official_amazon_signin_path",
        category="shopping",
        registered_domain="amazon.com",
        notes="Official Amazon sign-in path; manually verify regional behavior before use.",
    ),
    StarterUrl(
        url="https://www.paypal.com/signin",
        source="conservative_starter_list:official_paypal_signin_path",
        category="payment",
        registered_domain="paypal.com",
        notes="Official PayPal sign-in path; manually verify locale redirects before use.",
    ),
    StarterUrl(
        url="https://secure.bankofamerica.com/login/sign-in/signOnV2Screen.go",
        source="conservative_starter_list:official_bankofamerica_login_path",
        category="banking",
        registered_domain="bankofamerica.com",
        notes="Official Bank of America login path; manually verify before use.",
    ),
    StarterUrl(
        url="https://www.irs.gov/payments",
        source="conservative_starter_list:official_irs_payments_path",
        category="government",
        registered_domain="irs.gov",
        notes="Official IRS payments path; manually verify before use.",
    ),
    StarterUrl(
        url="https://login.gov/",
        source="conservative_starter_list:official_login_gov_domain",
        category="government",
        registered_domain="login.gov",
        notes="Official US government sign-in service domain; manually verify before use.",
    ),
    StarterUrl(
        url="https://www.harvard.edu/",
        source="conservative_starter_list:official_harvard_domain",
        category="education",
        registered_domain="harvard.edu",
        notes="Official Harvard University domain; manually verify before use.",
    ),
    StarterUrl(
        url="https://support.google.com/",
        source="conservative_starter_list:official_google_support_domain",
        category="support",
        registered_domain="google.com",
        notes="Official Google Help domain; manually verify before use.",
    ),
]


def repo_root() -> Path:
    """Return the repository root from this script path."""

    return Path(__file__).resolve().parents[2]


def load_tranco_domains(path: Path) -> set[str]:
    """Load domains from rank/domain or domain-only Tranco CSV formats."""

    domains: set[str] = set()
    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        for row in csv.reader(handle):
            if not row:
                continue
            if len(row) >= 2 and row[0].strip().isdigit():
                domain = row[1].strip().lower().rstrip(".")
            else:
                domain = row[0].strip().lower().rstrip(".")
            if domain:
                domains.add(domain)
    return domains


def build_template_rows(tranco_domains: set[str]) -> list[dict[str, str]]:
    """Return starter rows whose registered domains are present in Tranco."""

    rows: list[dict[str, str]] = []
    seen_urls: set[str] = set()
    missing_domains: set[str] = set()

    for starter in STARTER_URLS:
        if starter.registered_domain not in tranco_domains:
            missing_domains.add(starter.registered_domain)
            continue
        if starter.url in seen_urls:
            raise ValueError(f"Duplicate starter URL configured: {starter.url}")
        seen_urls.add(starter.url)
        rows.append(
            {
                "url": starter.url,
                "source": starter.source,
                "category": starter.category,
                "registered_domain": starter.registered_domain,
                "verification_status": VERIFICATION_STATUS,
                "notes": starter.notes,
            }
        )

    if missing_domains:
        print(
            "Skipped starter URLs because these registered domains were not found "
            f"in Tranco: {', '.join(sorted(missing_domains))}"
        )
    return rows


def write_template(path: Path, rows: list[dict[str, str]]) -> None:
    """Write the legitimate paths template CSV."""

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=OUTPUT_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def category_counts(rows: list[dict[str, str]]) -> dict[str, int]:
    """Count starter rows by category."""

    counts: dict[str, int] = {}
    for row in rows:
        category = row["category"]
        counts[category] = counts.get(category, 0) + 1
    return dict(sorted(counts.items()))


def print_summary(rows: list[dict[str, str]]) -> None:
    """Print generated candidate counts."""

    counts = category_counts(rows)
    print("\nLegitimate paths template generated")
    print("===================================")
    print(f"Candidate URLs added: {len(rows)}")
    print("Category distribution:")
    for category, count in counts.items():
        print(f"  {category}: {count}")


def main() -> None:
    """Create the legitimate hard-negative URL template."""

    root = repo_root()
    tranco_path = root / "ml" / "data" / "raw" / "legitimate" / "tranco_top_sites.csv"
    output_path = (
        root / "ml" / "data" / "raw" / "legitimate" / "legitimate_paths_template.csv"
    )

    tranco_domains = load_tranco_domains(tranco_path)
    rows = build_template_rows(tranco_domains)
    write_template(output_path, rows)
    print_summary(rows)


if __name__ == "__main__":
    main()
