# Legitimate Paths Manual Verification Guide

`legitimate_paths_template.csv` is a starter worksheet for manually verified legitimate hard-negative URLs. It is not training data until a human checks each URL and copies approved rows into `legitimate_paths.csv`.

## Verification Rules

- Verify that the URL belongs to the official organization and official registered domain.
- Prefer URLs linked from the organization's known homepage, official documentation, official help center, or account portal.
- Check the hostname carefully. For example, `accounts.google.com` belongs under `google.com`; `google.example-login.com` does not.
- Confirm the page is reachable only if it is clearly official. Never open suspicious URLs, lookalike domains, unknown shortened links, or URLs copied from phishing feeds.
- Do not use search-result snippets, ads, emails, messages, or third-party blogs as proof of ownership.
- Do not invent paths. If a path was not observed on an official site or official documentation, leave it out.

## Copying Into `legitimate_paths.csv`

Only copy rows into `legitimate_paths.csv` after manual verification. Keep the columns:

```text
url,source
```

The `source` value must identify where the URL came from, such as:

```text
official_homepage_link:google.com
official_help_center:google.com
official_account_portal:microsoft.com
manual_verified_official_site:irs.gov
```

Do not copy rows whose `verification_status` is still `needs_manual_check`.

## Verification Status Values

Use these values while reviewing the template:

- `needs_manual_check`: Default for all generated candidates.
- `verified_official`: A human confirmed the URL is on the official domain and appropriate for legitimate training data.
- `rejected`: The URL is not suitable, unclear, redirected unexpectedly, obsolete, or cannot be safely verified.

## Acceptable Entries

Acceptable entries are official, human-verified URLs such as:

```text
https://accounts.google.com/,official_account_portal:google.com
https://support.google.com/,official_help_center:google.com
https://www.irs.gov/payments,official_government_site:irs.gov
```

## Unacceptable Entries

Do not use entries like:

```text
https://google-login.example.com/,looks like Google but is not google.com
https://paypal.com.security-check.example.net/,lookalike domain
https://example.com/login,guessed path
https://bit.ly/some-link,shortened URL with unknown destination
```

## Why Invented URLs Must Not Be Used

Invented legitimate URLs create artificial patterns that a model can memorize. For example, if all legitimate examples are clean homepages or guessed `/login` paths while phishing examples contain real paths and query strings, the model may learn URL-shape shortcuts instead of phishing risk. This template exists to add real, manually checked legitimate hard negatives without contaminating the dataset.
