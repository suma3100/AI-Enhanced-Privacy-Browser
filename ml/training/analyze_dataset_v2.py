"""Analyze V2 phishing dataset quality for shortcuts and bias."""

from __future__ import annotations

import ipaddress
import json
import math
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import pandas as pd


KEYWORDS = [
    "login",
    "signin",
    "account",
    "verify",
    "secure",
    "update",
    "payment",
    "bank",
    "password",
    "authentication",
    "support",
    "confirm",
    "wallet",
]
SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
    "s.id",
    "rb.gy",
    "lnkd.in",
    "bitly.com",
    "tiny.cc",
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


def repo_root() -> Path:
    """Return the repository root from this script path."""

    return Path(__file__).resolve().parents[2]


def read_dataset(path: Path, required_columns: set[str]) -> pd.DataFrame:
    """Read a CSV and validate the required columns are present."""

    if not path.exists():
        raise FileNotFoundError(f"Required input does not exist: {path}")
    frame = pd.read_csv(path, dtype=str, keep_default_na=False)
    missing = required_columns - set(frame.columns)
    if missing:
        raise ValueError(f"{path} is missing columns: {sorted(missing)}")
    return frame


def parse_features(frame: pd.DataFrame) -> pd.DataFrame:
    """Add URL-derived feature columns without mutating the input dataset file."""

    rows: list[dict[str, Any]] = []
    for _, row in frame.iterrows():
        original_url = row["url"]
        normalized_url = row["normalized_url"]
        parsed_original = urlsplit(original_url)
        parsed_normalized = urlsplit(normalized_url)
        hostname = row["hostname"].lower()
        path = parsed_normalized.path or "/"
        query = parsed_normalized.query
        segments = [segment for segment in path.split("/") if segment]
        query_params = parse_qsl(query, keep_blank_values=True)
        subdomains = count_subdomains(hostname, row["registered_domain"])
        explicit_port = has_explicit_non_default_port(parsed_original.netloc, row["scheme"])

        rows.append(
            {
                "url_length": len(original_url),
                "hostname_length": len(hostname),
                "path_length": len(path),
                "query_length": len(query),
                "path_segments": len(segments),
                "query_parameters": len(query_params),
                "subdomains": subdomains,
                "has_non_root_path": path not in {"", "/"},
                "has_query": bool(query),
                "has_fragment_original": bool(parsed_original.fragment),
                "is_homepage_only": path in {"", "/"} and not query,
                "is_ip_hostname": is_ip_hostname(hostname),
                "has_explicit_non_default_port": explicit_port,
                "is_punycode_hostname": is_punycode(hostname),
                "is_url_shortener_domain": row["registered_domain"].lower()
                in SHORTENER_DOMAINS,
                "tld": tld_for(row["registered_domain"]),
                **keyword_flags(original_url),
            }
        )

    return pd.concat([frame.reset_index(drop=True), pd.DataFrame(rows)], axis=1)


def count_subdomains(hostname: str, registered_domain: str) -> int:
    """Count labels before the registered domain."""

    suffix = registered_domain.lower()
    if hostname == suffix:
        return 0
    if hostname.endswith(f".{suffix}"):
        prefix = hostname[: -(len(suffix) + 1)]
        return len([part for part in prefix.split(".") if part])
    return max(0, len(hostname.split(".")) - len(suffix.split(".")))


def is_ip_hostname(hostname: str) -> bool:
    """Return whether the hostname is an IPv4 or IPv6 address."""

    try:
        ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        return False
    return True


def has_explicit_non_default_port(netloc: str, scheme: str) -> bool:
    """Detect explicit ports excluding HTTP 80 and HTTPS 443."""

    if not netloc:
        return False
    if netloc.startswith("["):
        match = re.search(r"\]:(\d+)$", netloc)
    else:
        match = re.search(r":(\d+)$", netloc)
    if not match:
        return False
    port = int(match.group(1))
    return not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443))


def is_punycode(hostname: str) -> bool:
    """Return whether any hostname label is punycode."""

    return any(label.startswith("xn--") for label in hostname.lower().split("."))


def tld_for(registered_domain: str) -> str:
    """Return a simple TLD from the registered domain."""

    parts = registered_domain.lower().split(".")
    return parts[-1] if parts else ""


def keyword_flags(url: str) -> dict[str, bool]:
    """Return keyword-presence flags for suspicious terms."""

    lowered = url.lower()
    return {f"keyword_{term}": term in lowered for term in KEYWORDS}


def pct(part: int | float, total: int | float) -> float:
    """Return a rounded percentage."""

    if not total:
        return 0.0
    return round((float(part) / float(total)) * 100, 4)


def numeric_stats(series: pd.Series) -> dict[str, float]:
    """Return average and median for a numeric series."""

    return {
        "average": round(float(series.mean()), 4) if len(series) else 0.0,
        "median": round(float(series.median()), 4) if len(series) else 0.0,
    }


def url_length_percentiles(series: pd.Series) -> dict[str, float]:
    """Return requested URL-length percentiles."""

    percentiles = [0.25, 0.50, 0.75, 0.90, 0.95, 0.99]
    values = series.quantile(percentiles) if len(series) else pd.Series(dtype=float)
    return {f"p{int(percentile * 100)}": round(float(values.loc[percentile]), 4) for percentile in percentiles}


def group_metrics(group: pd.DataFrame) -> dict[str, Any]:
    """Calculate all requested metrics for one class or source group."""

    total = len(group)
    http_count = int((group["scheme"] == "http").sum())
    https_count = int((group["scheme"] == "https").sum())
    non_root_paths = int(group["has_non_root_path"].sum())
    query_strings = int(group["has_query"].sum())
    fragments = int(group["has_fragment_original"].sum())
    keyword_counts = {
        term: int(group[f"keyword_{term}"].sum())
        for term in KEYWORDS
    }
    any_keyword_count = int(group[[f"keyword_{term}" for term in KEYWORDS]].any(axis=1).sum())
    metrics = {
        "url_count": total,
        "http": {"count": http_count, "percent": pct(http_count, total)},
        "https": {"count": https_count, "percent": pct(https_count, total)},
        "urls_with_non_root_paths": {
            "count": non_root_paths,
            "percent": pct(non_root_paths, total),
        },
        "urls_with_query_strings": {
            "count": query_strings,
            "percent": pct(query_strings, total),
        },
        "urls_containing_fragments_in_original_url": {
            "count": fragments,
            "percent": pct(fragments, total),
        },
        "averages_and_medians": {
            "full_url_length": numeric_stats(group["url_length"]),
            "hostname_length": numeric_stats(group["hostname_length"]),
            "path_length": numeric_stats(group["path_length"]),
            "query_length": numeric_stats(group["query_length"]),
            "path_segments": numeric_stats(group["path_segments"]),
            "query_parameters": numeric_stats(group["query_parameters"]),
            "subdomains": numeric_stats(group["subdomains"]),
        },
        "url_length_percentiles": url_length_percentiles(group["url_length"]),
        "keyword_counts": keyword_counts,
        "keyword_percentages": {
            term: pct(count, total) for term, count in keyword_counts.items()
        },
        "any_suspicious_keyword": {
            "count": any_keyword_count,
            "percent": pct(any_keyword_count, total),
        },
        "ip_address_hostnames": {
            "count": int(group["is_ip_hostname"].sum()),
            "percent": pct(int(group["is_ip_hostname"].sum()), total),
        },
        "explicit_non_default_ports": {
            "count": int(group["has_explicit_non_default_port"].sum()),
            "percent": pct(int(group["has_explicit_non_default_port"].sum()), total),
        },
        "punycode_hostnames": {
            "count": int(group["is_punycode_hostname"].sum()),
            "percent": pct(int(group["is_punycode_hostname"].sum()), total),
        },
        "url_shortener_domains": {
            "count": int(group["is_url_shortener_domain"].sum()),
            "percent": pct(int(group["is_url_shortener_domain"].sum()), total),
        },
    }
    return metrics


def top_counts(frame: pd.DataFrame, column: str, n: int) -> list[dict[str, Any]]:
    """Return top value counts as records."""

    counts = frame[column].value_counts().head(n)
    return [
        {column: str(value), "count": int(count)}
        for value, count in counts.items()
    ]


def build_report(frame: pd.DataFrame, conflicts: pd.DataFrame, splits: dict[str, pd.DataFrame]) -> dict[str, Any]:
    """Build the full bias report object."""

    class_metrics = {
        class_name: group_metrics(group)
        for class_name, group in frame.groupby("class_name")
    }
    source_metrics = {
        source: group_metrics(group)
        for source, group in frame.groupby("source")
    }
    report = {
        "dataset_rows": int(len(frame)),
        "class_metrics": class_metrics,
        "source_metrics": source_metrics,
        "top_30_tlds_per_class": {
            class_name: top_counts(group, "tld", 30)
            for class_name, group in frame.groupby("class_name")
        },
        "top_30_registered_domains_per_source": {
            source: top_counts(group, "registered_domain", 30)
            for source, group in frame.groupby("source")
        },
        "homepage_only": homepage_only_summary(frame),
        "splits": split_summary(splits),
        "removed_conflicts": conflict_summary(conflicts),
    }
    report["shortcut_flags"] = shortcut_flags(frame, class_metrics, source_metrics)
    return report


def homepage_only_summary(frame: pd.DataFrame) -> dict[str, dict[str, float | int]]:
    """Summarize homepage-only rates for phishing and legitimate records."""

    results: dict[str, dict[str, float | int]] = {}
    for class_name, group in frame.groupby("class_name"):
        count = int(group["is_homepage_only"].sum())
        results[class_name] = {
            "count": count,
            "percent": pct(count, len(group)),
        }
    return results


def split_summary(splits: dict[str, pd.DataFrame]) -> dict[str, Any]:
    """Summarize split sizes and label distributions."""

    return {
        split_name: {
            "rows": int(len(split_frame)),
            "class_distribution": {
                str(key): int(value)
                for key, value in split_frame["class_name"].value_counts().items()
            },
            "source_distribution": {
                str(key): int(value)
                for key, value in split_frame["source"].value_counts().items()
            },
        }
        for split_name, split_frame in splits.items()
    }


def conflict_summary(conflicts: pd.DataFrame) -> dict[str, Any]:
    """Summarize removed conflict records."""

    if conflicts.empty:
        return {
            "total_removed_conflict_records": 0,
            "top_50_conflicting_registered_domains": [],
            "counts_by_source_and_label": [],
            "counts_by_conflict_type": {},
        }

    source_label = (
        conflicts.groupby(["source", "label", "class_name"])
        .size()
        .reset_index(name="count")
        .sort_values("count", ascending=False)
    )
    return {
        "total_removed_conflict_records": int(len(conflicts)),
        "top_50_conflicting_registered_domains": top_counts(
            conflicts, "registered_domain", 50
        ),
        "counts_by_source_and_label": source_label.to_dict(orient="records"),
        "counts_by_conflict_type": {
            str(key): int(value)
            for key, value in conflicts["conflict_type"].value_counts().items()
        },
    }


def shortcut_flags(
    frame: pd.DataFrame,
    class_metrics: dict[str, dict[str, Any]],
    source_metrics: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Flag potential label shortcuts and source-specific patterns."""

    flags: list[dict[str, Any]] = []
    phishing = class_metrics.get("phishing", {})
    legitimate = class_metrics.get("legitimate", {})
    if not phishing or not legitimate:
        return flags

    add_gap_flag(
        flags,
        "scheme_imbalance",
        phishing["http"]["percent"],
        legitimate["http"]["percent"],
        "HTTP usage differs between classes.",
        threshold=10.0,
    )
    add_gap_flag(
        flags,
        "homepage_vs_path_imbalance",
        100 - phishing["urls_with_non_root_paths"]["percent"],
        100 - legitimate["urls_with_non_root_paths"]["percent"],
        "Homepage-only rate differs between classes.",
        threshold=20.0,
    )
    add_gap_flag(
        flags,
        "query_string_imbalance",
        phishing["urls_with_query_strings"]["percent"],
        legitimate["urls_with_query_strings"]["percent"],
        "Query-string rate differs between classes.",
        threshold=15.0,
    )
    add_gap_flag(
        flags,
        "url_length_imbalance",
        phishing["averages_and_medians"]["full_url_length"]["average"],
        legitimate["averages_and_medians"]["full_url_length"]["average"],
        "Average URL length differs between classes.",
        threshold=20.0,
        unit="characters",
    )

    phishing_keyword_rate = any_keyword_rate(frame[frame["class_name"] == "phishing"])
    legitimate_keyword_rate = any_keyword_rate(frame[frame["class_name"] == "legitimate"])
    add_gap_flag(
        flags,
        "suspicious_keyword_imbalance",
        phishing_keyword_rate,
        legitimate_keyword_rate,
        "Suspicious keyword rate differs between classes.",
        threshold=10.0,
    )

    source_rows = [
        {
            "source": source,
            "rows": metrics["url_count"],
            "http_percent": metrics["http"]["percent"],
            "query_percent": metrics["urls_with_query_strings"]["percent"],
            "homepage_only_percent": 100
            - metrics["urls_with_non_root_paths"]["percent"],
            "average_url_length": metrics["averages_and_medians"]["full_url_length"][
                "average"
            ],
        }
        for source, metrics in source_metrics.items()
    ]
    flags.append(
        {
            "type": "source_specific_patterns",
            "severity": "review",
            "details": source_rows,
        }
    )
    return flags


def add_gap_flag(
    flags: list[dict[str, Any]],
    flag_type: str,
    phishing_value: float,
    legitimate_value: float,
    description: str,
    threshold: float,
    unit: str = "percentage_points",
) -> None:
    """Append a flag if class metric gap exceeds the threshold."""

    gap = round(abs(phishing_value - legitimate_value), 4)
    flags.append(
        {
            "type": flag_type,
            "severity": "high" if gap >= threshold else "low",
            "description": description,
            "phishing_value": round(float(phishing_value), 4),
            "legitimate_value": round(float(legitimate_value), 4),
            "absolute_gap": gap,
            "unit": unit,
            "threshold": threshold,
        }
    )


def any_keyword_rate(frame: pd.DataFrame) -> float:
    """Return percentage of rows containing any suspicious keyword."""

    if frame.empty:
        return 0.0
    keyword_columns = [f"keyword_{term}" for term in KEYWORDS]
    count = int(frame[keyword_columns].any(axis=1).sum())
    return pct(count, len(frame))


def flatten_bias_rows(report: dict[str, Any]) -> pd.DataFrame:
    """Create a readable tabular summary of class and source metrics."""

    rows: list[dict[str, Any]] = []
    for scope, groups in (
        ("class", report["class_metrics"]),
        ("source", report["source_metrics"]),
    ):
        for name, metrics in groups.items():
            rows.append(
                {
                    "scope": scope,
                    "name": name,
                    "url_count": metrics["url_count"],
                    "http_count": metrics["http"]["count"],
                    "http_percent": metrics["http"]["percent"],
                    "https_count": metrics["https"]["count"],
                    "https_percent": metrics["https"]["percent"],
                    "non_root_path_count": metrics["urls_with_non_root_paths"][
                        "count"
                    ],
                    "non_root_path_percent": metrics["urls_with_non_root_paths"][
                        "percent"
                    ],
                    "query_string_count": metrics["urls_with_query_strings"]["count"],
                    "query_string_percent": metrics["urls_with_query_strings"][
                        "percent"
                    ],
                    "fragment_original_count": metrics[
                        "urls_containing_fragments_in_original_url"
                    ]["count"],
                    "avg_url_length": metrics["averages_and_medians"][
                        "full_url_length"
                    ]["average"],
                    "median_url_length": metrics["averages_and_medians"][
                        "full_url_length"
                    ]["median"],
                    "p95_url_length": metrics["url_length_percentiles"]["p95"],
                    "ip_hostname_count": metrics["ip_address_hostnames"]["count"],
                    "explicit_port_count": metrics["explicit_non_default_ports"][
                        "count"
                    ],
                    "punycode_hostname_count": metrics["punycode_hostnames"]["count"],
                    "url_shortener_count": metrics["url_shortener_domains"]["count"],
                    "any_keyword_count": metrics["any_suspicious_keyword"]["count"],
                    "any_keyword_percent": metrics["any_suspicious_keyword"][
                        "percent"
                    ],
                    **{
                        f"keyword_{term}_count": metrics["keyword_counts"][term]
                        for term in KEYWORDS
                    },
                }
            )
    return pd.DataFrame(rows)


def write_outputs(root: Path, report: dict[str, Any], conflicts: pd.DataFrame) -> None:
    """Write JSON, CSV, conflict-domain, and conflict-sample reports."""

    audit_dir = root / "ml" / "data" / "audit"
    audit_dir.mkdir(parents=True, exist_ok=True)
    (audit_dir / "dataset_v2_bias_report.json").write_text(
        json.dumps(sanitize_for_json(report), indent=2, sort_keys=True),
        encoding="utf-8",
    )
    flatten_bias_rows(report).to_csv(
        audit_dir / "dataset_v2_bias_report.csv", index=False
    )
    pd.DataFrame(
        report["removed_conflicts"]["top_50_conflicting_registered_domains"]
    ).to_csv(audit_dir / "top_conflicting_domains.csv", index=False)
    conflicts.head(200).to_csv(audit_dir / "conflict_samples.csv", index=False)


def sanitize_for_json(value: Any) -> Any:
    """Convert numpy/pandas values to JSON-safe native Python values."""

    if isinstance(value, dict):
        return {str(key): sanitize_for_json(item) for key, item in value.items()}
    if isinstance(value, list):
        return [sanitize_for_json(item) for item in value]
    if isinstance(value, (pd.Timestamp,)):
        return str(value)
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        return None
    if hasattr(value, "item"):
        return value.item()
    return value


def print_summary(report: dict[str, Any]) -> None:
    """Print a readable terminal summary."""

    print("\nDataset V2 Bias and Shortcut Analysis")
    print("=" * 45)
    print(f"Dataset rows: {report['dataset_rows']}")
    print("\nClass metrics:")
    for class_name, metrics in report["class_metrics"].items():
        print_group_summary(class_name, metrics)

    print("\nSource metrics:")
    for source, metrics in report["source_metrics"].items():
        print_group_summary(source, metrics)

    print("\nHomepage-only:")
    for class_name, values in report["homepage_only"].items():
        print(f"  {class_name}: {values['count']} ({values['percent']}%)")

    print("\nRemoved conflicts:")
    conflicts = report["removed_conflicts"]
    print(f"  Total records: {conflicts['total_removed_conflict_records']}")
    print(f"  Counts by conflict type: {conflicts['counts_by_conflict_type']}")
    print("  Counts by source and label:")
    for row in conflicts["counts_by_source_and_label"]:
        print(
            f"    {row['source']} label={row['label']} "
            f"{row['class_name']}: {row['count']}"
        )
    print("  Top 10 conflicting domains:")
    for row in conflicts["top_50_conflicting_registered_domains"][:10]:
        print(f"    {row['registered_domain']}: {row['count']}")

    print("\nPotential label shortcuts:")
    for flag in report["shortcut_flags"]:
        if flag["type"] == "source_specific_patterns":
            print("  source_specific_patterns: review source-level metric differences")
            for row in flag["details"]:
                print(
                    "    "
                    f"{row['source']}: rows={row['rows']}, "
                    f"http={row['http_percent']}%, "
                    f"query={row['query_percent']}%, "
                    f"homepage_only={row['homepage_only_percent']}%, "
                    f"avg_url_length={row['average_url_length']}"
                )
            continue
        print(
            f"  {flag['type']}: {flag['severity']} "
            f"(phishing={flag['phishing_value']}, "
            f"legitimate={flag['legitimate_value']}, "
            f"gap={flag['absolute_gap']} {flag['unit']})"
        )


def print_group_summary(name: str, metrics: dict[str, Any]) -> None:
    """Print compact metrics for one class or source."""

    avg = metrics["averages_and_medians"]
    print(
        f"  {name}: rows={metrics['url_count']}, "
        f"http={metrics['http']['count']} ({metrics['http']['percent']}%), "
        f"https={metrics['https']['count']} ({metrics['https']['percent']}%), "
        f"non_root={metrics['urls_with_non_root_paths']['count']} "
        f"({metrics['urls_with_non_root_paths']['percent']}%), "
        f"query={metrics['urls_with_query_strings']['count']} "
        f"({metrics['urls_with_query_strings']['percent']}%), "
        f"fragments={metrics['urls_containing_fragments_in_original_url']['count']}, "
        f"avg_url_len={avg['full_url_length']['average']}, "
        f"median_url_len={avg['full_url_length']['median']}, "
        f"p95_url_len={metrics['url_length_percentiles']['p95']}"
    )
    print(
        f"    ip_hosts={metrics['ip_address_hostnames']['count']}, "
        f"ports={metrics['explicit_non_default_ports']['count']}, "
        f"punycode={metrics['punycode_hostnames']['count']}, "
        f"shorteners={metrics['url_shortener_domains']['count']}"
    )


def main() -> None:
    """Run the dataset-quality analysis."""

    root = repo_root()
    processed = read_dataset(
        root / "ml" / "data" / "processed" / "phishing_dataset_v2.csv",
        set(OUTPUT_COLUMNS),
    )
    conflicts = read_dataset(
        root / "ml" / "data" / "audit" / "removed_conflicts.csv",
        set(OUTPUT_COLUMNS + ["conflict_type"]),
    )
    splits = {
        "train": read_dataset(root / "ml" / "data" / "splits" / "train.csv", set(OUTPUT_COLUMNS)),
        "validation": read_dataset(
            root / "ml" / "data" / "splits" / "validation.csv", set(OUTPUT_COLUMNS)
        ),
        "test": read_dataset(root / "ml" / "data" / "splits" / "test.csv", set(OUTPUT_COLUMNS)),
    }

    featured = parse_features(processed)
    report = build_report(featured, conflicts, splits)
    write_outputs(root, report, conflicts)
    print_summary(report)


if __name__ == "__main__":
    main()
