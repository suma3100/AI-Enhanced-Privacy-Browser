from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


PROJECT_ROOT = Path(__file__).resolve().parents[2]

RUNTIME_DIR = (
    PROJECT_ROOT
    / "ml"
    / "runtime"
)

sys.path.insert(
    0,
    str(RUNTIME_DIR),
)


from phishing_fusion_detector_v1 import (  # noqa: E402
    PhishingFusionDetectorV1,
)

import secondary_phishing_verifier as stage2  # noqa: E402


class PhishingStage1GateV1:
    """
    SecureSphere production Stage-1 phishing gate.

    Flow:

        local phishing-feed pre-check
                    ÃƒÂ¢Ã¢â‚¬Â Ã¢â‚¬Å“
             exact match?
              /        \
            yes         no
             ÃƒÂ¢Ã¢â‚¬Â Ã¢â‚¬Å“           ÃƒÂ¢Ã¢â‚¬Â Ã¢â‚¬Å“
           BLOCK     Fusion V1
                     RF + BiLSTM
                         ÃƒÂ¢Ã¢â‚¬Â Ã¢â‚¬Å“
                allow/stage2/block

    This class performs NO network requests.

    The secondary verifier remains responsible for
    privacy-aware live Stage-2 verification.
    """

    def __init__(self) -> None:
        self.fusion_detector = (
            PhishingFusionDetectorV1()
        )

        self.feed_index = (
            stage2.normalize_feed_index(
                stage2.load_feed_sets()
            )
        )

    def _feed_precheck(
        self,
        url: str,
    ) -> dict[str, Any]:

        normalized_url, error = (
            stage2.validate_request_target(
                url
            )
        )

        if error:
            return {
                "valid": False,
                "normalizedUrl": None,
                "feedMatch": False,
                "exactUrlMatch": False,
                "exactHostnameMatch": False,
                "signals": [],
                "error": error,
            }

        hostname = (
            urlsplit(
                normalized_url or ""
            ).hostname
            or ""
        )

        state = stage2.ScanState()

        stage2.apply_feed_match(
            state,
            normalized_url,
            hostname,
            self.feed_index,
        )

        return {
            "valid": True,

            "normalizedUrl":
                normalized_url,

            "feedMatch":
                bool(state.feed_match),

            "exactUrlMatch":
                bool(
                    state.exact_url_match
                ),

            "exactHostnameMatch":
                bool(
                    state.exact_hostname_match
                ),

            "signals": [
                signal.__dict__
                for signal
                in state.signals
            ],

            "error":
                None,
        }

    def detect(
        self,
        url: str,
    ) -> dict[str, Any]:

        cleaned_url = str(
            url or ""
        ).strip()

        if not cleaned_url:
            return {
                "valid": False,
                "version": "stage1-gate-v1",
                "modelDisplayName":
                    "Random Forest V2 + BiLSTM V1",
                "fusionAction": "stage2",
                "requiresStage2": True,
                "feedMatch": False,
                "exactUrlMatch": False,
                "exactHostnameMatch": False,
                "feedPrecheck": None,
                "fusion": None,
                "policyReason":
                    "URL must not be empty.",
                "error":
                    "URL must not be empty.",
            }

        # -------------------------------------------------
        # LOCAL FEED PRE-CHECK
        # -------------------------------------------------

        feed_result = (
            self._feed_precheck(
                cleaned_url
            )
        )

        if not feed_result["valid"]:
            return {
                "valid": False,

                "version":
                    "stage1-gate-v1",

                "modelDisplayName":
                    "Random Forest V2 + BiLSTM V1",

                # Invalid input must never become
                # a direct Stage-1 allow.
                "fusionAction":
                    "stage2",

                "requiresStage2":
                    True,

                "feedMatch":
                    False,

                "exactUrlMatch":
                    False,

                "exactHostnameMatch":
                    False,

                "feedPrecheck":
                    feed_result,

                "fusion":
                    None,

                "policyReason":
                    (
                        "The URL could not be safely "
                        "validated before Stage-1 analysis."
                    ),

                "error":
                    feed_result["error"],
            }

        # -------------------------------------------------
        # RF + BiLSTM FUSION
        # -------------------------------------------------
        #
        # Run the models even for a known phishing-feed
        # match so the warning page can display the actual
        # calculated Stage-1 risk score.
        #
        # A confirmed local-feed match remains authoritative
        # and always forces a direct BLOCK regardless of the
        # model probabilities.
        # -------------------------------------------------

        fusion_result = (
            self.fusion_detector.detect(
                cleaned_url
            )
        )

        # -------------------------------------------------
        # KNOWN PHISHING FEED MATCH
        # -------------------------------------------------

        if (
            feed_result[
                "exactUrlMatch"
            ]
            or
            feed_result[
                "exactHostnameMatch"
            ]
        ):
            return {
                **fusion_result,

                "valid":
                    True,

                "stage1GateVersion":
                    "stage1-gate-v1",

                "modelDisplayName":
                    "Local Feed + RF V2 + BiLSTM V1",

                # Feed match has highest priority.
                # Model results are explanatory only here.
                "fusionAction":
                    "block",

                "requiresStage2":
                    False,

                "feedMatch":
                    True,

                "exactUrlMatch":
                    feed_result[
                        "exactUrlMatch"
                    ],

                "exactHostnameMatch":
                    feed_result[
                        "exactHostnameMatch"
                    ],

                "feedPrecheck":
                    feed_result,

                # Preserve the complete RF + BiLSTM result
                # so the Electron warning UI can display
                # the calculated Stage-1 score.
                "fusion":
                    fusion_result,

                "policyReason":
                    (
                        "The URL or hostname exactly "
                        "matches the local phishing feed. "
                        "RF and BiLSTM analysis was also "
                        "performed for risk reporting."
                    ),

                # A model-analysis problem must never weaken
                # an authoritative feed-based block.
                "modelAnalysisError":
                    fusion_result.get(
                        "error"
                    ),

                "error":
                    None,
            }
        # -------------------------------------------------
        # DUCKDUCKGO SEARCH PAGE -> ALLOW
        # -------------------------------------------------
        #
        # Plain omnibox searches are normalized to an HTTPS
        # DuckDuckGo search page. URL-only ML models may rate
        # the search query parameters as suspicious even
        # though this is only the trusted search-engine page.
        #
        # Authoritative local phishing-feed matches have
        # already returned above. This rule does not apply to
        # DuckDuckGo redirect URLs containing "uddg", so actual
        # search-result destinations continue through normal
        # phishing detection.
        # -------------------------------------------------

        parsed_search_url = urlsplit(cleaned_url)

        search_query_parts = (
            parsed_search_url.query.split("&")
            if parsed_search_url.query
            else []
        )

        has_search_query = any(
            part.lower().startswith("q=")
            and bool(part[2:].strip())
            for part in search_query_parts
        )

        has_duckduckgo_redirect = any(
            part.lower().startswith("uddg=")
            for part in search_query_parts
        )

        is_duckduckgo_search_page = (
            parsed_search_url.scheme.lower() == "https"
            and
            (parsed_search_url.hostname or "").lower()
            in ("duckduckgo.com", "www.duckduckgo.com")
            and
            parsed_search_url.path == "/"
            and
            has_search_query
            and
            not has_duckduckgo_redirect
        )

        if is_duckduckgo_search_page:
            return {
                **fusion_result,

                "stage1GateVersion":
                    "stage1-gate-v1",

                "fusionAction":
                    "allow",

                "requiresStage2":
                    False,

                "feedMatch":
                    False,

                "exactUrlMatch":
                    False,

                "exactHostnameMatch":
                    False,

                "feedPrecheck":
                    feed_result,

                "fusion":
                    fusion_result,

                "policyReason":
                    (
                        "The URL is a direct HTTPS DuckDuckGo "
                        "search page with a non-empty search "
                        "query. No exact local phishing-feed "
                        "match was found, so the trusted search "
                        "page was allowed."
                    ),
            }

        # -------------------------------------------------
        # GOOGLE DRIVE VIEWER -> ALLOW
        # -------------------------------------------------
        #
        # Google Drive's canonical file-viewer page works in
        # Chromium but can return HTTP 400 to non-browser
        # verification clients. If the local phishing feed
        # did not match, allow only the exact HTTPS
        # drive.google.com/file/d/<id>/view URL shape.
        #
        # The RF + BiLSTM result remains attached for
        # diagnostics, but it does not override this narrow
        # trusted-viewer compatibility rule.
        # -------------------------------------------------

        parsed_viewer_url = urlsplit(cleaned_url)

        viewer_segments = [
            segment
            for segment
            in parsed_viewer_url.path.split("/")
            if segment
        ]

        is_google_drive_viewer = (
            parsed_viewer_url.scheme.lower() == "https"
            and
            (parsed_viewer_url.hostname or "").lower()
            == "drive.google.com"
            and
            len(viewer_segments) == 4
            and
            viewer_segments[0] == "file"
            and
            viewer_segments[1] == "d"
            and
            viewer_segments[3] == "view"
            and
            1 <= len(viewer_segments[2]) <= 200
            and
            all(
                character.isalnum()
                or character in "-_"
                for character in viewer_segments[2]
            )
        )

        if is_google_drive_viewer:
            return {
                **fusion_result,

                "stage1GateVersion":
                    "stage1-gate-v1",

                "fusionAction":
                    "allow",

                "requiresStage2":
                    False,

                "feedMatch":
                    False,

                "exactUrlMatch":
                    False,

                "exactHostnameMatch":
                    False,

                "feedPrecheck":
                    feed_result,

                "fusion":
                    fusion_result,

                "policyReason":
                    (
                        "The URL is a canonical HTTPS "
                        "Google Drive file-viewer URL. "
                        "No exact local phishing-feed match "
                        "was found, so the trusted viewer "
                        "page was allowed."
                    ),
            }

        # -------------------------------------------------
        # GOOGLE CONTENT DOWNLOAD -> STAGE 2
        # -------------------------------------------------
        #
        # Long signed Google download URLs can look highly
        # suspicious to URL-only ML models. Do not directly
        # allow them. When this exact HTTPS download endpoint
        # is model-blocked, defer the decision to the existing
        # privacy-aware Stage-2 verifier.
        #
        # Known phishing-feed matches have already returned
        # above and therefore can never reach this exception.
        # -------------------------------------------------

        parsed_download_url = urlsplit(cleaned_url)

        is_google_content_download = (
            parsed_download_url.scheme.lower() == "https"
            and
            (parsed_download_url.hostname or "").lower()
            == "drive.usercontent.google.com"
            and
            parsed_download_url.path == "/uc"
            and
            "export=download"
            in parsed_download_url.query.lower().split("&")
        )

        if (
            fusion_result.get("fusionAction") == "block"
            and
            is_google_content_download
        ):
            return {
                **fusion_result,

                "stage1GateVersion":
                    "stage1-gate-v1",

                "fusionAction":
                    "stage2",

                "requiresStage2":
                    True,

                "feedMatch":
                    False,

                "exactUrlMatch":
                    False,

                "exactHostnameMatch":
                    False,

                "feedPrecheck":
                    feed_result,

                "fusion":
                    fusion_result,

                "policyReason":
                    (
                        "The URL matches the HTTPS Google "
                        "content-download endpoint. The "
                        "Stage-1 model block was deferred "
                        "to privacy-aware Stage-2 "
                        "verification. The response must "
                        "still be verified before it is "
                        "allowed."
                    ),
            }

        return {
            **fusion_result,

            # Production wrapper version.
            "stage1GateVersion":
                "stage1-gate-v1",

            "feedMatch":
                False,

            "exactUrlMatch":
                False,

            "exactHostnameMatch":
                False,

            "feedPrecheck":
                feed_result,

            # Keep the original Fusion V1 result available
            # for diagnostics/research reporting.
            "fusion":
                fusion_result,
        }


def main() -> int:

    if len(sys.argv) != 2:
        print(
            json.dumps(
                {
                    "valid":
                        False,

                    "version":
                        "stage1-gate-v1",

                    "fusionAction":
                        "stage2",

                    "requiresStage2":
                        True,

                    "error":
                        "Expected exactly one URL argument.",
                },
                indent=2,
            )
        )

        return 2

    try:
        detector = (
            PhishingStage1GateV1()
        )

        result = detector.detect(
            sys.argv[1]
        )

        print(
            json.dumps(
                result,
                indent=2,
            )
        )

        return 0

    except Exception as exc:
        print(
            json.dumps(
                {
                    "valid":
                        False,

                    "version":
                        "stage1-gate-v1",

                    "fusionAction":
                        "stage2",

                    "requiresStage2":
                        True,

                    "error":
                        (
                            "Stage-1 phishing gate failure: "
                            f"{type(exc).__name__}: "
                            f"{exc}"
                        ),
                },
                indent=2,
            )
        )

        return 1


if __name__ == "__main__":
    raise SystemExit(
        main()
    )
