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
                    ↓
             exact match?
              /        \
            yes         no
             ↓           ↓
           BLOCK     Fusion V1
                     RF + BiLSTM
                         ↓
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