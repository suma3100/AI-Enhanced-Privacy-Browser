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


class PhishingPipelineV1:
    """
    SecureSphere complete phishing pipeline.

    Flow:

        Local malicious-feed pre-check
                    ↓
        RF V2 + ONNX BiLSTM V1
                    ↓
                Fusion V1
                    ↓
          Allow / Stage2 / Block
                    ↓
        Existing secondary verifier
                    ↓
          Allow / Warn / Block

    Stage-2 networking is NOT implemented here.

    secondary_phishing_verifier.py remains responsible
    for Direct / SOCKS5 privacy-aware verification.
    """

    def __init__(self) -> None:
        self.fusion_detector = (
            PhishingFusionDetectorV1()
        )

        # Load the existing local phishing feeds once.
        self.feed_index = (
            stage2.normalize_feed_index(
                stage2.load_feed_sets()
            )
        )

    def _feed_precheck(
        self,
        url: str,
    ) -> dict[str, Any]:
        """
        Perform only the existing local feed matching.

        No network request occurs here.
        """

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

            "error": None,
        }

    @staticmethod
    def _stage2_final_decision(
        stage2_result: dict[str, Any],
    ) -> tuple[str, str]:
        """
        Convert Stage-2 verdict into the final
        SecureSphere Allow/Warn/Block decision.
        """

        # Known malicious feed matches always win.
        if (
            stage2_result.get(
                "feedMatch"
            )
            and (
                stage2_result.get(
                    "exactUrlMatch"
                )
                or
                stage2_result.get(
                    "exactHostnameMatch"
                )
            )
        ):
            return (
                "block",
                (
                    "Secondary verification matched "
                    "the URL or hostname against the "
                    "local phishing feed."
                ),
            )

        verdict = str(
            stage2_result.get(
                "verdict",
                "uncertain",
            )
        ).lower()

        if verdict == "unsafe":
            return (
                "block",
                (
                    "Secondary verification found "
                    "strong phishing evidence."
                ),
            )

        if verdict == "safe":
            return (
                "allow",
                (
                    "Secondary verification found "
                    "no strong phishing evidence."
                ),
            )

        # Includes:
        #
        # uncertain
        # invalid result
        # network failure
        # privacy route unavailable
        #
        # Important:
        # this does NOT fall back to Direct.
        return (
            "warn",
            (
                "Secondary verification could not "
                "establish that the website is safe."
            ),
        )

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
                "version":
                    "phishing-pipeline-v1",
                "finalDecision":
                    "warn",
                "decisionStage":
                    "input-validation",
                "error":
                    "URL must not be empty.",
            }

        # -------------------------------------------------
        # STEP 0:
        # Local malicious-feed check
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
                    "phishing-pipeline-v1",

                "finalDecision":
                    "warn",

                "decisionStage":
                    "input-validation",

                "policyReason":
                    (
                        "The URL could not be safely "
                        "validated before phishing "
                        "analysis."
                    ),

                "feedPrecheck":
                    feed_result,

                "stage1":
                    None,

                "stage2":
                    None,

                "error":
                    feed_result["error"],
            }

        if (
            feed_result["exactUrlMatch"]
            or
            feed_result[
                "exactHostnameMatch"
            ]
        ):
            return {
                "valid": True,

                "version":
                    "phishing-pipeline-v1",

                "modelDisplayName":
                    (
                        "RF V2 + BiLSTM V1 "
                        "+ Secondary Verifier"
                    ),

                "finalDecision":
                    "block",

                "decisionStage":
                    "local-feed",

                "requiresStage2":
                    False,

                "policyReason":
                    (
                        "The URL or hostname exactly "
                        "matches the local phishing feed."
                    ),

                "feedPrecheck":
                    feed_result,

                "stage1":
                    None,

                "stage2":
                    None,

                "error":
                    None,
            }

        # -------------------------------------------------
        # STEP 1:
        # RF V2 + BiLSTM V1 Fusion
        # -------------------------------------------------

        fusion_result = (
            self.fusion_detector.detect(
                cleaned_url
            )
        )

        fusion_action = str(
            fusion_result.get(
                "fusionAction",
                "stage2",
            )
        ).lower()

        # -------------------------------------------------
        # DIRECT ALLOW
        # -------------------------------------------------

        if fusion_action == "allow":
            return {
                "valid": bool(
                    fusion_result.get(
                        "valid",
                        True,
                    )
                ),

                "version":
                    "phishing-pipeline-v1",

                "modelDisplayName":
                    (
                        "RF V2 + BiLSTM V1 "
                        "+ Secondary Verifier"
                    ),

                "finalDecision":
                    "allow",

                "decisionStage":
                    "fusion",

                "requiresStage2":
                    False,

                "policyReason":
                    fusion_result.get(
                        "policyReason"
                    ),

                "feedPrecheck":
                    feed_result,

                "stage1":
                    fusion_result,

                "stage2":
                    None,

                "error":
                    fusion_result.get(
                        "error"
                    ),
            }

        # -------------------------------------------------
        # DIRECT BLOCK
        # -------------------------------------------------

        if fusion_action == "block":
            return {
                "valid": bool(
                    fusion_result.get(
                        "valid",
                        True,
                    )
                ),

                "version":
                    "phishing-pipeline-v1",

                "modelDisplayName":
                    (
                        "RF V2 + BiLSTM V1 "
                        "+ Secondary Verifier"
                    ),

                "finalDecision":
                    "block",

                "decisionStage":
                    "fusion",

                "requiresStage2":
                    False,

                "policyReason":
                    fusion_result.get(
                        "policyReason"
                    ),

                "feedPrecheck":
                    feed_result,

                "stage1":
                    fusion_result,

                "stage2":
                    None,

                "error":
                    fusion_result.get(
                        "error"
                    ),
            }

        # -------------------------------------------------
        # STEP 2:
        # Existing privacy-aware live verification
        # -------------------------------------------------

        secondary_result = (
            stage2.verify(
                cleaned_url
            )
        )

        (
            final_decision,
            final_reason,
        ) = self._stage2_final_decision(
            secondary_result
        )

        return {
            "valid": bool(
                fusion_result.get(
                    "valid",
                    True,
                )
                and
                secondary_result.get(
                    "valid",
                    True,
                )
            ),

            "version":
                "phishing-pipeline-v1",

            "modelDisplayName":
                (
                    "RF V2 + BiLSTM V1 "
                    "+ Secondary Verifier"
                ),

            "finalDecision":
                final_decision,

            "decisionStage":
                "stage2",

            "requiresStage2":
                True,

            "policyReason":
                final_reason,

            "feedPrecheck":
                feed_result,

            "stage1":
                fusion_result,

            "stage2":
                secondary_result,

            "error":
                secondary_result.get(
                    "error"
                ),
        }


def main() -> int:
    if len(sys.argv) != 2:
        print(
            json.dumps(
                {
                    "valid": False,
                    "version":
                        "phishing-pipeline-v1",
                    "finalDecision":
                        "warn",
                    "error":
                        "Expected exactly one URL argument.",
                }
            )
        )

        return 2

    try:
        detector = (
            PhishingPipelineV1()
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
                    "valid": False,

                    "version":
                        "phishing-pipeline-v1",

                    "finalDecision":
                        "warn",

                    "decisionStage":
                        "runtime-error",

                    "error":
                        (
                            "Phishing pipeline failure: "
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