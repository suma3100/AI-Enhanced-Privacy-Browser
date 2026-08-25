from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def repo_root() -> Path:
    """
    Resolve SecureSphere resources in both:

    - normal Python/source execution
    - PyInstaller packaged execution
    """

    if (
        getattr(sys, "frozen", False)
        and hasattr(sys, "_MEIPASS")
    ):
        return Path(sys._MEIPASS)

    return Path(__file__).resolve().parents[2]


PROJECT_ROOT = repo_root()
RUNTIME_DIR = (
    PROJECT_ROOT
    / "ml"
    / "runtime"
)

DEEP_LEARNING_DIR = (
    PROJECT_ROOT
    / "ml"
    / "deep_learning"
)

MODEL_DIR = (
    PROJECT_ROOT
    / "ml"
    / "models"
    / "dl-v1"
)

FUSION_POLICY_PATH = (
    MODEL_DIR
    / "fusion_policy_selected_v1.json"
)


# Reuse the existing stabilized RF V2 runtime.
sys.path.insert(
    0,
    str(RUNTIME_DIR),
)

# Reuse the verified ONNX BiLSTM runtime.
sys.path.insert(
    0,
    str(DEEP_LEARNING_DIR),
)

import phishing_detector_v2  # noqa: E402
from onnx_phishing_detector_v1 import (  # noqa: E402
    ONNXPhishingDetectorV1,
)


class PhishingFusionDetectorV1:
    """
    SecureSphere Phishing Fusion V1.

    Stage-1 ensemble:

        Calibrated Random Forest V2
                    +
        Character-level BiLSTM V1

    Fusion rules were selected using validation_v2.csv.

    DIRECT ALLOW:
        RF decision == allow
        AND
        BiLSTM probability < review threshold

    DIRECT BLOCK:
        RF decision == block
        AND
        BiLSTM probability >= high-risk threshold

    EVERYTHING ELSE:
        Stage-2 verification required.

    This class does NOT execute Stage 2.
    """

    def __init__(self) -> None:
        self._load_policy()

        self.dl_detector = (
            ONNXPhishingDetectorV1()
        )

    def _load_policy(self) -> None:
        if not FUSION_POLICY_PATH.exists():
            raise FileNotFoundError(
                "Fusion policy artifact not found: "
                f"{FUSION_POLICY_PATH}"
            )

        payload = json.loads(
            FUSION_POLICY_PATH.read_text(
                encoding="utf-8"
            )
        )

        self.policy_version = str(
            payload.get(
                "version",
                "fusion-v1",
            )
        )

        rf_policy = payload["rf"]
        dl_policy = payload["bilstm"]

        self.rf_warn_threshold = float(
            rf_policy[
                "warn_threshold"
            ]
        )

        self.rf_block_threshold = float(
            rf_policy[
                "block_threshold"
            ]
        )

        self.dl_review_threshold = float(
            dl_policy[
                "review_threshold"
            ]
        )

        self.dl_high_threshold = float(
            dl_policy[
                "high_risk_threshold"
            ]
        )

    def _fusion_action(
        self,
        rf_result: dict[str, Any],
        dl_result: dict[str, Any],
    ) -> tuple[str, str]:
        """
        Return:

            fusion action
            policy explanation
        """

        rf_valid = bool(
            rf_result.get(
                "valid",
                True,
            )
        )

        dl_valid = bool(
            dl_result.get(
                "valid",
                True,
            )
        )

        # A detector failure must never become
        # an automatic allow.
        if not rf_valid or not dl_valid:
            return (
                "stage2",
                (
                    "One or more Stage-1 detectors "
                    "could not produce a reliable "
                    "result, so secondary verification "
                    "is required."
                ),
            )

        rf_decision = str(
            rf_result.get(
                "decision",
                "",
            )
        ).lower()

        rf_probability_value = (
            rf_result.get(
                "phishingProbability"
            )
        )

        dl_probability_value = (
            dl_result.get(
                "phishingProbability"
            )
        )

        try:
            rf_probability = float(
                rf_probability_value
            )

            dl_probability = float(
                dl_probability_value
            )

        except (
            TypeError,
            ValueError,
        ):
            return (
                "stage2",
                (
                    "Stage-1 probability data was "
                    "incomplete, so secondary "
                    "verification is required."
                ),
            )

        # -------------------------------------------------
        # DIRECT ALLOW
        # -------------------------------------------------

        if (
            rf_decision == "allow"
            and
            dl_probability
            < self.dl_review_threshold
        ):
            return (
                "allow",
                (
                    "Random Forest V2 allowed the URL "
                    "and BiLSTM V1 placed it in the "
                    "confident-low phishing-risk region."
                ),
            )

        # -------------------------------------------------
        # DIRECT BLOCK
        # -------------------------------------------------

        if (
            rf_decision == "block"
            and
            dl_probability
            >= self.dl_high_threshold
        ):
            return (
                "block",
                (
                    "Random Forest V2 crossed its block "
                    "threshold and BiLSTM V1 independently "
                    "placed the URL in the high-risk region."
                ),
            )

        # -------------------------------------------------
        # DISAGREEMENT / UNCERTAINTY
        # -------------------------------------------------

        return (
            "stage2",
            (
                "The Stage-1 models did not reach "
                "sufficient agreement for a direct "
                "allow or block decision."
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
                "version": "fusion-v1",
                "fusionAction": "stage2",
                "requiresStage2": True,
                "error": "URL must not be empty.",
            }

        # -------------------------------------------------
        # Random Forest V2
        # -------------------------------------------------

        try:
            rf_result = (
                phishing_detector_v2.detect(
                    cleaned_url
                )
            )

        except Exception as exc:
            rf_result = {
                "valid": False,
                "decision": None,
                "phishingProbability": None,
                "error": (
                    "RF V2 detector failure: "
                    f"{type(exc).__name__}"
                ),
            }

        # -------------------------------------------------
        # ONNX BiLSTM V1
        # -------------------------------------------------

        try:
            dl_result = (
                self.dl_detector.predict(
                    cleaned_url
                )
            )

        except Exception as exc:
            dl_result = {
                "valid": False,
                "riskRegion": None,
                "phishingProbability": None,
                "error": (
                    "BiLSTM V1 detector failure: "
                    f"{type(exc).__name__}"
                ),
            }

        fusion_action, policy_reason = (
            self._fusion_action(
                rf_result,
                dl_result,
            )
        )

        return {
            "valid": bool(
                rf_result.get(
                    "valid",
                    True,
                )
                and
                dl_result.get(
                    "valid",
                    True,
                )
            ),

            "version":
                "fusion-v1",

            "modelDisplayName":
                (
                    "Random Forest V2 "
                    "+ BiLSTM V1"
                ),

            "fusionAction":
                fusion_action,

            "requiresStage2":
                fusion_action
                == "stage2",

            "policyReason":
                policy_reason,

            "thresholds": {
                "rfWarn":
                    self.rf_warn_threshold,

                "rfBlock":
                    self.rf_block_threshold,

                "dlReview":
                    self.dl_review_threshold,

                "dlHigh":
                    self.dl_high_threshold,
            },

            "randomForest": {
                "modelVersion":
                    rf_result.get(
                        "modelVersion",
                        "V2",
                    ),

                "modelDisplayName":
                    rf_result.get(
                        "modelDisplayName",
                        "Calibrated Random Forest",
                    ),

                "phishingProbability":
                    rf_result.get(
                        "phishingProbability"
                    ),

                "riskScore":
                    rf_result.get(
                        "riskScore",
                        rf_result.get(
                            "risk_score"
                        ),
                    ),

                "decision":
                    rf_result.get(
                        "decision"
                    ),

                "prediction":
                    rf_result.get(
                        "prediction"
                    ),

                "reasons":
                    rf_result.get(
                        "reasons",
                        [],
                    ),

                "valid":
                    rf_result.get(
                        "valid",
                        True,
                    ),

                "error":
                    rf_result.get(
                        "error"
                    ),
            },

            "bilstm": {
                "modelVersion":
                    dl_result.get(
                        "modelVersion",
                        "DL-V1",
                    ),

                "modelDisplayName":
                    dl_result.get(
                        "modelDisplayName",
                        (
                            "Character-level "
                            "BiLSTM V1"
                        ),
                    ),

                "backend":
                    dl_result.get(
                        "backend"
                    ),

                "executionProvider":
                    dl_result.get(
                        "executionProvider"
                    ),

                "phishingProbability":
                    dl_result.get(
                        "phishingProbability"
                    ),

                "riskScore":
                    dl_result.get(
                        "riskScore"
                    ),

                "riskRegion":
                    dl_result.get(
                        "riskRegion"
                    ),

                "sequenceLength":
                    dl_result.get(
                        "sequenceLength"
                    ),

                "valid":
                    dl_result.get(
                        "valid",
                        True,
                    ),

                "error":
                    dl_result.get(
                        "error"
                    ),
            },
        }


def main() -> int:
    if len(sys.argv) != 2:
        print(
            "Usage: "
            "phishing_fusion_detector_v1.py <url>",
            file=sys.stderr,
        )

        return 2

    try:
        detector = (
            PhishingFusionDetectorV1()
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
                        "fusion-v1",
                    "fusionAction":
                        "stage2",
                    "requiresStage2":
                        True,
                    "error": (
                        "Fusion detector failure: "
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