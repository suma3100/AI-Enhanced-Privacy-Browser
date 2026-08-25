from __future__ import annotations

import json
from pathlib import Path
import sys
from urllib.parse import urlsplit

import numpy as np
import onnxruntime as ort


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
MODEL_DIR = (
    PROJECT_ROOT
    / "ml"
    / "models"
    / "dl-v1"
)

MODEL_PATH = (
    MODEL_DIR
    / "phishing_bilstm_v1.onnx"
)

VOCABULARY_PATH = (
    MODEL_DIR
    / "char_vocabulary_v1.json"
)

FUSION_POLICY_PATH = (
    MODEL_DIR
    / "fusion_policy_selected_v1.json"
)


PAD_INDEX = 0
UNK_INDEX = 1


class ONNXPhishingDetectorV1:
    """
    SecureSphere production BiLSTM V1 detector.

    Uses:
        ONNX Runtime
        CPUExecutionProvider

    Does NOT require:
        PyTorch
        CUDA
        NVIDIA GPU

    Output:
        phishing probability
        low/review/high risk region
    """

    def __init__(self) -> None:
        self._load_vocabulary()
        self._load_thresholds()
        self._load_model()

    def _load_vocabulary(self) -> None:
        if not VOCABULARY_PATH.exists():
            raise FileNotFoundError(
                f"DL vocabulary not found: "
                f"{VOCABULARY_PATH}"
            )

        payload = json.loads(
            VOCABULARY_PATH.read_text(
                encoding="utf-8"
            )
        )

        self.vocabulary = {
            str(character): int(index)
            for character, index
            in payload["vocabulary"].items()
        }

        self.max_url_length = int(
            payload["max_url_length"]
        )

        self.vocabulary_size = len(
            self.vocabulary
        )

    def _load_thresholds(self) -> None:
        if not FUSION_POLICY_PATH.exists():
            raise FileNotFoundError(
                f"Fusion policy not found: "
                f"{FUSION_POLICY_PATH}"
            )

        payload = json.loads(
            FUSION_POLICY_PATH.read_text(
                encoding="utf-8"
            )
        )

        bilstm = payload["bilstm"]

        self.review_threshold = float(
            bilstm["review_threshold"]
        )

        self.high_risk_threshold = float(
            bilstm["high_risk_threshold"]
        )

    def _load_model(self) -> None:
        if not MODEL_PATH.exists():
            raise FileNotFoundError(
                f"ONNX model not found: "
                f"{MODEL_PATH}"
            )

        self.session = ort.InferenceSession(
            str(MODEL_PATH),
            providers=[
                "CPUExecutionProvider"
            ],
        )

        self.input_name = (
            self.session.get_inputs()[0].name
        )

        self.output_name = (
            self.session.get_outputs()[0].name
        )

    @staticmethod
    def clean_url(url: object) -> str:
        if url is None:
            return ""

        return str(url).strip()

    def truncate_url(
        self,
        url: str,
    ) -> str:
        if len(url) <= self.max_url_length:
            return url

        head_length = (
            self.max_url_length // 2
        )

        tail_length = (
            self.max_url_length
            - head_length
        )

        return (
            url[:head_length]
            + url[-tail_length:]
        )

    def encode_url(
        self,
        url: object,
    ) -> np.ndarray:
        cleaned = self.clean_url(url)

        if not cleaned:
            raise ValueError(
                "URL must not be empty."
            )

        cleaned = self.truncate_url(
            cleaned
        )

        encoded = [
            self.vocabulary.get(
                character,
                UNK_INDEX,
            )
            for character in cleaned
        ]

        if not encoded:
            raise ValueError(
                "URL produced an empty sequence."
            )

        # Deployment ONNX model expects:
        #
        # [1, actual_sequence_length]
        #
        # No padding is used.
        return np.asarray(
            [encoded],
            dtype=np.int64,
        )

    @staticmethod
    def sigmoid(logit: float) -> float:
        # Stable sigmoid implementation.
        if logit >= 0:
            value = np.exp(-logit)

            return float(
                1.0 / (1.0 + value)
            )

        value = np.exp(logit)

        return float(
            value / (1.0 + value)
        )

    def risk_region(
        self,
        probability: float,
    ) -> str:
        if probability < self.review_threshold:
            return "low"

        if probability >= self.high_risk_threshold:
            return "high"

        return "review"

    def predict(
        self,
        url: object,
    ) -> dict:
        cleaned = self.clean_url(url)

        sequence = self.encode_url(
            cleaned
        )

        output = self.session.run(
            [self.output_name],
            {
                self.input_name:
                    sequence
            },
        )[0]

        logit = float(
            np.asarray(
                output
            ).reshape(-1)[0]
        )

        probability = self.sigmoid(
            logit
        )

        region = self.risk_region(
            probability
        )

        parsed = urlsplit(
            cleaned
        )

        return {
            "valid": True,

            "modelVersion":
                "DL-V1",

            "modelDisplayName":
                "Character-level BiLSTM V1",

            "backend":
                "onnxruntime",

            "executionProvider":
                "CPUExecutionProvider",

            "url": cleaned,

            "hostname":
                parsed.hostname or "",

            "phishingProbability":
                probability,

            "riskScore":
                round(
                    probability * 100,
                    2,
                ),

            "riskRegion":
                region,

            "reviewThreshold":
                self.review_threshold,

            "highRiskThreshold":
                self.high_risk_threshold,

            "sequenceLength":
                int(sequence.shape[1]),
        }


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(
        description=(
            "SecureSphere ONNX "
            "BiLSTM phishing detector V1"
        )
    )

    parser.add_argument(
        "url",
        help="URL to evaluate",
    )

    args = parser.parse_args()

    detector = ONNXPhishingDetectorV1()

    result = detector.predict(
        args.url
    )

    print(
        json.dumps(
            result,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()