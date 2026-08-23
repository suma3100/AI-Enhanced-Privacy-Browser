"""Regression tests for the V2 phishing runtime detector."""

from __future__ import annotations

import json
from operator import index
import subprocess
import sys
import unittest
from pathlib import Path

import joblib
import pandas as pd


ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "ml" / "runtime" / "phishing_detector_v2.py"
MODEL_DIR = ROOT / "ml" / "models" / "v2"
TRAINING_DIR = ROOT / "ml" / "training"
sys.path.insert(0, str(TRAINING_DIR))
from url_features_v2 import extract_features, feature_names  # noqa: E402
from ml.runtime import phishing_detector_v2 as runtime_detector  # noqa: E402


CERTAINTY_TERMS = (
    "proves",
    "proven",
    "guarantees",
    "guaranteed",
    "definitely phishing",
    "confirmed phishing",
    "is phishing because",
)


class PhishingDetectorV2Tests(unittest.TestCase):
    """Test V2 runtime model loading, output shape, and probability purity."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.model = joblib.load(MODEL_DIR / "phishing_model_v2.joblib")
        cls.saved_features = json.loads(
            (MODEL_DIR / "feature_names_v2.json").read_text(encoding="utf-8")
        )
        cls.test_split = pd.read_csv(
            ROOT / "ml" / "data" / "splits" / "test_v2.csv",
            dtype=str,
            keep_default_na=False,
        )

    def run_detector(self, url: str) -> dict:
        completed = subprocess.run(
            [sys.executable, str(RUNTIME), url],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        return json.loads(completed.stdout)

    def test_runtime_model_loads_successfully(self) -> None:
        self.assertTrue(hasattr(self.model, "predict_proba"))

    def test_feature_count_and_order_match_training(self) -> None:
        self.assertEqual(self.saved_features, feature_names())
        features = extract_features(self.test_split.head(3))
        self.assertEqual(list(features.columns), self.saved_features)
        self.assertEqual(features.shape[1], len(self.saved_features))

    def test_output_is_valid_json(self) -> None:
        row = self.test_split.iloc[0]
        payload = self.run_detector(row["normalized_url"])
        self.assertIsInstance(payload, dict)
        self.assertIn(payload["decision"], {"allow", "warn", "block"})
        self.assertEqual(payload["modelVersion"], "v2")
        self.assertEqual(payload["modelAlgorithm"], "RandomForestClassifier")
        self.assertEqual(payload["modelDisplayName"], "Calibrated Random Forest")

    def test_malformed_url_returns_invalid_without_crashing(self) -> None:
        payload = self.run_detector("not a url")
        self.assertFalse(payload["valid"])
        self.assertEqual(payload["decision"], "allow")

    def test_legitimate_homepage_returns_valid_decision(self) -> None:
        parsed = self.test_split[self.test_split["label"].astype(int) == 0].copy()
        homepage = parsed[
            parsed["normalized_url"].str.match(r"^https://[^/]+/$", na=False)
        ].iloc[0]
        payload = self.run_detector(homepage["normalized_url"])
        self.assertTrue(payload["valid"])
        self.assertIn(payload["decision"], {"allow", "warn", "block"})

    def test_legitimate_long_path_query_url_returns_valid_decision(self) -> None:
        legitimate = self.test_split[self.test_split["label"].astype(int) == 0].copy()
        long_path = legitimate[
            legitimate["normalized_url"].str.contains(r"\?", regex=True)
            | ~legitimate["normalized_url"].str.match(r"^https://[^/]+/$", na=False)
        ].sort_values("normalized_url", key=lambda series: series.str.len(), ascending=False).iloc[0]
        payload = self.run_detector(long_path["normalized_url"])
        self.assertTrue(payload["valid"])
        self.assertIn(payload["decision"], {"allow", "warn", "block"})

    def test_known_phishing_test_split_url_returns_valid_decision(self) -> None:
        phishing = self.test_split[self.test_split["label"].astype(int) == 1].iloc[0]
        payload = self.run_detector(phishing["normalized_url"])
        self.assertTrue(payload["valid"])
        self.assertIn(payload["decision"], {"allow", "warn", "block"})

    def test_no_heuristic_adjustment_changes_model_probability(self) -> None:
        phishing = self.test_split[self.test_split["label"].astype(int) == 1].iloc[0]
        direct_probability = float(
            self.model.predict_proba(extract_features(pd.DataFrame([phishing])))[0][1]
        )
        payload = self.run_detector(phishing["normalized_url"])
        self.assertAlmostEqual(payload["phishingProbability"], direct_probability, places=12)

    def test_explanations_do_not_change_probability_or_decision(self) -> None:
        url = "https://accounts.google.com/restart"
        baseline = runtime_detector.detect(url)
        original_reasons_for = runtime_detector.reasons_for

        try:
            runtime_detector.reasons_for = lambda row, features, decision: [
                "Temporary test explanation."
            ]
            changed_explanation = runtime_detector.detect(url)
        finally:
            runtime_detector.reasons_for = original_reasons_for

        self.assertEqual(changed_explanation["decision"], baseline["decision"])
        self.assertEqual(changed_explanation["prediction"], baseline["prediction"])
        self.assertEqual(changed_explanation["riskScore"], baseline["riskScore"])
        self.assertAlmostEqual(
            changed_explanation["phishingProbability"],
            baseline["phishingProbability"],
            places=12,
        )

    def test_high_confidence_phishing_result_has_explanations(self) -> None:
        phishing = self.test_split[
            self.test_split["label"].astype(int) == 1
        ].copy()
        phishing_features = extract_features(phishing)
        probabilities = self.model.predict_proba(phishing_features)[:, 1]
        index = int(probabilities.argmax())
        url = phishing.iloc[index]["normalized_url"]
        payload = runtime_detector.detect(url)
        self.assertIn(payload["decision"], {"warn", "block"})
        self.assertGreaterEqual(len(payload["reasons"]), 1)
        self.assertLessEqual(len(payload["reasons"]), 3)
        self.assertTrue(all(reason.strip() for reason in payload["reasons"]))

    def test_observed_legitimate_false_positive_regressions_allow(self) -> None:
        urls = (
        "https://google.com/",
        "https://www.google.com/search?q=cybersecurity",
        "https://github.com/login",
        "https://github.com/session",
        "https://accounts.google.com/",
        "https://accounts.google.com/signin/recovery",
        "https://accounts.google.com/signin/v2/identifier?service=mail",
        "https://login.microsoftonline.com/",
        "https://www.amazon.in/",
    )
        for url in urls:
            payload = runtime_detector.detect(url)
            self.assertTrue(payload["valid"], msg=url)
            self.assertEqual(
                payload["decision"],
                "allow",
                msg=(
                    f"Legitimate regression URL was not allowed: "
                    f"{url} -> {payload['decision']} "
                    f"({payload['riskScore']}%)"
                ),
            )

    def test_allow_result_may_have_empty_reasons(self) -> None:
        payload = runtime_detector.detect("https://google.com/")
        self.assertEqual(payload["decision"], "allow")
        self.assertEqual(payload["reasons"], [])

    def test_explanations_do_not_claim_single_feature_certainty(self) -> None:
        urls = (
            "https://github.com/session",
            "https://accounts.google.com/restart",
            "http://xn--example-9d0b.biz:8080/login/account?verify=1&confirm=1",
        )
        for url in urls:
            payload = runtime_detector.detect(url)
            for reason in payload["reasons"]:
                lowered = reason.lower()
                self.assertFalse(
                    any(term in lowered for term in CERTAINTY_TERMS),
                    msg=f"Reason claims certainty from one feature: {reason}",
                )


if __name__ == "__main__":
    unittest.main()
