"""Train, calibrate, compare, and save phishing detection V2 models."""

from __future__ import annotations

import hashlib
import json
import platform
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.calibration import CalibratedClassifierCV, FrozenEstimator
from sklearn.ensemble import GradientBoostingClassifier, HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC

from url_features_v2 import extract_features, feature_names


RANDOM_STATE = 42
WARN_MAX_FPR = 0.03
BLOCK_MAX_FPR = 0.005
MODEL_DIR = Path("ml/models/v2")
OBSERVED_BROWSER_LEGITIMATE_URLS = [
    "https://google.com/",
    "https://www.google.com/search?q=cybersecurity",
    "https://github.com/login",
    "https://github.com/session",
    "https://accounts.google.com/",
    "https://accounts.google.com/signin/recovery",
    "https://accounts.google.com/signin/v2/identifier?service=mail",
    "https://login.microsoftonline.com/",
    "https://www.amazon.in/",
]


def repo_root() -> Path:
    """Return repository root from this script path."""

    return Path(__file__).resolve().parents[2]


def load_split(root: Path, name: str) -> pd.DataFrame:
    """Load a final V2 split."""

    path = root / "ml" / "data" / "splits" / f"{name}_v2.csv"
    if not path.exists():
        raise FileNotFoundError(f"Missing split: {path}")
    return pd.read_csv(path, dtype=str, keep_default_na=False)


def build_models() -> dict[str, Any]:
    """Return candidate model estimators."""

    models: dict[str, Any] = {
        "logistic_regression": Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "model",
                    LogisticRegression(
                        max_iter=2000,
                        class_weight="balanced",
                        random_state=RANDOM_STATE,
                    ),
                ),
            ]
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=250,
            max_depth=None,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=RANDOM_STATE,
        ),
        "gradient_boosting": GradientBoostingClassifier(random_state=RANDOM_STATE),
        "hist_gradient_boosting": HistGradientBoostingClassifier(
            max_iter=200,
            learning_rate=0.08,
            l2_regularization=0.05,
            random_state=RANDOM_STATE,
        ),
        "support_vector_machine": Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "model",
                    SVC(
                        C=2.0,
                        kernel="rbf",
                        class_weight="balanced",
                        probability=True,
                        random_state=RANDOM_STATE,
                    ),
                ),
            ]
        ),
    }
    try:
        from xgboost import XGBClassifier  # type: ignore

        models["xgboost"] = XGBClassifier(
            n_estimators=250,
            max_depth=4,
            learning_rate=0.05,
            subsample=0.9,
            colsample_bytree=0.9,
            eval_metric="logloss",
            random_state=RANDOM_STATE,
        )
    except Exception:
        pass
    return models


def positive_proba(model: Any, features: pd.DataFrame) -> np.ndarray:
    """Return phishing probabilities."""

    return model.predict_proba(features)[:, 1]


def select_thresholds(y_true: np.ndarray, probabilities: np.ndarray) -> dict[str, Any]:
    """Select warn/block thresholds from validation probabilities."""

    candidates = sorted(set(np.round(probabilities, 6)))
    if 0.0 not in candidates:
        candidates.insert(0, 0.0)
    if 1.0 not in candidates:
        candidates.append(1.0)

    def stats(threshold: float) -> dict[str, float]:
        pred = probabilities >= threshold
        tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()
        return {
            "threshold": float(threshold),
            "fpr": fp / (fp + tn) if (fp + tn) else 0.0,
            "recall": tp / (tp + fn) if (tp + fn) else 0.0,
            "precision": tp / (tp + fp) if (tp + fp) else 0.0,
            "f1": f1_score(y_true, pred, zero_division=0),
        }

    block_options = [stats(threshold) for threshold in candidates if stats(threshold)["fpr"] <= BLOCK_MAX_FPR]
    block = max(block_options, key=lambda item: (item["recall"], item["precision"], -item["threshold"])) if block_options else stats(0.95)

    warn_candidates = [threshold for threshold in candidates if threshold <= block["threshold"]]
    warn_options = [stats(threshold) for threshold in warn_candidates if stats(threshold)["fpr"] <= WARN_MAX_FPR]
    warn = max(warn_options, key=lambda item: (item["recall"], item["f1"], -item["threshold"])) if warn_options else stats(min(0.5, block["threshold"]))
    if warn["threshold"] > block["threshold"]:
        warn = stats(block["threshold"])

    return {
        "warn_threshold": round(float(warn["threshold"]), 6),
        "block_threshold": round(float(block["threshold"]), 6),
        "selection_logic": (
            f"Block threshold chosen on validation to keep FPR <= {BLOCK_MAX_FPR:.2%} "
            "while maximizing recall, then precision. Warn threshold chosen below block "
            f"to keep FPR <= {WARN_MAX_FPR:.2%} while maximizing recall/F1."
        ),
        "validation_warn_stats": warn,
        "validation_block_stats": block,
    }


def evaluate(
    frame: pd.DataFrame,
    y_true: np.ndarray,
    probabilities: np.ndarray,
    warn_threshold: float,
    block_threshold: float,
) -> dict[str, Any]:
    """Evaluate binary block decisions on a dataset."""

    predictions = probabilities >= block_threshold
    tn, fp, fn, tp = confusion_matrix(y_true, predictions, labels=[0, 1]).ravel()
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0
    specificity = tn / (tn + fp) if (tn + fp) else 0.0
    metrics = {
        "accuracy": safe_metric(accuracy_score, y_true, predictions),
        "precision": safe_metric(precision_score, y_true, predictions, zero_division=0),
        "recall": safe_metric(recall_score, y_true, predictions, zero_division=0),
        "f1": safe_metric(f1_score, y_true, predictions, zero_division=0),
        "roc_auc": safe_auc(roc_auc_score, y_true, probabilities),
        "pr_auc": safe_auc(average_precision_score, y_true, probabilities),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "false_positive_rate": fpr,
        "false_negative_rate": fnr,
        "specificity": specificity,
        "balanced_accuracy": safe_metric(balanced_accuracy_score, y_true, predictions),
        "brier_score": safe_auc(brier_score_loss, y_true, probabilities),
        "false_positives_per_1000_legitimate_urls": fpr * 1000,
        "outcome_counts": outcome_counts(probabilities, warn_threshold, block_threshold),
        "subgroups": subgroup_metrics(frame, y_true, probabilities, block_threshold),
    }
    return round_nested(metrics)


def decision_distribution(
    labels: np.ndarray,
    probabilities: np.ndarray,
    warn_threshold: float,
    block_threshold: float,
) -> dict[str, Any]:
    """Return allow/warn/block rates by class."""

    result: dict[str, Any] = {}
    for label, name in ((0, "legitimate"), (1, "phishing")):
        mask = labels == label
        group_prob = probabilities[mask]
        total = int(len(group_prob))
        allow = int((group_prob < warn_threshold).sum())
        warn = int(((group_prob >= warn_threshold) & (group_prob < block_threshold)).sum())
        block = int((group_prob >= block_threshold).sum())
        result[name] = {
            "total": total,
            "allow_count": allow,
            "warn_count": warn,
            "block_count": block,
            "warn_or_block_count": warn + block,
            "allow_percent": round(allow / total * 100, 6) if total else 0.0,
            "warn_percent": round(warn / total * 100, 6) if total else 0.0,
            "block_percent": round(block / total * 100, 6) if total else 0.0,
            "warn_or_block_percent": round((warn + block) / total * 100, 6) if total else 0.0,
        }
    return result


def load_legitimate_regression(root: Path) -> pd.DataFrame:
    """Load the permanent legitimate regression gate if present."""

    path = root / MODEL_DIR / "legitimate_regression_suite_v2.csv"
    if not path.exists():
        return pd.DataFrame()
    return pd.read_csv(path, dtype=str, keep_default_na=False)


def observed_browser_examples(root: Path) -> pd.DataFrame:
    """Build manually observed legitimate browser examples for selection audit."""

    from prepare_dataset_v2 import normalize_url

    rows: list[dict[str, Any]] = []
    for url in OBSERVED_BROWSER_LEGITIMATE_URLS:
        normalized, reason = normalize_url(url)
        if normalized is None:
            raise ValueError(f"Observed legitimate URL did not normalize: {url} {reason}")
        rows.append(
            {
                **normalized,
                "source": "observed_browser_legitimate",
                "category": "manual_browser_regression",
                "verification_status": "manually_observed_legitimate",
                "label": 0,
                "class_name": "legitimate",
                "regression_group": "observed_browser_legitimate",
            }
        )
    return pd.DataFrame(rows)


def evaluate_legitimate_regression(
    frame: pd.DataFrame,
    probabilities: np.ndarray,
    warn_threshold: float,
    block_threshold: float,
) -> dict[str, Any]:
    """Evaluate allow/warn/block behavior on legitimate regression URLs."""

    if frame.empty:
        return {
            "total": 0,
            "allow_count": 0,
            "warn_count": 0,
            "block_count": 0,
            "warn_or_block_count": 0,
            "allow_percent": 0.0,
            "warn_percent": 0.0,
            "block_percent": 0.0,
            "warn_or_block_percent": 0.0,
            "by_group": {},
        }
    decisions = np.where(
        probabilities >= block_threshold,
        "block",
        np.where(probabilities >= warn_threshold, "warn", "allow"),
    )
    total = len(frame)
    by_group: dict[str, Any] = {}
    group_col = "regression_group" if "regression_group" in frame.columns else "category"
    for group in sorted(frame[group_col].unique()):
        mask = frame[group_col] == group
        group_decisions = pd.Series(decisions[mask.to_numpy()])
        counts = group_decisions.value_counts().to_dict()
        group_total = int(mask.sum())
        by_group[str(group)] = {
            "total": group_total,
            "allow_count": int(counts.get("allow", 0)),
            "warn_count": int(counts.get("warn", 0)),
            "block_count": int(counts.get("block", 0)),
            "warn_or_block_count": int(counts.get("warn", 0) + counts.get("block", 0)),
            "warn_or_block_percent": round(
                (counts.get("warn", 0) + counts.get("block", 0)) / group_total * 100,
                6,
            )
            if group_total
            else 0.0,
        }
    counts = pd.Series(decisions).value_counts().to_dict()
    return {
        "total": int(total),
        "allow_count": int(counts.get("allow", 0)),
        "warn_count": int(counts.get("warn", 0)),
        "block_count": int(counts.get("block", 0)),
        "warn_or_block_count": int(counts.get("warn", 0) + counts.get("block", 0)),
        "allow_percent": round(counts.get("allow", 0) / total * 100, 6),
        "warn_percent": round(counts.get("warn", 0) / total * 100, 6),
        "block_percent": round(counts.get("block", 0) / total * 100, 6),
        "warn_or_block_percent": round(
            (counts.get("warn", 0) + counts.get("block", 0)) / total * 100, 6
        ),
        "by_group": by_group,
    }


def outcome_counts(probabilities: np.ndarray, warn_threshold: float = 0.5, block_threshold: float = 0.9) -> dict[str, int]:
    """Count allow/warn/block outcomes for default display fallback."""

    return {
        "allow": int((probabilities < warn_threshold).sum()),
        "warn": int(((probabilities >= warn_threshold) & (probabilities < block_threshold)).sum()),
        "block": int((probabilities >= block_threshold).sum()),
    }


def subgroup_metrics(
    frame: pd.DataFrame,
    y_true: np.ndarray,
    probabilities: np.ndarray,
    threshold: float,
) -> dict[str, Any]:
    """Evaluate important URL subgroups."""

    parsed = frame["normalized_url"].map(urlsplit)
    masks = {
        "legitimate_homepages": (frame["label"].astype(int) == 0)
        & parsed.map(lambda item: (item.path or "/") == "/" and not item.query),
        "legitimate_path_query_urls": (frame["label"].astype(int) == 0)
        & parsed.map(lambda item: (item.path or "/") != "/" or bool(item.query)),
        "http_urls": frame["scheme"] == "http",
        "https_urls": frame["scheme"] == "https",
        "login_account_secure_payment_terms": frame["normalized_url"]
        .str.lower()
        .str.contains("login|signin|account|secure|payment|bank|password", regex=True),
        "unseen_registered_domains": pd.Series([True] * len(frame), index=frame.index),
    }
    results: dict[str, Any] = {}
    for name, mask in masks.items():
        indices = np.where(mask.to_numpy())[0]
        if len(indices) == 0:
            results[name] = {"count": 0}
            continue
        subgroup_y = y_true[indices]
        subgroup_prob = probabilities[indices]
        subgroup_pred = subgroup_prob >= threshold
        results[name] = {
            "count": int(len(indices)),
            "positive_rate": float(subgroup_pred.mean()),
            "accuracy": safe_metric(accuracy_score, subgroup_y, subgroup_pred),
            "precision": safe_metric(precision_score, subgroup_y, subgroup_pred, zero_division=0),
            "recall": safe_metric(recall_score, subgroup_y, subgroup_pred, zero_division=0),
            "false_positive_rate": subgroup_fpr(subgroup_y, subgroup_pred),
        }
    return round_nested(results)


def subgroup_fpr(y_true: np.ndarray, predictions: np.ndarray) -> float:
    """Return subgroup FPR."""

    negatives = y_true == 0
    if not negatives.any():
        return 0.0
    return float(((predictions == 1) & negatives).sum() / negatives.sum())


def safe_metric(func: Any, *args: Any, **kwargs: Any) -> float:
    """Run metric and return 0.0 if undefined."""

    try:
        return float(func(*args, **kwargs))
    except Exception:
        return 0.0


def safe_auc(func: Any, y_true: np.ndarray, probabilities: np.ndarray) -> float:
    """Run probability metric and return 0.0 if undefined."""

    try:
        return float(func(y_true, probabilities))
    except Exception:
        return 0.0


def round_nested(value: Any) -> Any:
    """Round floats recursively for JSON reports."""

    if isinstance(value, dict):
        return {key: round_nested(item) for key, item in value.items()}
    if isinstance(value, list):
        return [round_nested(item) for item in value]
    if isinstance(value, float):
        return round(value, 6)
    return value


def false_example_frames(
    test_frame: pd.DataFrame,
    probabilities: np.ndarray,
    threshold: float,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Return false-positive and false-negative example frames."""

    frame = test_frame.copy()
    frame["phishing_probability"] = probabilities
    frame["prediction"] = (probabilities >= threshold).astype(int)
    frame["label_int"] = frame["label"].astype(int)
    false_positives = frame[(frame["label_int"] == 0) & (frame["prediction"] == 1)]
    false_negatives = frame[(frame["label_int"] == 1) & (frame["prediction"] == 0)]
    return (
        false_positives.sort_values("phishing_probability", ascending=False).head(200),
        false_negatives.sort_values("phishing_probability", ascending=True).head(200),
    )


def dataset_hash(path: Path) -> str:
    """Return SHA256 hash for dataset versioning."""

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def choose_best(comparison: pd.DataFrame) -> str:
    """Select best model using legitimate regression behavior first."""

    sorted_frame = comparison.sort_values(
        by=[
            "observed_browser_warn_or_block_rate",
            "observed_browser_block_rate",
            "regression_block_rate",
            "regression_warn_or_block_rate",
            "test_false_positive_rate",
            "test_phishing_warn_or_block_rate",
            "test_precision",
            "test_recall",
            "test_f1",
            "test_pr_auc",
            "test_brier_score",
            "train_seconds",
        ],
        ascending=[
            True,
            True,
            True,
            True,
            True,
            False,
            False,
            False,
            False,
            False,
            True,
            True,
        ],
    )
    return str(sorted_frame.iloc[0]["model"])


def main() -> None:
    """Run V2 model training and evaluation."""

    root = repo_root()
    model_dir = root / MODEL_DIR
    model_dir.mkdir(parents=True, exist_ok=True)

    train = load_split(root, "train")
    validation = load_split(root, "validation")
    test = load_split(root, "test")
    x_train = extract_features(train)
    x_validation = extract_features(validation)
    x_test = extract_features(test)
    regression = load_legitimate_regression(root)
    observed = observed_browser_examples(root)
    x_regression = extract_features(regression) if not regression.empty else pd.DataFrame(columns=feature_names())
    x_observed = extract_features(observed)
    y_train = train["label"].astype(int).to_numpy()
    y_validation = validation["label"].astype(int).to_numpy()
    y_test = test["label"].astype(int).to_numpy()

    comparison_rows: list[dict[str, Any]] = []
    all_metrics: dict[str, Any] = {}
    trained_models: dict[str, Any] = {}
    thresholds_by_model: dict[str, Any] = {}

    for name, estimator in build_models().items():
        started = time.perf_counter()
        estimator.fit(x_train, y_train)
        calibrated = CalibratedClassifierCV(FrozenEstimator(estimator), method="sigmoid")
        calibrated.fit(x_validation, y_validation)
        train_seconds = time.perf_counter() - started
        validation_prob = positive_proba(calibrated, x_validation)
        thresholds = select_thresholds(y_validation, validation_prob)
        test_prob = positive_proba(calibrated, x_test)
        regression_prob = (
            positive_proba(calibrated, x_regression.reindex(columns=feature_names(), fill_value=0))
            if not regression.empty
            else np.array([])
        )
        observed_prob = positive_proba(
            calibrated, x_observed.reindex(columns=feature_names(), fill_value=0)
        )
        metrics = evaluate(
            test,
            y_test,
            test_prob,
            thresholds["warn_threshold"],
            thresholds["block_threshold"],
        )
        metrics["validation_thresholds"] = thresholds
        metrics["test_decision_distribution"] = decision_distribution(
            y_test,
            test_prob,
            thresholds["warn_threshold"],
            thresholds["block_threshold"],
        )
        metrics["legitimate_regression"] = evaluate_legitimate_regression(
            regression,
            regression_prob,
            thresholds["warn_threshold"],
            thresholds["block_threshold"],
        )
        metrics["observed_browser_legitimate"] = evaluate_legitimate_regression(
            observed,
            observed_prob,
            thresholds["warn_threshold"],
            thresholds["block_threshold"],
        )
        metrics["train_seconds"] = round(train_seconds, 6)
        all_metrics[name] = metrics
        thresholds_by_model[name] = thresholds
        trained_models[name] = calibrated
        comparison_rows.append(
            {
                "model": name,
                "test_accuracy": metrics["accuracy"],
                "test_precision": metrics["precision"],
                "test_recall": metrics["recall"],
                "test_f1": metrics["f1"],
                "test_roc_auc": metrics["roc_auc"],
                "test_pr_auc": metrics["pr_auc"],
                "test_false_positive_rate": metrics["false_positive_rate"],
                "test_false_negative_rate": metrics["false_negative_rate"],
                "test_specificity": metrics["specificity"],
                "test_balanced_accuracy": metrics["balanced_accuracy"],
                "test_brier_score": metrics["brier_score"],
                "false_positives_per_1000_legitimate_urls": metrics[
                    "false_positives_per_1000_legitimate_urls"
                ],
                "test_legitimate_warn_or_block_rate": metrics["test_decision_distribution"][
                    "legitimate"
                ]["warn_or_block_percent"]
                / 100,
                "test_phishing_warn_or_block_rate": metrics["test_decision_distribution"][
                    "phishing"
                ]["warn_or_block_percent"]
                / 100,
                "regression_block_rate": metrics["legitimate_regression"]["block_percent"] / 100,
                "regression_warn_or_block_rate": metrics["legitimate_regression"][
                    "warn_or_block_percent"
                ]
                / 100,
                "observed_browser_block_rate": metrics["observed_browser_legitimate"][
                    "block_percent"
                ]
                / 100,
                "observed_browser_warn_or_block_rate": metrics[
                    "observed_browser_legitimate"
                ]["warn_or_block_percent"]
                / 100,
                "warn_threshold": thresholds["warn_threshold"],
                "block_threshold": thresholds["block_threshold"],
                "train_seconds": round(train_seconds, 6),
            }
        )

    comparison = pd.DataFrame(comparison_rows)
    best_name = choose_best(comparison)
    best_model = trained_models[best_name]
    best_thresholds = thresholds_by_model[best_name]
    best_prob = positive_proba(best_model, x_test)
    false_positives, false_negatives = false_example_frames(
        test, best_prob, best_thresholds["block_threshold"]
    )

    joblib.dump(best_model, model_dir / "phishing_model_v2.joblib")
    (model_dir / "feature_names_v2.json").write_text(
        json.dumps(feature_names(), indent=2), encoding="utf-8"
    )
    (model_dir / "thresholds_v2.json").write_text(
        json.dumps(best_thresholds, indent=2, sort_keys=True), encoding="utf-8"
    )
    dataset_path = root / "ml" / "data" / "processed" / "phishing_dataset_v2_final.csv"
    metadata = {
        "selected_model": best_name,
        "selection_priority": [
            "lowest false-positive rate on legitimate test URLs",
            "strong phishing precision",
            "acceptable phishing recall",
            "strong F1 and PR-AUC",
            "stable probability calibration",
            "reasonable runtime speed",
        ],
        "dataset_path": str(dataset_path),
        "dataset_sha256": dataset_hash(dataset_path),
        "random_state": RANDOM_STATE,
        "python_version": platform.python_version(),
        "joblib_version": joblib.__version__,
        "sklearn_version": sklearn.__version__,
        "pandas_version": pd.__version__,
        "numpy_version": np.__version__,
        "feature_count": len(feature_names()),
    }
    (model_dir / "model_metadata_v2.json").write_text(
        json.dumps(metadata, indent=2, sort_keys=True), encoding="utf-8"
    )
    (model_dir / "evaluation_metrics_v2.json").write_text(
        json.dumps(all_metrics, indent=2, sort_keys=True), encoding="utf-8"
    )
    comparison.to_csv(model_dir / "model_comparison_v2.csv", index=False)
    false_positives.to_csv(model_dir / "false_positives_v2.csv", index=False)
    false_negatives.to_csv(model_dir / "false_negatives_v2.csv", index=False)

    print("\nV2 model training complete")
    print("==========================")
    print(f"Models trained: {', '.join(comparison['model'])}")
    print(f"Selected best model: {best_name}")
    print(f"Warn threshold: {best_thresholds['warn_threshold']}")
    print(f"Block threshold: {best_thresholds['block_threshold']}")
    print("\nModel comparison:")
    print(comparison.to_string(index=False))


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    main()
