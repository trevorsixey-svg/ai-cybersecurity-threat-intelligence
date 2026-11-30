"""Supervised, anomaly-based and transparent rule detection components."""
from __future__ import annotations

from functools import lru_cache

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from sentinel_ai.data import generate_flows
from sentinel_ai.features import feature_matrix
from sentinel_ai.rules import apply_custom_rules


@lru_cache(maxsize=4)
def train_detector(seed: int = 42) -> dict:
    """Train reproducible models on a separate synthetic dataset."""
    training = generate_flows(6500, seed + 700)
    x = feature_matrix(training)
    y = training["attack_family"]
    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=0.25, random_state=seed, stratify=y
    )
    classifier = RandomForestClassifier(
        n_estimators=140,
        max_depth=14,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        n_jobs=-1,
        random_state=seed,
    )
    classifier.fit(x_train, y_train)
    benign_x = x_train.loc[y_train.eq("normal")]
    anomaly_model = IsolationForest(
        n_estimators=120,
        contamination=0.08,
        max_samples="auto",
        n_jobs=-1,
        random_state=seed,
    )
    anomaly_model.fit(benign_x)
    probabilities = classifier.predict_proba(x_test)
    class_index = list(classifier.classes_).index("normal")
    attack_probability = 1.0 - probabilities[:, class_index]
    predicted_attack = (attack_probability >= 0.5).astype(int)
    actual_attack = y_test.ne("normal").astype(int)
    metrics = {
        "accuracy": float(accuracy_score(actual_attack, predicted_attack)),
        "precision": float(precision_score(actual_attack, predicted_attack, zero_division=0)),
        "recall": float(recall_score(actual_attack, predicted_attack, zero_division=0)),
        "f1": float(f1_score(actual_attack, predicted_attack, zero_division=0)),
        "roc_auc": float(roc_auc_score(actual_attack, attack_probability)),
        "average_precision": float(average_precision_score(actual_attack, attack_probability)),
        "test_records": int(len(y_test)),
    }
    importance = pd.DataFrame(
        {"feature": x.columns, "importance": classifier.feature_importances_}
    ).sort_values("importance", ascending=False)
    return {
        "classifier": classifier,
        "anomaly_model": anomaly_model,
        "metrics": metrics,
        "feature_importance": importance,
    }


def apply_detection_rules(events: pd.DataFrame) -> pd.DataFrame:
    """Apply explainable triage rules; rule hits are not proof of malicious activity."""
    checks = {
        "Repeated authentication failures": events["failed_logins"].ge(5),
        "Broad destination-port sweep": events["unique_dst_ports_5m"].ge(12),
        "Unusually large outbound transfer": (
            events["bytes_out"].ge(350_000)
            & events["bytes_out"].gt(events["bytes_in"] * 5)
        ),
        "High-volume packet burst": (
            events["packets_out"].ge(250) & events["duration_ms"].lt(6000)
        ),
        "Highly periodic outbound sessions": events["periodicity_score"].ge(0.88),
        "Elevated destination reputation risk": events["dst_reputation"].ge(0.82),
    }
    result = events.copy()
    result["rule_count"] = 0
    result["rule_reasons"] = ""
    for name, condition in checks.items():
        result.loc[condition, "rule_count"] += 1
        current = result.loc[condition, "rule_reasons"]
        result.loc[condition, "rule_reasons"] = current.where(
            current.eq(""), current + " · "
        ) + name
    result["rule_score"] = np.clip(result["rule_count"] / 3.0, 0.0, 1.0)
    return result


def score_events(
    events: pd.DataFrame,
    detector: dict,
    threshold: float = 0.58,
    ioc_indicators: set[str] | None = None,
    custom_rules: list[dict] | None = None,
) -> pd.DataFrame:
    """Score network flows and return interpretable triage fields."""
    if not 0.0 <= threshold <= 1.0:
        raise ValueError("threshold must be between zero and one")
    result = apply_detection_rules(events)
    result = apply_custom_rules(result, custom_rules)
    features = feature_matrix(result)
    classifier = detector["classifier"]
    probabilities = classifier.predict_proba(features)
    class_names = list(classifier.classes_)
    probability_frame = pd.DataFrame(probabilities, columns=class_names, index=result.index)
    result["attack_probability"] = 1.0 - probability_frame["normal"]
    result["predicted_family"] = probability_frame.idxmax(axis=1)
    result["family_confidence"] = probability_frame.max(axis=1)
    anomaly_raw = detector["anomaly_model"].decision_function(features)
    result["anomaly_score"] = np.clip((0.25 - anomaly_raw) / 0.60, 0.0, 1.0)
    indicators = ioc_indicators or set()
    result["ioc_match"] = result["src_ip"].isin(indicators) | result["dst_ip"].isin(indicators)
    result["ioc_indicator"] = np.where(result["src_ip"].isin(indicators), result["src_ip"], "")
    risk = (
        0.55 * result["attack_probability"]
        + 0.25 * result["anomaly_score"]
        + 0.20 * result["rule_score"]
        + 0.12 * result["ioc_match"].astype(float)
    )
    result["risk_score"] = np.clip(risk, 0.0, 1.0)
    result["alert"] = result["risk_score"].ge(threshold) | result["ioc_match"]
    result["severity"] = pd.cut(
        result["risk_score"],
        bins=[-0.001, 0.45, 0.65, 0.82, 1.001],
        labels=["Low", "Medium", "High", "Critical"],
    ).astype(str)
    result["threshold_used"] = threshold
    return result
