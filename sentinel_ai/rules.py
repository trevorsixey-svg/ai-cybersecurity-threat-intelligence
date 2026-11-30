"""Safe declarative custom-rule evaluation; no user-supplied code is executed."""

import numpy as np
import pandas as pd

ALLOWED_RULE_FEATURES = {
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "service",
    "duration_ms",
    "bytes_out",
    "bytes_in",
    "packets_out",
    "packets_in",
    "failed_logins",
    "unique_dst_ports_5m",
    "dst_reputation",
    "periodicity_score",
    "is_tls",
}
ALLOWED_OPERATORS = {"eq", "ne", "gt", "gte", "lt", "lte"}


def apply_custom_rules(events: pd.DataFrame, rules: list[dict] | None = None) -> pd.DataFrame:
    """Add enabled declarative rule hits to the transparent detection-rule evidence."""
    result = events.copy()
    for rule in rules or []:
        if not rule.get("enabled", True):
            continue
        feature = rule.get("feature")
        operator = rule.get("operator")
        if feature not in ALLOWED_RULE_FEATURES or feature not in result.columns:
            continue
        if operator not in ALLOWED_OPERATORS:
            continue

        series = result[feature]
        value = rule.get("value")
        if operator in {"gt", "gte", "lt", "lte"}:
            series = pd.to_numeric(series, errors="coerce")
            try:
                value = float(value)
            except (TypeError, ValueError):
                continue

        comparisons = {
            "eq": lambda: series.eq(value),
            "ne": lambda: series.ne(value),
            "gt": lambda: series.gt(value),
            "gte": lambda: series.ge(value),
            "lt": lambda: series.lt(value),
            "lte": lambda: series.le(value),
        }
        matched = comparisons[operator]().fillna(False)
        if not matched.any():
            continue
        result.loc[matched, "rule_count"] += 1
        current = result.loc[matched, "rule_reasons"]
        label = "Custom: " + str(rule.get("name", "Analyst rule"))
        result.loc[matched, "rule_reasons"] = current.where(
            current.eq(""), current + " · "
        ) + label

    result["rule_score"] = np.clip(result["rule_count"] / 3.0, 0.0, 1.0)
    return result
