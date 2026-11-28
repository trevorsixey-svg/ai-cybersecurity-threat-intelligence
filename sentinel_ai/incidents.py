"""Incident grouping and case lifecycle helpers."""
from __future__ import annotations

import pandas as pd

INCIDENT_COLUMNS = [
    "incident_id", "source_ip", "predicted_family", "severity", "max_risk",
    "event_count", "first_seen", "last_seen", "technique_id", "technique",
    "status", "owner",
]


def build_incidents(events: pd.DataFrame) -> pd.DataFrame:
    alerts = events.loc[events["alert"]].copy()
    if alerts.empty:
        return pd.DataFrame(columns=INCIDENT_COLUMNS)
    alerts["timestamp"] = pd.to_datetime(alerts["timestamp"], utc=True)
    groups = alerts.groupby(["src_ip", "predicted_family"], dropna=False)
    rows = []
    for index, ((source_ip, family), group) in enumerate(
        groups, start=1
    ):
        highest = group.sort_values("risk_score", ascending=False).iloc[0]
        rows.append(
            {
                "incident_id": f"INC-SIM-{index:04d}",
                "source_ip": source_ip,
                "predicted_family": family,
                "severity": highest["severity"],
                "max_risk": float(group["risk_score"].max()),
                "event_count": int(len(group)),
                "first_seen": group["timestamp"].min(),
                "last_seen": group["timestamp"].max(),
                "technique_id": highest["technique_id"],
                "technique": highest["technique"],
                "status": "New",
                "owner": "Unassigned",
            }
        )
    result = pd.DataFrame(rows, columns=INCIDENT_COLUMNS)
    return result.sort_values(["max_risk", "event_count"], ascending=False).reset_index(drop=True)
