"""FastAPI interface for defensive network-flow scoring."""
from __future__ import annotations

from datetime import UTC, datetime
import json
from functools import lru_cache

import pandas as pd
from fastapi import FastAPI
from pydantic import BaseModel, Field

from sentinel_ai.data import generate_flows
from sentinel_ai.detection import score_events, train_detector
from sentinel_ai.ioc import build_synthetic_ioc_feed
from sentinel_ai.mitre import MITRE_MAP, enrich_mitre
from sentinel_ai.pipeline import run_soc_simulation

app = FastAPI(
    title="SENTINEL AI Threat Intelligence API",
    description="Defensive scoring of synthetic or authorised network-flow telemetry.",
    version="1.0.0",
)


class FlowRequest(BaseModel):
    src_ip: str = Field(default="10.20.0.10", description="Synthetic or authorised source address")
    dst_ip: str = Field(default="203.0.113.10", description="Synthetic or authorised destination address")
    src_port: int = Field(default=51515, ge=0, le=65535)
    dst_port: int = Field(default=443, ge=0, le=65535)
    protocol: str = Field(default="TCP")
    service: str = Field(default="HTTPS")
    duration_ms: int = Field(default=1200, ge=0)
    bytes_out: int = Field(default=1800, ge=0)
    bytes_in: int = Field(default=2400, ge=0)
    packets_out: int = Field(default=12, ge=0)
    packets_in: int = Field(default=16, ge=0)
    failed_logins: int = Field(default=0, ge=0)
    unique_dst_ports_5m: int = Field(default=1, ge=1)
    dst_reputation: float = Field(default=0.1, ge=0, le=1)
    periodicity_score: float = Field(default=0.2, ge=0, le=1)
    is_tls: int = Field(default=1, ge=0, le=1)


@lru_cache(maxsize=1)
def api_context() -> tuple[dict, set[str]]:
    training_flows = generate_flows(6500, 742)
    detector = train_detector(42)
    feed = build_synthetic_ioc_feed(training_flows)
    return detector, set(feed["indicator"].astype(str))


@app.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "service": "SENTINEL AI",
        "version": "1.0.0",
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "data_mode": "synthetic demonstration",
    }




@lru_cache(maxsize=1)
def soc_context() -> dict:
    """Build one deterministic synthetic SOC dataset for read-only dashboard endpoints."""
    return run_soc_simulation(n_events=4200, seed=42, threshold=0.58)


def _records(frame: pd.DataFrame) -> list[dict]:
    """Convert a dataframe to JSON-safe records, including ISO timestamps and null values."""
    if frame.empty:
        return []
    return json.loads(frame.to_json(orient="records", date_format="iso"))


@app.get("/overview")
def overview() -> dict:
    result = soc_context()
    events = result["events"].copy()
    dated = events.set_index(pd.to_datetime(events["timestamp"], utc=True))
    trend = (
        dated.resample("D")
        .agg(events=("event_id", "count"), alerts=("alert", "sum"))
        .tail(14)
        .reset_index(names="date")
    )
    alerts = events.loc[events["alert"]]
    severity = alerts.groupby("severity").size().rename("count").reset_index()
    families = alerts.groupby("predicted_family").size().rename("count").reset_index()
    recent = alerts.sort_values("risk_score", ascending=False).head(12)
    return {
        "summary": result["summary"],
        "trend": _records(trend),
        "severity_distribution": _records(severity),
        "family_distribution": _records(families),
        "recent_alerts": _records(recent),
        "synthetic_data": True,
    }


@app.get("/events")
def events(limit: int = 100, severity: str | None = None, family: str | None = None) -> dict:
    frame = soc_context()["events"].copy()
    if severity and severity.lower() != "all":
        frame = frame.loc[frame["severity"].str.lower() == severity.lower()]
    if family and family.lower() != "all":
        frame = frame.loc[frame["predicted_family"].str.lower() == family.lower()]
    total = len(frame)
    frame = frame.sort_values("timestamp", ascending=False).head(max(1, min(limit, 500)))
    return {"total": int(total), "items": _records(frame), "synthetic_data": True}


@app.get("/incidents")
def incidents(limit: int = 100) -> dict:
    frame = soc_context()["incidents"].copy()
    total = len(frame)
    frame = frame.sort_values(["max_risk", "event_count"], ascending=False).head(max(1, min(limit, 500)))
    return {"total": int(total), "items": _records(frame), "synthetic_data": True}


@app.get("/iocs")
def iocs() -> dict:
    frame = soc_context()["ioc_feed"].copy()
    return {"total": int(len(frame)), "items": _records(frame), "synthetic_data": True}


@app.get("/mitre")
def mitre_catalog() -> dict:
    return {"mappings": MITRE_MAP, "notice": "Technique mappings are investigative context, not attribution."}


@app.post("/detect")
def detect_flow(request: FlowRequest) -> dict:
    detector, indicators = api_context()
    record = request.model_dump()
    record.update(
        {
            "event_id": "API-SIMULATED-REQUEST",
            "timestamp": datetime.now(UTC),
            "label": 0,
            "attack_family": "unknown",
        }
    )
    scored = score_events(pd.DataFrame([record]), detector, 0.58, indicators)
    enriched = enrich_mitre(scored)
    row = enriched.iloc[0]
    return {
        "event_id": record["event_id"],
        "risk_score": round(float(row["risk_score"]), 4),
        "attack_probability": round(float(row["attack_probability"]), 4),
        "anomaly_score": round(float(row["anomaly_score"]), 4),
        "severity": str(row["severity"]),
        "alert": bool(row["alert"]),
        "ioc_match": bool(row["ioc_match"]),
        "rule_reasons": str(row["rule_reasons"]),
        "predicted_family": str(row["predicted_family"]),
        "mitre": {
            "tactic": str(row["tactic"]),
            "technique_id": str(row["technique_id"]),
            "technique": str(row["technique"]),
            "reference": str(row["technique_url"]),
        },
        "disclaimer": "A model score is a triage signal, not proof of compromise.",
    }
