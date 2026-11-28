"""FastAPI interface for defensive network-flow scoring."""
from __future__ import annotations

from datetime import datetime, timezone
from functools import lru_cache

import pandas as pd
from fastapi import FastAPI
from pydantic import BaseModel, Field

from sentinel_ai.data import generate_flows
from sentinel_ai.detection import score_events, train_detector
from sentinel_ai.ioc import build_synthetic_ioc_feed
from sentinel_ai.mitre import MITRE_MAP, enrich_mitre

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
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "data_mode": "synthetic demonstration",
    }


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
            "timestamp": datetime.now(timezone.utc),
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
