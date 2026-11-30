"""FastAPI service for defensive SOC analytics and case workflows."""

from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any, Literal
from uuid import uuid4

import pandas as pd
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from sentinel_ai.data import generate_flows
from sentinel_ai.detection import score_events, train_detector
from sentinel_ai.ioc import build_synthetic_ioc_feed
from sentinel_ai.mitre import MITRE_MAP, enrich_mitre
from sentinel_ai.pipeline import run_soc_simulation
from sentinel_ai.rules import ALLOWED_OPERATORS, ALLOWED_RULE_FEATURES
from sentinel_ai.store import SentinelStore

load_dotenv()

app = FastAPI(
    title="SENTINEL AI Threat Intelligence API",
    description="Defensive scoring of synthetic or authorised network-flow telemetry.",
    version="1.1.0",
)
store = SentinelStore()


class FlowRequest(BaseModel):
    src_ip: str = Field(default="10.20.0.10", description="Synthetic or authorised source address")
    dst_ip: str = Field(default="203.0.113.10", description="Synthetic or authorised destination address")
    src_port: int = Field(default=51515, ge=0, le=65535)
    dst_port: int = Field(default=443, ge=0, le=65535)
    protocol: str = Field(default="TCP", min_length=1, max_length=12)
    service: str = Field(default="HTTPS", min_length=1, max_length=40)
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


class RuleCreateRequest(BaseModel):
    name: str = Field(min_length=4, max_length=80)
    feature: str = Field(min_length=2, max_length=40)
    operator: str = Field(min_length=2, max_length=4)
    value: Any
    enabled: bool = True


class RuleToggleRequest(BaseModel):
    enabled: bool


class SettingsUpdateRequest(BaseModel):
    alert_threshold: float = Field(ge=0, le=1)


class CaseUpdateRequest(BaseModel):
    status: Literal["New", "Triaging", "Investigating", "Escalated", "Resolved", "Closed"] | None = None
    owner: str | None = Field(default=None, max_length=80)


class AnalystNoteRequest(BaseModel):
    author: str = Field(default="Analyst", min_length=2, max_length=80)
    body: str = Field(min_length=3, max_length=5000)


class IOCRequest(BaseModel):
    indicator: str = Field(min_length=7, max_length=45)
    category: str = Field(default="Analyst supplied indicator", min_length=3, max_length=100)
    confidence: float = Field(default=0.75, ge=0, le=1)


class TelemetryBatchRequest(BaseModel):
    events: list[FlowRequest] = Field(min_length=1, max_length=500)


def _mutations_enabled() -> bool:
    return os.getenv("SENTINEL_ALLOW_MUTATIONS", "false").strip().lower() in {
        "1",
        "true",
        "yes",
    }


def _require_mutations() -> None:
    if not _mutations_enabled():
        raise HTTPException(
            status_code=403,
            detail=(
                "SOC mutations are disabled on this deployment. Enable "
                "SENTINEL_ALLOW_MUTATIONS only in a trusted, access-controlled environment."
            ),
        )


@lru_cache(maxsize=1)
def api_context() -> tuple[dict, set[str]]:
    training_flows = generate_flows(6500, 742)
    detector = train_detector(42)
    feed = build_synthetic_ioc_feed(training_flows)
    return detector, set(feed["indicator"].astype(str))


@lru_cache(maxsize=12)
def _cached_soc_context(threshold: float, rules_json: str, extra_iocs: tuple[str, ...]) -> dict:
    return run_soc_simulation(
        n_events=4200,
        seed=42,
        threshold=threshold,
        custom_rules=json.loads(rules_json),
        extra_iocs=set(extra_iocs),
    )


def soc_context() -> dict:
    """Return a cached synthetic SOC scenario keyed by the active local rule settings."""
    rules = store.list_rules(enabled_only=True)
    rules_json = json.dumps(rules, sort_keys=True, default=str)
    extra_iocs = tuple(sorted(store.list_ioc_indicators()))
    return _cached_soc_context(store.get_threshold(), rules_json, extra_iocs)


def _records(frame: pd.DataFrame) -> list[dict]:
    """Convert a dataframe to JSON-safe records, including ISO timestamps and null values."""
    if frame.empty:
        return []
    return json.loads(frame.to_json(orient="records", date_format="iso"))


def _all_events() -> pd.DataFrame:
    base = soc_context()["events"].copy()
    ingested = store.list_ingested_events()
    if ingested:
        extra = pd.DataFrame(ingested)
        base = pd.concat([base, extra], ignore_index=True, sort=False)
        base["timestamp"] = pd.to_datetime(base["timestamp"], utc=True, errors="coerce")
    return base


def _incident_frame() -> pd.DataFrame:
    from sentinel_ai.incidents import build_incidents

    return build_incidents(_all_events())


def _find_incident(incident_id: str) -> dict:
    incidents = _incident_frame()
    match = incidents.loc[incidents["incident_id"].eq(incident_id)]
    if match.empty:
        raise HTTPException(status_code=404, detail="Incident not found.")
    record = match.iloc[0].to_dict()
    persisted = store.get_case(incident_id)
    if persisted:
        record.update(
            {
                "status": persisted["status"],
                "owner": persisted["owner"],
                "updated_at": persisted["updated_at"],
            }
        )
    else:
        record.update({"status": "New", "owner": "Unassigned", "updated_at": None})
    record["notes_count"] = len(store.list_notes(incident_id))
    return record


@app.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "service": "SENTINEL AI",
        "version": "1.1.0",
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "data_mode": "synthetic demonstration",
        "mutations_enabled": _mutations_enabled(),
    }


@app.get("/overview")
def overview() -> dict:
    result = soc_context()
    events = _all_events()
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
    summary = dict(result["summary"])
    summary.update(
        {
            "events": int(len(events)),
            "alerts": int(events["alert"].sum()),
            "critical_alerts": int(events["severity"].eq("Critical").sum()),
            "ioc_matches": int(events["ioc_match"].sum()),
            "incident_count": int(len(_incident_frame())),
            "authorised_ingested_events": int(len(store.list_ingested_events())),
        }
    )
    return {
        "summary": summary,
        "trend": _records(trend),
        "severity_distribution": _records(severity),
        "family_distribution": _records(families),
        "recent_alerts": _records(recent),
        "synthetic_data": True,
    }


@app.get("/events")
def events(
    limit: int = 100,
    severity: str | None = None,
    family: str | None = None,
    protocol: str | None = None,
    min_risk: float = 0.0,
    ioc_only: bool = False,
    source_ip: str | None = None,
) -> dict:
    frame = _all_events()
    if severity and severity.lower() != "all":
        frame = frame.loc[frame["severity"].str.lower() == severity.lower()]
    if family and family.lower() != "all":
        frame = frame.loc[frame["predicted_family"].str.lower() == family.lower()]
    if protocol and protocol.lower() != "all":
        frame = frame.loc[frame["protocol"].str.lower() == protocol.lower()]
    if source_ip:
        frame = frame.loc[frame["src_ip"].astype(str).str.contains(source_ip, case=False, regex=False)]
    frame = frame.loc[frame["risk_score"].ge(max(0.0, min(float(min_risk), 1.0)))]
    if ioc_only:
        frame = frame.loc[frame["ioc_match"]]
    total = len(frame)
    frame = frame.sort_values("timestamp", ascending=False).head(max(1, min(limit, 1000)))
    return {
        "total": int(total),
        "items": _records(frame),
        "synthetic_data": True,
        "authorised_ingested_records": int(len(store.list_ingested_events())),
    }


@app.get("/incidents")
def incidents(
    limit: int = 100,
    status: str | None = None,
    owner: str | None = None,
    severity: str | None = None,
) -> dict:
    frame = _incident_frame()
    rows = frame.to_dict(orient="records")
    for row in rows:
        persisted = store.get_case(row["incident_id"])
        if persisted:
            row.update(
                {
                    "status": persisted["status"],
                    "owner": persisted["owner"],
                    "updated_at": persisted["updated_at"],
                }
            )
        else:
            row.update({"status": "New", "owner": "Unassigned", "updated_at": None})
        row["notes_count"] = len(store.list_notes(row["incident_id"]))
    if status and status.lower() != "all":
        rows = [row for row in rows if row["status"].lower() == status.lower()]
    if owner and owner.lower() != "all":
        rows = [row for row in rows if owner.lower() in row["owner"].lower()]
    if severity and severity.lower() != "all":
        rows = [row for row in rows if row["severity"].lower() == severity.lower()]
    rows.sort(key=lambda row: (row["max_risk"], row["event_count"]), reverse=True)
    return {
        "total": len(rows),
        "items": rows[: max(1, min(limit, 500))],
        "synthetic_data": True,
    }


@app.get("/incidents/{incident_id}")
def incident_detail(incident_id: str) -> dict:
    incident = _find_incident(incident_id)
    return {"incident": incident, "notes": store.list_notes(incident_id)}


@app.patch("/incidents/{incident_id}")
def update_incident(incident_id: str, request: CaseUpdateRequest) -> dict:
    _require_mutations()
    current = _find_incident(incident_id)
    status = request.status or current["status"]
    owner = request.owner.strip() if request.owner is not None else current["owner"]
    if not owner:
        owner = "Unassigned"
    return store.update_case(incident_id, status, owner)


@app.post("/incidents/{incident_id}/notes")
def add_incident_note(incident_id: str, request: AnalystNoteRequest) -> dict:
    _require_mutations()
    _find_incident(incident_id)
    return store.add_note(incident_id, request.author.strip(), request.body.strip())


@app.get("/iocs")
def iocs() -> dict:
    synthetic = _records(soc_context()["ioc_feed"])
    for item in synthetic:
        item["is_custom"] = False
        item["indicator_id"] = item.get("indicator_id", item.get("indicator"))
    custom = store.list_iocs()
    for item in custom:
        item["indicator_id"] = item["ioc_id"]
    items = synthetic + custom
    return {"total": len(items), "items": items, "synthetic_data": True}


@app.post("/iocs")
def create_ioc(request: IOCRequest) -> dict:
    _require_mutations()
    try:
        parsed = ipaddress.ip_address(request.indicator.strip())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Only valid IPv4 or IPv6 indicators are supported.") from exc
    try:
        return store.create_ioc(str(parsed), request.category.strip(), request.confidence)
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=409, detail="This indicator is already registered.") from exc


@app.delete("/iocs/{ioc_id}")
def delete_ioc(ioc_id: str) -> dict:
    _require_mutations()
    if not store.delete_ioc(ioc_id):
        raise HTTPException(status_code=404, detail="Analyst-managed IOC not found.")
    return {"deleted": True, "ioc_id": ioc_id}


@app.get("/mitre")
def mitre_catalog() -> dict:
    return {
        "mappings": MITRE_MAP,
        "notice": "Technique mappings are investigative context, not attribution.",
    }


@app.get("/mitre/coverage")
def mitre_coverage() -> dict:
    frame = _all_events()
    alerts = frame.loc[frame["alert"]]
    counts = alerts.groupby(["predicted_family", "technique_id", "technique"]).size()
    items = []
    for family, mapping in MITRE_MAP.items():
        key = (family, mapping["technique_id"], mapping["technique"])
        items.append(
            {
                "family": family,
                "tactic": mapping["tactic"],
                "technique_id": mapping["technique_id"],
                "technique": mapping["technique"],
                "alert_count": int(counts.get(key, 0)),
                "reference": mapping["url"],
            }
        )
    return {
        "techniques": items,
        "mapped_alerts": int(sum(item["alert_count"] for item in items)),
        "total_alerts": int(len(alerts)),
        "coverage_percent": (
            round(100 * sum(item["alert_count"] > 0 for item in items) / len(items), 1)
            if items else 0.0
        ),
        "synthetic_data": True,
    }


@app.get("/topology")
def network_topology(limit: int = 350) -> dict:
    frame = _all_events().sort_values("risk_score", ascending=False).head(max(1, min(limit, 1000)))
    if frame.empty:
        return {"nodes": [], "edges": [], "synthetic_data": True}
    edges_frame = (
        frame.groupby(["src_ip", "dst_ip"], as_index=False)
        .agg(
            event_count=("event_id", "count"),
            max_risk=("risk_score", "max"),
            alerts=("alert", "sum"),
        )
        .sort_values(["max_risk", "event_count"], ascending=False)
        .head(180)
    )
    node_map: dict[str, dict[str, Any]] = {}
    for edge in edges_frame.to_dict(orient="records"):
        for address, kind in [(edge["src_ip"], "source"), (edge["dst_ip"], "destination")]:
            item = node_map.setdefault(
                address,
                {"id": address, "label": address, "kind": kind, "event_count": 0, "max_risk": 0.0},
            )
            item["event_count"] += int(edge["event_count"])
            item["max_risk"] = max(item["max_risk"], float(edge["max_risk"]))
    return {
        "nodes": list(node_map.values()),
        "edges": [
            {
                "source": row["src_ip"],
                "target": row["dst_ip"],
                "event_count": int(row["event_count"]),
                "max_risk": float(row["max_risk"]),
                "alerts": int(row["alerts"]),
            }
            for row in edges_frame.to_dict(orient="records")
        ],
        "synthetic_data": True,
    }


@app.get("/settings")
def get_settings() -> dict:
    return {
        "alert_threshold": store.get_threshold(),
        "mutations_enabled": _mutations_enabled(),
        "enabled_custom_rules": len(store.list_rules(enabled_only=True)),
        "managed_iocs": len(store.list_iocs(enabled_only=True)),
    }


@app.patch("/settings")
def update_settings(request: SettingsUpdateRequest) -> dict:
    _require_mutations()
    store.set_threshold(request.alert_threshold)
    return get_settings()


@app.get("/rules")
def list_rules() -> dict:
    return {
        "rules": store.list_rules(),
        "available_features": sorted(ALLOWED_RULE_FEATURES),
        "available_operators": sorted(ALLOWED_OPERATORS),
        "mutations_enabled": _mutations_enabled(),
    }


@app.post("/rules")
def create_rule(request: RuleCreateRequest) -> dict:
    _require_mutations()
    if request.feature not in ALLOWED_RULE_FEATURES:
        raise HTTPException(status_code=422, detail="Unsupported detection feature.")
    if request.operator not in ALLOWED_OPERATORS:
        raise HTTPException(status_code=422, detail="Unsupported comparison operator.")
    numeric_features = {
        "src_port", "dst_port", "duration_ms", "bytes_out", "bytes_in",
        "packets_out", "packets_in", "failed_logins", "unique_dst_ports_5m",
        "dst_reputation", "periodicity_score", "is_tls",
    }
    rule = request.model_dump()
    if request.feature in numeric_features:
        try:
            numeric_value = float(request.value)
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=422, detail="This feature requires a numeric rule value.") from exc
        rule["value"] = int(numeric_value) if numeric_value.is_integer() else numeric_value
    elif request.operator in {"gt", "gte", "lt", "lte"}:
        raise HTTPException(status_code=422, detail="Numeric operators require a numeric feature.")
    else:
        rule["value"] = str(request.value)
    return store.create_rule(rule)


@app.patch("/rules/{rule_id}")
def toggle_rule(rule_id: str, request: RuleToggleRequest) -> dict:
    _require_mutations()
    if not store.set_rule_enabled(rule_id, request.enabled):
        raise HTTPException(status_code=404, detail="Detection rule not found.")
    return {"rule_id": rule_id, "enabled": request.enabled}


@app.delete("/rules/{rule_id}")
def delete_rule(rule_id: str) -> dict:
    _require_mutations()
    if not store.delete_rule(rule_id):
        raise HTTPException(status_code=404, detail="Detection rule not found.")
    return {"deleted": True, "rule_id": rule_id}


@app.post("/detect")
def detect_flow(request: FlowRequest) -> dict:
    detector, synthetic_indicators = api_context()
    indicators = synthetic_indicators | set(store.list_ioc_indicators())
    record = request.model_dump()
    record.update(
        {
            "event_id": "API-SIMULATED-REQUEST",
            "timestamp": datetime.now(UTC),
            "label": 0,
            "attack_family": "unknown",
        }
    )
    scored = score_events(
        pd.DataFrame([record]),
        detector,
        store.get_threshold(),
        indicators,
        store.list_rules(enabled_only=True),
    )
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
        "threshold_used": store.get_threshold(),
        "disclaimer": "A model score is a triage signal, not proof of compromise.",
    }


@app.post("/telemetry/ingest")
def ingest_authorised_telemetry(request: TelemetryBatchRequest) -> dict:
    _require_mutations()
    detector, synthetic_indicators = api_context()
    indicators = synthetic_indicators | set(store.list_ioc_indicators())
    records = []
    for item in request.events:
        record = item.model_dump()
        record.update(
            {
                "event_id": "AUTH-" + uuid4().hex[:12].upper(),
                "timestamp": datetime.now(UTC),
                "label": 0,
                "attack_family": "unknown",
                "telemetry_source": "authorised_api_ingest",
            }
        )
        records.append(record)
    scored = score_events(
        pd.DataFrame(records),
        detector,
        store.get_threshold(),
        indicators,
        store.list_rules(enabled_only=True),
    )
    enriched = enrich_mitre(scored)
    result_records = json.loads(enriched.to_json(orient="records", date_format="iso"))
    store.save_ingested_events(result_records)
    alerts = [row for row in result_records if row.get("alert")]
    return {
        "ingested": len(result_records),
        "alerts": len(alerts),
        "events": result_records[:100],
        "note": "Only normalised flow records supplied by an authorised integration are accepted.",
    }
