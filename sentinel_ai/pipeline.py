"""End-to-end SOC simulation orchestration."""
from __future__ import annotations

from sentinel_ai.detection import score_events, train_detector
from sentinel_ai.data import generate_flows
from sentinel_ai.incidents import build_incidents
from sentinel_ai.ioc import build_synthetic_ioc_feed
from sentinel_ai.mitre import enrich_mitre


def run_soc_simulation(
    n_events: int = 4200,
    seed: int = 42,
    threshold: float = 0.58,
    custom_rules: list[dict] | None = None,
    extra_iocs: set[str] | None = None,
) -> dict:
    """Generate, score and enrich a complete synthetic security telemetry scenario."""
    flows = generate_flows(n_events, seed)
    detector = train_detector(seed)
    ioc_feed = build_synthetic_ioc_feed(flows)
    scored = score_events(
        flows,
        detector,
        threshold,
        set(ioc_feed["indicator"].astype(str)) | (extra_iocs or set()),
        custom_rules=custom_rules,
    )
    enriched = enrich_mitre(scored)
    incidents = build_incidents(enriched)
    summary = {
        "seed": seed,
        "events": int(len(enriched)),
        "alerts": int(enriched["alert"].sum()),
        "critical_alerts": int(enriched["severity"].eq("Critical").sum()),
        "ioc_matches": int(enriched["ioc_match"].sum()),
        "attack_prevalence": float(enriched["label"].mean()),
        "threshold": threshold,
        "model_metrics": detector["metrics"],
        "incident_count": int(len(incidents)),
        "synthetic_data": True,
    }
    return {
        "events": enriched,
        "ioc_feed": ioc_feed,
        "incidents": incidents,
        "model_metrics": detector["metrics"],
        "feature_importance": detector["feature_importance"],
        "summary": summary,
    }
