import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient

from sentinel_ai.api import app
from sentinel_ai.data import generate_flows
from sentinel_ai.detection import score_events, train_detector
from sentinel_ai.features import feature_matrix
from sentinel_ai.graph import build_communication_graph
from sentinel_ai.incidents import build_incidents
from sentinel_ai.ioc import build_synthetic_ioc_feed, correlate_iocs
from sentinel_ai.mitre import MITRE_MAP, enrich_mitre
from sentinel_ai.pipeline import run_soc_simulation

client = TestClient(app)


def test_synthetic_flows_are_reproducible():
    pd.testing.assert_frame_equal(generate_flows(500, 19), generate_flows(500, 19))


def test_synthetic_addresses_use_documentation_ranges():
    flows = generate_flows(500, 4)
    assert flows["dst_ip"].str.startswith("203.0.113.").all()
    prefixes = set(flows.loc[flows["label"].eq(1), "src_ip"].str.split(".").str[:3].str.join("."))
    assert prefixes.issubset({"198.51.100"})


def test_feature_matrix_has_stable_numeric_schema():
    features = feature_matrix(generate_flows(400, 8))
    assert features.shape == (400, 14)
    assert all(np.issubdtype(dtype, np.number) for dtype in features.dtypes)


def test_feature_matrix_rejects_missing_fields():
    with pytest.raises(ValueError, match="Missing required"):
        feature_matrix(pd.DataFrame({"protocol": ["TCP"], "service": ["HTTPS"]}))


def test_synthetic_ioc_feed_correlates_source_addresses():
    flows = generate_flows(700, 10)
    feed = build_synthetic_ioc_feed(flows)
    correlated = correlate_iocs(flows, feed)
    assert not feed.empty
    assert correlated["ioc_match"].any()
    assert set(feed["indicator"]).issubset(set(flows["src_ip"]))


def test_detector_scores_are_bounded_and_explainable():
    flows = generate_flows(350, 11)
    scored = score_events(flows, train_detector(11), threshold=0.55)
    assert scored["risk_score"].between(0, 1).all()
    assert scored["attack_probability"].between(0, 1).all()
    assert scored["anomaly_score"].between(0, 1).all()
    assert {"rule_reasons", "severity", "predicted_family", "alert"}.issubset(scored.columns)


def test_mitre_mapping_covers_simulated_attack_families():
    assert set(MITRE_MAP) == {"brute_force", "port_scan", "dos", "c2_beaconing", "data_exfiltration"}
    enriched = enrich_mitre(pd.DataFrame({"predicted_family": ["brute_force", "port_scan", "normal"]}))
    assert enriched.loc[0, "technique_id"] == "T1110"
    assert enriched.loc[1, "technique_id"] == "T1046"
    assert enriched.loc[2, "tactic"] == "Unmapped / likely benign"


def test_incident_grouping_and_case_defaults():
    flows = generate_flows(500, 13)
    scored = score_events(flows, train_detector(13), threshold=0.2)
    feed = build_synthetic_ioc_feed(flows)
    scored["ioc_match"] = scored["src_ip"].isin(set(feed["indicator"]))
    cases = build_incidents(enrich_mitre(scored))
    assert not cases.empty
    assert cases["incident_id"].is_unique
    assert set(cases["status"]) == {"New"}
    assert cases["max_risk"].between(0, 1).all()


def test_network_graph_contains_directed_flow_edges():
    flows = generate_flows(350, 21)
    scored = score_events(flows, train_detector(21))
    graph = build_communication_graph(scored, max_edges=20)
    assert graph.number_of_edges() <= 20
    assert graph.number_of_nodes() > 0


def test_end_to_end_soc_pipeline_returns_required_outputs():
    result = run_soc_simulation(n_events=500, seed=23, threshold=0.55)
    assert len(result["events"]) == 500
    assert {"events", "ioc_feed", "incidents", "model_metrics", "summary"}.issubset(result)
    assert result["summary"]["synthetic_data"] is True
    assert result["model_metrics"]["roc_auc"] >= 0.5


def test_invalid_event_count_and_threshold_are_rejected():
    with pytest.raises(ValueError):
        generate_flows(100)
    with pytest.raises(ValueError):
        score_events(generate_flows(250, 24), train_detector(24), threshold=1.5)


def test_api_health_and_mitre_endpoints():
    assert client.get("/health").json()["data_mode"] == "synthetic demonstration"
    assert "T1110" in str(client.get("/mitre").json())


def test_api_detect_endpoint_returns_triage_fields():
    response = client.post("/detect", json={
        "src_ip": "198.51.100.20", "dst_ip": "203.0.113.10",
        "dst_port": 22, "protocol": "TCP", "service": "SSH",
        "failed_logins": 8, "dst_reputation": 0.92, "is_tls": 0,
    })
    assert response.status_code == 200
    body = response.json()
    assert 0 <= body["risk_score"] <= 1
    assert body["severity"] in {"Low", "Medium", "High", "Critical"}
    assert "mitre" in body and "disclaimer" in body



def test_api_dashboard_endpoints_return_synthetic_soc_data():
    overview_response = client.get("/overview")
    assert overview_response.status_code == 200
    overview = overview_response.json()
    assert overview["synthetic_data"] is True
    assert overview["summary"]["events"] == 4200
    assert "severity_distribution" in overview
    assert "family_distribution" in overview

    events_response = client.get("/events?limit=12&severity=High")
    assert events_response.status_code == 200
    events = events_response.json()
    assert events["total"] >= len(events["items"])
    assert len(events["items"]) <= 12
    assert all(item["severity"] == "High" for item in events["items"])

    incidents_response = client.get("/incidents?limit=5")
    assert incidents_response.status_code == 200
    assert len(incidents_response.json()["items"]) <= 5

    iocs_response = client.get("/iocs")
    assert iocs_response.status_code == 200
    assert iocs_response.json()["total"] > 0
