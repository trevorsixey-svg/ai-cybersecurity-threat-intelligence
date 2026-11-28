# SENTINEL AI architecture

## Processing pipeline

1. **Synthetic telemetry generator** creates benign and labelled attack-family network-flow records using RFC 5737 documentation-only IP ranges.
2. **Feature engineering** maps protocol and service categories into a stable numeric schema.
3. **Supervised classifier** uses a Random Forest to estimate the family of a flow and the probability that it is not benign.
4. **Anomaly detector** uses an Isolation Forest fitted on generated benign training flows.
5. **Transparent rules** surface repeated authentication failures, broad destination-port sweeps, high outbound transfer volume, packet bursts, periodic sessions and high destination-reputation scores.
6. **Risk fusion** combines classifier probability, anomaly score, rule evidence and IOC match into a configurable triage score.
7. **IOC correlation** compares source and destination addresses with a synthetic lab feed.
8. **ATT&CK enrichment** associates predicted activity families with relevant MITRE ATT&CK technique references.
9. **Incident grouping** consolidates alerts by source address and predicted family.
10. **Interfaces** expose a Streamlit SOC workbench and a FastAPI scoring service.

## Module boundaries

- sentinel_ai/data.py: synthetic event generation.
- sentinel_ai/features.py: shared numeric feature schema.
- sentinel_ai/detection.py: model training, scoring and rules.
- sentinel_ai/ioc.py: synthetic indicator feed and matching.
- sentinel_ai/mitre.py: technique mapping.
- sentinel_ai/incidents.py: incident grouping.
- sentinel_ai/graph.py: directed communication graph.
- sentinel_ai/pipeline.py: end-to-end orchestration.
- sentinel_ai/api.py: REST endpoints.
- app.py: analyst-facing workbench.

## Engineering decisions

The first release uses CPU-compatible scikit-learn models to avoid paid infrastructure and heavyweight GPU requirements. The dashboard and API share the same feature transformation and detection functions. Training is cached within the application process. The synthetic dataset is generated locally and no external telemetry is collected.
