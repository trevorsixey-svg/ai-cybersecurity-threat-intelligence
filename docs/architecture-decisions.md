# Architecture decision records

## ADR-001: CPU-first model stack

**Decision:** Use scikit-learn Random Forest and Isolation Forest in version 1.0.

**Reason:** The portfolio demonstration should run on modest hardware and free Streamlit hosting without a GPU or paid cloud resources.

**Trade-off:** The models are suitable for demonstrating the pipeline but do not represent a production-grade network detection stack.

## ADR-002: Synthetic telemetry

**Decision:** Generate all initial records locally with fixed seeds and documentation-only IP ranges.

**Reason:** This makes the demo reproducible, safe to host publicly and independent of confidential datasets.

**Trade-off:** Results demonstrate software behaviour, not real network generalisation.

## ADR-003: Separate model, rule and IOC evidence

**Decision:** Preserve classifier probability, anomaly score, rule reasons and IOC matches as separate fields before risk fusion.

**Reason:** Analysts can inspect why an event was prioritised and avoid treating a composite score as an opaque verdict.

## ADR-004: Streamlit plus FastAPI

**Decision:** Provide a Streamlit analyst workbench and a separate FastAPI scoring interface.

**Reason:** The portfolio demonstrates both interactive analytics and service-oriented backend design.
