# SENTINEL AI — Cybersecurity Threat Intelligence Platform


> **Public access verified:** The live Streamlit application was opened successfully in an unauthenticated browser session on 2 December 2026.
<p>
  <a href="https://github.com/trevorsixey-svg/ai-cybersecurity-threat-intelligence/actions"><img src="https://github.com/trevorsixey-svg/ai-cybersecurity-threat-intelligence/actions/workflows/ci.yml/badge.svg" alt="SENTINEL Python CI"></a>
  <a href="https://github.com/trevorsixey-svg/ai-cybersecurity-threat-intelligence/actions/workflows/frontend.yml"><img src="https://github.com/trevorsixey-svg/ai-cybersecurity-threat-intelligence/actions/workflows/frontend.yml/badge.svg" alt="SENTINEL Frontend CI"></a>
  <img src="https://img.shields.io/badge/Frontend-Next.js%20%2B%20React-111827?style=flat-square&logo=nextdotjs" alt="Next.js frontend">
</p>

<p>
  <a href="https://ai-cybersecurity-threat-intelligence-i6okpmivokind23ewlfcey.streamlit.app/"><img src="https://img.shields.io/badge/Live%20App-Public%20Verified-16877F?style=flat-square&logo=streamlit&logoColor=white" alt="SENTINEL AI public Streamlit application"></a>
</p>

An explainable, defensive security analytics workbench for synthetic network telemetry. SENTINEL AI combines supervised intrusion classification, unsupervised anomaly detection, transparent detection rules, synthetic indicator-of-compromise (IOC) correlation, MITRE ATT&CK mapping and an incident-investigation workflow.

> **Research and portfolio demonstrator.** All telemetry and threat-intelligence indicators are synthetic. The application does not inspect live networks, perform active scanning, block traffic or provide operational incident-response instructions. Model scores are triage signals, not proof of compromise.

## Capabilities

- Synthetic network-flow generator with normal and attack-labelled scenarios.
- Supervised Random Forest classification and unsupervised Isolation Forest anomaly scoring.
- Transparent rule-based detections and a configurable composite risk score.
- IOC correlation against a clearly labelled synthetic threat feed.
- MITRE ATT&CK technique mapping for defensive investigation context.
- SOC command centre, source-IP/severity/family/protocol/risk/IOC threat-hunting filters, event-level evidence drill-down, persistent incident lifecycle and analyst notes.
- Analyst-managed IPv4/IPv6 IOC records, custom declarative detection rules and configurable alert thresholds.
- Network relationship topology, MITRE ATT&CK alert-coverage summaries and authorised normalised-flow ingestion API.
- FastAPI endpoints for health checks, flow scoring, IOC lookup and ATT&CK mappings.
- Downloadable CSV/JSON reports, reproducible seeds and automated tests.

## Architecture

```text
Synthetic network-flow generator
          |
          v
Feature validation and engineering
          |
          +--------------------+--------------------+
          |                    |                    |
   Random Forest         Isolation Forest      Detection rules
   classification       anomaly scoring        transparent logic
          |                    |                    |
          +------------- Risk fusion ---------------+
                               |
                     Synthetic IOC correlation
                               |
                    MITRE ATT&CK enrichment
                               |
                     Incident prioritisation
                               |
              Streamlit SOC workbench / FastAPI
```

## Quick start

Requires Python 3.11 or newer.

### Windows PowerShell

```powershell
git clone https://github.com/trevorsixey-svg/ai-cybersecurity-threat-intelligence.git
cd ai-cybersecurity-threat-intelligence
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
Copy-Item .env.example .env
# For trusted local testing only, set SENTINEL_ALLOW_MUTATIONS=true in .env
python -m pytest -q
streamlit run app.py
```

### macOS / Linux

```bash
git clone https://github.com/trevorsixey-svg/ai-cybersecurity-threat-intelligence.git
cd ai-cybersecurity-threat-intelligence
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
cp .env.example .env
# For trusted local testing only, set SENTINEL_ALLOW_MUTATIONS=true in .env
python -m pytest -q
streamlit run app.py
```

Run the API separately:

```bash
uvicorn sentinel_ai.api:app --host 127.0.0.1 --port 8000
```

Interactive API documentation is available at `http://127.0.0.1:8000/docs`.

## SOC workbench

The dashboard provides:
1. **Command centre** — event volume, alert severity, attack-family distribution and time trends.
2. **Threat hunting** — filter network events by protocol, source, destination, score and detection family.
3. **Incident queue** — inspect cases and update synthetic case status.
4. **IOC intelligence** — review synthetic indicators and matched telemetry.
5. **ATT&CK coverage** — inspect technique mappings and detection evidence.
6. **Methodology & exports** — review model metrics, limitations and export reports.


## Premium SaaS frontend

A dedicated Next.js application is available in **frontend/**. It provides a full SOC command centre while retaining the existing Python detection pipeline and FastAPI service as the analytical backend.

### Local development

Start the API from the repository root:

    python -m pip install -r requirements-dev.txt
    uvicorn sentinel_ai.api:app --reload --host 127.0.0.1 --port 8000

In a second terminal:

    cd frontend
    npm install
    cp .env.example .env.local
    npm run dev

Open http://localhost:3000. Set SENTINEL_API_URL in frontend/.env.local to the FastAPI base URL. The Next.js server proxies requests. Case management, rule changes, IOC changes and telemetry intake require SENTINEL_ALLOW_MUTATIONS=true in a trusted local backend environment.

### Production deployment

Deploy frontend/ as a separate Next.js application. Use frontend as the deployment root directory and configure SENTINEL_API_URL to the HTTPS FastAPI service URL. See frontend/README.md.

The Streamlit SOC workbench remains available as the original analytical reference interface.

## Detection methodology

The supervised model learns from a seeded synthetic labelled dataset. The anomaly detector is fitted only on generated benign training flows. Rule detections remain separately visible so investigators can distinguish model output from deterministic logic. A composite score combines calibrated-in-scope model probability, anomaly percentile and rule evidence; it is a demonstration prioritisation score and is not a calibrated production probability.

All evaluation metrics are measured on a held-out synthetic test split. The data generator intentionally creates learnable patterns to exercise the pipeline. Results must not be interpreted as expected real-world detection performance.

## API examples

```bash
curl http://127.0.0.1:8000/health
```

```bash
curl -X POST http://127.0.0.1:8000/detect \
  -H "Content-Type: application/json" \
  -d '{"src_ip":"198.51.100.20","dst_ip":"203.0.113.10","src_port":51515,"dst_port":22,"protocol":"TCP","duration_ms":150,"bytes_out":1800,"bytes_in":120,"packets_out":18,"packets_in":2,"failed_logins":8,"dst_reputation":0.92,"periodicity_score":0.1,"is_tls":false}'
```

## Engineering checks

Run the backend quality checks locally:

```bash
python -m pytest --cov=sentinel_ai --cov-report=term-missing -q
ruff check .
python -m pip check
```

GitHub Actions runs the Python checks on Python 3.11, 3.12 and 3.13, with separate CodeQL analysis for Python, JavaScript/TypeScript and workflow code. Backend coverage is measured against the `sentinel_ai/` package; the root `app.py` file is the Streamlit presentation entry point and is intentionally outside the Python backend coverage denominator. Resource warnings are treated as test failures to catch unclosed resources.

## Responsible-use boundaries

- Synthetic records use documentation-only IP ranges (RFC 5737).
- No live packet capture, active scanning, exploit execution or blocking actions are implemented.
- The IOC feed is synthetic and is not connected to commercial or public threat feeds.
- ATT&CK mappings provide investigative context and are not claims of confirmed adversary attribution.
- Do not upload real network telemetry, personal information or confidential security logs to the public demo.

## Project structure

See [architecture](docs/architecture.md), [detection methodology](docs/methodology.md), [MITRE mapping notes](docs/mitre-mapping.md), [evaluation plan](docs/evaluation.md) and [deployment guide](docs/deployment.md).

## Licence

MIT. See [LICENSE](LICENSE).


## Streamlit Community Cloud deployment

This repository includes a root-level `app.py` entry point and `requirements.txt`. Use the Deploy to Streamlit Cloud link above, select the `main` branch and `app.py` as the app entry point. The deployment uses synthetic demonstration data. Review the privacy and responsible-use notes before sharing the public URL.
