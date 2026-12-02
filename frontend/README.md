# SENTINEL AI — Premium SOC Frontend

Dedicated Next.js security operations interface for the defensive synthetic-telemetry platform. The Python detection pipeline and FastAPI service remain the source of truth.

## Deployment readiness

The Next.js frontend source is ready and its GitHub type-check/production-build workflow passes. A public frontend URL has not yet been configured. To deploy, open [Vercel New Project](https://vercel.com/new), import this existing GitHub repository, set the Root Directory to `frontend`, and use the Next.js framework preset.

Set the production environment variable `SENTINEL_API_URL` to the base URL of the separately hosted HTTPS FastAPI service. The API must be deployed and its `/health` endpoint verified before the frontend can provide live data. Do not use the Streamlit application URL as the API URL.

Before exposing the API publicly, add request rate limits, restrict mutation/upload endpoints for the public demo, and choose a persistence strategy. The current backend uses SQLite and does not provide authenticated user accounts; a free host's ephemeral filesystem may lose saved state after a restart.

## Local run

From the repository root:

    python -m pip install -r requirements-dev.txt
    uvicorn sentinel_ai.api:app --reload --host 127.0.0.1 --port 8000

In another terminal:

    cd frontend
    npm install
    cp .env.example .env.local
    npm run dev

Open http://localhost:3000. Set SENTINEL_API_URL to the FastAPI base URL. The Next.js server proxies requests to avoid browser-side CORS configuration.

## Production deployment

Deploy frontend/ as a Next.js project. Set the deployment root directory to frontend and configure SENTINEL_API_URL to the HTTPS FastAPI service URL. Deploy the Python service separately.

## Workspaces

- SOC command centre with telemetry, severity, attack-family and alert trends.
- Threat hunting with severity and attack-family filters.
- Incident queue with persistent status, assignment and analyst notes.
- Synthetic IOC intelligence.
- MITRE ATT&CK coverage visualisation and investigative context.
- Network relationship topology, custom detection rule studio and authorised telemetry intake.
- Detection lab for scoring a synthetic or authorised sample flow.

## Defensive-use boundary

The platform uses synthetic demonstration telemetry and documentation-only IP ranges. It does not inspect live networks, scan hosts, block traffic or prove compromise. Model outputs are triage signals. Do not upload confidential network data to a public demonstration deployment.


## Threat hunting and event evidence

The SOC command centre includes incident and authorised-ingestion KPIs alongside event, alert and IOC posture. Threat Hunting supports source-IP substring search, severity, attack-family, protocol, minimum-risk and IOC-only filters. Selecting a row opens an event evidence view with composite risk, model attack probability, anomaly score, deterministic rule hits, IOC correlation, network-flow details and mapped ATT&CK context.

The event evidence panel is a triage aid. Model, anomaly and rule signals are distinct indicators and do not prove compromise or establish attribution. CSV exports include the available evidence fields and neutralise formula-leading values.
