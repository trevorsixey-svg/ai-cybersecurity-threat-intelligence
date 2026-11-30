# REST API

Start the local service:

    uvicorn sentinel_ai.api:app --host 127.0.0.1 --port 8000

Interactive OpenAPI documentation is available at /docs.

## Endpoints

- GET /health — service status and data-mode notice.
- GET /mitre — technique mapping catalogue.
- POST /detect — score one authorised or synthetic network-flow record.

## Example request

    curl -X POST http://127.0.0.1:8000/detect \
      -H "Content-Type: application/json" \
      -d '{"src_ip":"198.51.100.20","dst_ip":"203.0.113.10","dst_port":22,"protocol":"TCP","service":"SSH","failed_logins":8,"dst_reputation":0.92,"is_tls":0}'

The response includes risk score, predicted family, severity, rule evidence, IOC-match status and ATT&CK context. A score is a triage signal, not proof of compromise. The API uses a synthetic IOC feed and a model trained on generated telemetry.


## SaaS dashboard endpoints

- GET /overview — synthetic SOC summary, event trend, severity/family distributions and priority alerts.
- GET /events?limit=100&severity=High&family=brute_force — filtered synthetic telemetry.
- GET /incidents?limit=100 — grouped synthetic incident records.
- GET /iocs — generated synthetic indicator feed.
- POST /detect — score one supplied synthetic or authorised flow record.
- GET /mitre — technique mappings and investigative context.

The dashboard endpoints operate on a deterministic synthetic scenario. They are not connected to a live packet sensor or external threat feed.


## Persistent SOC management endpoints

Mutating endpoints are disabled unless SENTINEL_ALLOW_MUTATIONS=true is explicitly configured in a trusted environment. They are local single-workspace demonstration features and are not multi-user or role-scoped.

- GET /incidents?status=Investigating&owner=analyst — filter incident queue by lifecycle or owner.
- GET /incidents/{incident_id} — retrieve case details and analyst notes.
- PATCH /incidents/{incident_id} — update status and assigned analyst.
- POST /incidents/{incident_id}/notes — add an analyst note to the case history.
- GET /rules — list custom declarative rules and supported feature/operator values.
- POST /rules — create a safe rule using an allowlisted feature and comparator.
- PATCH /rules/{rule_id} — enable or disable a custom rule.
- DELETE /rules/{rule_id} — delete a custom rule.
- GET /settings — retrieve the composite alert threshold and local configuration counts.
- PATCH /settings — update the alert threshold (0 to 1).
- POST /iocs — register an analyst-managed IPv4 or IPv6 indicator.
- DELETE /iocs/{ioc_id} — delete an analyst-managed indicator.
- GET /topology?limit=350 — directed source/destination relationship graph data.
- GET /mitre/coverage — alert counts by mapped ATT&CK technique.
- POST /telemetry/ingest — score and persist 1–500 normalised flow records supplied by an authorised integration.

### Authorised telemetry payload

The endpoint accepts an object with an events array. Each record uses the same fields as POST /detect. The endpoint is an ingestion interface, not a packet sensor or active scanner. Only submit records that the organisation is authorised to process.

### Local configuration

Copy .env.example to .env. Set SENTINEL_ALLOW_MUTATIONS=true only for trusted local development. Keep it false on public deployments until authentication, access controls and tenant isolation are implemented.
