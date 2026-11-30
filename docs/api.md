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
