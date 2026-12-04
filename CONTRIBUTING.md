# Contributing

## Development process

1. Open an issue describing the defensive analytics or engineering change.
2. Create a focused branch.
3. Add or update tests for data validation, detection rules, model outputs, IOC handling, incident workflows or API behaviour.
4. Update responsible-use, API or methodology documentation when assumptions change.
5. Submit a pull request with test results, evidence and limitations.

## Local validation

Python engine:

```bash
python -m pip install -r requirements-dev.txt
python -m pip check
python -m pytest -q
ruff check .
```

Next.js frontend:

```bash
cd frontend
npm install
npm run typecheck
npm run build
```

## Security and data requirements

- Use synthetic or appropriately licensed public data.
- Never commit credentials, personal information, private indicators or confidential security logs.
- Preserve source provenance and explainable evidence for detections.
- Keep defensive-only boundaries; do not add exploit execution, unauthorised scanning or credential collection.
- Treat model and rule outputs as investigation leads, not proof of compromise.

Pull requests should describe the affected detection logic, tests, data assumptions and operational limitations.
