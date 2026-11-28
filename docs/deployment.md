# Streamlit and local API deployment

## Streamlit Community Cloud

1. Connect the public GitHub repository.
2. Select branch main.
3. Set the main file path to app.py.
4. Use Python 3.11 or a compatible supported runtime.
5. No secrets, paid APIs, databases or cloud gateways are required.

The initial dashboard uses a few thousand synthetic flow records and CPU-compatible scikit-learn models. Model training is cached per process. If the host has strict resource limits, reduce the event count in the sidebar.

## Local FastAPI

Install requirements and run:

    uvicorn sentinel_ai.api:app --host 127.0.0.1 --port 8000

For local development, bind to loopback. Do not expose the demonstration API publicly without authentication, rate limiting, transport security and operational hardening.
