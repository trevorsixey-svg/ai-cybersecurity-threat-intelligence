"""Feature engineering shared by training, batch scoring and the REST API."""
from __future__ import annotations

import pandas as pd

FEATURE_COLUMNS = [
    "duration_ms",
    "bytes_out",
    "bytes_in",
    "packets_out",
    "packets_in",
    "failed_logins",
    "unique_dst_ports_5m",
    "dst_reputation",
    "periodicity_score",
    "is_tls",
    "src_port",
    "dst_port",
    "protocol_code",
    "service_code",
]
PROTOCOL_CODES = {"ICMP": 1, "TCP": 6, "UDP": 17}
SERVICE_CODES = {"OTHER": 0, "HTTP": 1, "HTTPS": 2, "DNS": 3, "SSH": 4, "RDP": 5, "SMB": 6}


def feature_matrix(events: pd.DataFrame) -> pd.DataFrame:
    """Convert flow records into a stable numeric feature matrix."""
    required = set(FEATURE_COLUMNS) - {"protocol_code", "service_code"}
    required |= {"protocol", "service"}
    missing = sorted(required - set(events.columns))
    if missing:
        raise ValueError(f"Missing required flow fields: {', '.join(missing)}")
    features = events.copy()
    features["protocol_code"] = features["protocol"].map(PROTOCOL_CODES).fillna(0)
    features["service_code"] = features["service"].map(SERVICE_CODES).fillna(0)
    return features[FEATURE_COLUMNS].astype(float)
