"""Synthetic indicator-of-compromise feed and correlation."""
from __future__ import annotations

import pandas as pd


def build_synthetic_ioc_feed(events: pd.DataFrame, limit: int = 8) -> pd.DataFrame:
    """Create a lab-only IOC list from synthetic attack source addresses."""
    malicious = events.loc[events["attack_family"].ne("normal")]
    counts = malicious.groupby("src_ip")["event_id"].count().sort_values(ascending=False)
    selected = counts.head(limit)
    rows = []
    for index, (indicator, count) in enumerate(selected.items(), start=1):
        rows.append(
            {
                "indicator_id": f"IOC-SIM-{index:03d}",
                "indicator": indicator,
                "indicator_type": "IPv4",
                "category": "Simulated suspicious source",
                "confidence": round(min(0.99, 0.78 + count / max(len(malicious), 1)), 3),
                "observations_in_lab": int(count),
                "feed_name": "SENTINEL-SYNTHETIC-FEED",
                "source_note": "Generated from synthetic attack scenarios; not an external threat feed",
            }
        )
    return pd.DataFrame(rows)


def correlate_iocs(events: pd.DataFrame, feed: pd.DataFrame) -> pd.DataFrame:
    """Return telemetry rows whose source or destination address matches the lab feed."""
    indicators = set(feed["indicator"].astype(str)) if not feed.empty else set()
    result = events.copy()
    result["ioc_match"] = result["src_ip"].isin(indicators) | result["dst_ip"].isin(indicators)
    return result
