"""Deterministic synthetic network telemetry using documentation-only IP ranges."""
from __future__ import annotations

import numpy as np
import pandas as pd

ATTACK_FAMILIES = ["brute_force", "port_scan", "dos", "c2_beaconing", "data_exfiltration"]
FAMILIES = ["normal", *ATTACK_FAMILIES]


def generate_flows(n_events: int = 4200, seed: int = 42) -> pd.DataFrame:
    """Generate synthetic flow records; no live traffic or real IP indicators are used."""
    if n_events < 200:
        raise ValueError("n_events must be at least 200")
    rng = np.random.default_rng(seed)
    families = rng.choice(
        FAMILIES,
        size=n_events,
        p=[0.73, 0.07, 0.07, 0.05, 0.04, 0.04],
    )
    normal_count = int(np.sum(families == "normal"))
    attack_mask = families != "normal"
    source_pool = [f"198.51.100.{value}" for value in range(20, 41)]
    source_ips = np.asarray([f"10.20.0.{value}" for value in rng.integers(2, 250, n_events)], dtype=object)
    source_ips[attack_mask] = rng.choice(source_pool, size=int(attack_mask.sum()))
    destination_ips = np.asarray(
        [f"203.0.113.{value}" for value in rng.integers(2, 250, n_events)],
        dtype=object,
    )
    protocols = rng.choice(["TCP", "UDP", "ICMP"], n_events, p=[0.76, 0.20, 0.04])
    services = rng.choice(["HTTP", "HTTPS", "DNS", "SSH", "OTHER"], n_events)
    dst_ports = rng.choice([53, 80, 123, 443, 8080], n_events)
    data = {
        "event_id": [f"FLOW-{seed:04d}-{index:06d}" for index in range(n_events)],
        "timestamp": pd.Timestamp("2026-11-01", tz="UTC")
        + pd.to_timedelta(rng.integers(0, 30 * 24 * 3600, n_events), unit="s"),
        "src_ip": source_ips,
        "dst_ip": destination_ips,
        "src_port": rng.integers(1024, 65535, n_events),
        "dst_port": dst_ports,
        "protocol": protocols,
        "service": services,
        "duration_ms": rng.lognormal(7.0, 1.0, n_events).astype(int),
        "bytes_out": rng.lognormal(8.0, 1.0, n_events).astype(int),
        "bytes_in": rng.lognormal(8.2, 1.0, n_events).astype(int),
        "packets_out": rng.integers(2, 45, n_events),
        "packets_in": rng.integers(2, 45, n_events),
        "failed_logins": rng.poisson(0.15, n_events),
        "unique_dst_ports_5m": rng.integers(1, 5, n_events),
        "dst_reputation": rng.beta(1.5, 8.0, n_events),
        "periodicity_score": rng.beta(2.0, 5.0, n_events),
        "is_tls": rng.binomial(1, 0.72, n_events),
        "attack_family": families,
    }
    frame = pd.DataFrame(data)
    frame["label"] = (frame["attack_family"] != "normal").astype(int)
    masks = {family: frame["attack_family"].eq(family) for family in ATTACK_FAMILIES}

    mask = masks["brute_force"]
    count = int(mask.sum())
    frame.loc[mask, "failed_logins"] = rng.integers(4, 22, count)
    frame.loc[mask, "dst_port"] = rng.choice([22, 3389, 445], count)
    frame.loc[mask, "service"] = rng.choice(["SSH", "RDP", "SMB"], count)
    frame.loc[mask, "bytes_out"] = rng.integers(250, 4000, count)
    frame.loc[mask, "bytes_in"] = rng.integers(100, 1800, count)
    frame.loc[mask, "dst_reputation"] = rng.uniform(0.55, 1.0, count)

    mask = masks["port_scan"]
    count = int(mask.sum())
    frame.loc[mask, "unique_dst_ports_5m"] = rng.integers(12, 100, count)
    frame.loc[mask, "dst_port"] = rng.integers(1, 65536, count)
    frame.loc[mask, "duration_ms"] = rng.integers(1, 120, count)
    frame.loc[mask, "bytes_out"] = rng.integers(40, 900, count)
    frame.loc[mask, "bytes_in"] = rng.integers(0, 400, count)
    frame.loc[mask, "packets_out"] = rng.integers(1, 7, count)
    frame.loc[mask, "packets_in"] = rng.integers(0, 4, count)

    mask = masks["dos"]
    count = int(mask.sum())
    frame.loc[mask, "bytes_out"] = rng.integers(100_000, 1_800_000, count)
    frame.loc[mask, "packets_out"] = rng.integers(250, 2200, count)
    frame.loc[mask, "duration_ms"] = rng.integers(100, 5000, count)
    frame.loc[mask, "dst_port"] = rng.choice([53, 80, 443], count)
    frame.loc[mask, "dst_reputation"] = rng.uniform(0.25, 0.9, count)

    mask = masks["c2_beaconing"]
    count = int(mask.sum())
    frame.loc[mask, "periodicity_score"] = rng.uniform(0.86, 1.0, count)
    frame.loc[mask, "bytes_out"] = rng.integers(120, 5000, count)
    frame.loc[mask, "bytes_in"] = rng.integers(100, 3500, count)
    frame.loc[mask, "dst_port"] = rng.choice([443, 8443], count)
    frame.loc[mask, "service"] = "HTTPS"
    frame.loc[mask, "is_tls"] = 1

    mask = masks["data_exfiltration"]
    count = int(mask.sum())
    frame.loc[mask, "bytes_out"] = rng.integers(500_000, 3_500_000, count)
    frame.loc[mask, "bytes_in"] = rng.integers(100, 12_000, count)
    frame.loc[mask, "packets_out"] = rng.integers(400, 2600, count)
    frame.loc[mask, "duration_ms"] = rng.integers(3000, 60_000, count)
    frame.loc[mask, "dst_reputation"] = rng.uniform(0.5, 1.0, count)
    frame.loc[mask, "is_tls"] = rng.binomial(1, 0.45, count)

    frame["src_port"] = frame["src_port"].astype(int)
    frame["dst_port"] = frame["dst_port"].astype(int)
    frame["timestamp"] = pd.to_datetime(frame["timestamp"], utc=True)
    frame.attrs["normal_records"] = normal_count
    return frame
