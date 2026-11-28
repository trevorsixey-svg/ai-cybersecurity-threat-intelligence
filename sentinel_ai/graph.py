"""Network relationship graph derived from synthetic flow records."""
from __future__ import annotations

import networkx as nx
import pandas as pd


def build_communication_graph(events: pd.DataFrame, max_edges: int = 35) -> nx.DiGraph:
    """Build a directed source-to-destination graph from the most frequent flow pairs."""
    if max_edges < 1:
        raise ValueError("max_edges must be positive")
    pairs = (
        events.groupby(["src_ip", "dst_ip"], as_index=False)
        .agg(events=("event_id", "count"), max_risk=("risk_score", "max"))
        .sort_values(["events", "max_risk"], ascending=False)
        .head(max_edges)
    )
    graph = nx.DiGraph()
    for row in pairs.itertuples(index=False):
        graph.add_node(row.src_ip, role="Source")
        graph.add_node(row.dst_ip, role="Destination")
        graph.add_edge(
            row.src_ip,
            row.dst_ip,
            events=int(row.events),
            risk=float(row.max_risk),
        )
    return graph
