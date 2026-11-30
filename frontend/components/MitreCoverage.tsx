"use client";

import { useEffect, useState } from "react";
import { apiRequest } from "@/lib/api";

type Data = Record<string, any>;

export default function MitreCoverage() {
  const [result, setResult] = useState<Data | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    void apiRequest<Data>("mitre/coverage").then(setResult).catch((e) => setError(e.message));
  }, []);
  return <div>
    <div className="head"><div><div className="kicker">05 / INVESTIGATIVE CONTEXT</div><div className="title">MITRE ATT&CK coverage</div><div className="copy">Technique mapping and alert coverage across the current synthetic and authorised flow workspace.</div></div><span className="panel-tag">ATT&CK CONTEXT</span></div>
    {error && <div className="notice error">{error}</div>}
    {result && <>
      <div className="metrics">
        <div className="metric"><div className="metric-label">Mapped techniques</div><div className="metric-value">{result.techniques.length}</div><div className="metric-note">Reference mappings</div></div>
        <div className="metric"><div className="metric-label">Techniques observed</div><div className="metric-value">{result.techniques.filter((x: Data) => x.alert_count > 0).length}</div><div className="metric-note">With current alert matches</div></div>
        <div className="metric"><div className="metric-label">Mapped alerts</div><div className="metric-value">{result.mapped_alerts.toLocaleString()}</div><div className="metric-note">Alert-family matches</div></div>
        <div className="metric"><div className="metric-label">Technique coverage</div><div className="metric-value">{result.coverage_percent.toFixed(1)}%</div><div className="metric-note">Mapped techniques observed</div></div>
      </div>
      <div className="grid2" style={{ marginTop: 13 }}>{result.techniques.map((item: Data) => <section className="panel" key={item.technique_id}>
        <div className="panel-head"><span className="panel-tag">{item.tactic}</span><span className="pill medium">{item.technique_id}</span></div>
        <div className="panel-title" style={{ fontSize: 14 }}>{item.technique}</div>
        <div className="copy" style={{ marginTop: 6 }}>Detection family: <strong style={{ color: "#aee9ef" }}>{item.family}</strong></div>
        <div className="metric-value" style={{ fontSize: 22 }}>{item.alert_count.toLocaleString()}</div><div className="panel-sub">Related alert records</div>
        <a href={item.reference} target="_blank" rel="noreferrer" style={{ display: "inline-flex", marginTop: 12, color: "#59d8e7", fontSize: 9, textDecoration: "none" }}>Open ATT&CK reference ↗</a>
      </section>)}</div>
    </>}
    <div className="notice" style={{ marginTop: 12 }}>Coverage indicates a mapping between simulated detection families and ATT&CK techniques. It does not prove adversary attribution or confirmed malicious activity.</div>
  </div>;
}
