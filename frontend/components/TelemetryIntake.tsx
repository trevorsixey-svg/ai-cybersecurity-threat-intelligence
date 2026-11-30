"use client";

import { useEffect, useState } from "react";
import { Database, UploadCloud } from "lucide-react";
import { apiRequest } from "@/lib/api";

type Data = Record<string, any>;
const sample = {
  events: [
    {
      src_ip: "198.51.100.250",
      dst_ip: "203.0.113.10",
      src_port: 51515,
      dst_port: 22,
      protocol: "TCP",
      service: "SSH",
      duration_ms: 150,
      bytes_out: 1800,
      bytes_in: 120,
      packets_out: 18,
      packets_in: 2,
      failed_logins: 8,
      unique_dst_ports_5m: 1,
      dst_reputation: 0.92,
      periodicity_score: 0.1,
      is_tls: 0
    }
  ]
};

export default function TelemetryIntake() {
  const [payload, setPayload] = useState(JSON.stringify(sample, null, 2));
  const [result, setResult] = useState<Data | null>(null);
  const [mutationsEnabled, setMutationsEnabled] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function ingest() {
    setBusy(true); setError(""); setResult(null);
    try {
      const parsed = JSON.parse(payload);
      const events = Array.isArray(parsed) ? parsed : parsed.events;
      if (!Array.isArray(events) || events.length < 1 || events.length > 500) {
        throw new Error("Provide an events array containing between 1 and 500 normalised flow records.");
      }
      setResult(await apiRequest<Data>("telemetry/ingest", { method: "POST", body: JSON.stringify({ events }) }));
    } catch (e) { setError(e instanceof Error ? e.message : "Unable to ingest telemetry."); }
    finally { setBusy(false); }
  }

  return <div>
    <div className="head"><div><div className="kicker">09 / AUTHORISED DATA INTAKE</div><div className="title">Telemetry integration gateway</div><div className="copy">Submit batches of normalised flow records from a system you are authorised to connect. SENTINEL scores and retains the returned events for investigation.</div></div><span className="panel-tag">JSON API · MAX 500</span></div>
    <div className="notice" style={{ marginBottom: 12 }}>This endpoint is disabled by default. It is an ingestion interface, not a packet sensor or active network scanner. Only submit telemetry you are authorised to process.</div>
    {!mutationsEnabled && <div className="notice" style={{ marginBottom: 11 }}>Telemetry intake is disabled on this deployment. Enable SENTINEL_ALLOW_MUTATIONS only in a trusted local workspace.</div>}
    {error && <div className="notice error" style={{ marginBottom: 11 }}>{error}</div>}
    <div className="grid2">
      <section className="panel">
        <div className="panel-head"><div><div className="panel-title">Normalised flow batch</div><div className="panel-sub">JSON object with events array, or a raw JSON array</div></div><Database size={16} color="#49d7e8"/></div>
        <textarea className="field" rows={18} value={payload} onChange={(event) => setPayload(event.target.value)} style={{ fontFamily: "monospace", fontSize: 9, lineHeight: 1.55 }}/>
        <button className="button" style={{ marginTop: 12 }} onClick={ingest} disabled={busy || !mutationsEnabled}><UploadCloud size={12}/>{busy ? "Scoring and storing..." : "Validate, score and ingest"}</button>
      </section>
      <section className="panel">
        <div className="panel-head"><div><div className="panel-title">Ingestion result</div><div className="panel-sub">Scored events and alert triage output</div></div></div>
        {result ? <>
          <div className="metrics" style={{ gridTemplateColumns: "repeat(2,minmax(0,1fr))" }}>
            <div className="metric"><div className="metric-label">Ingested records</div><div className="metric-value">{result.ingested}</div></div>
            <div className="metric"><div className="metric-label">Generated alerts</div><div className="metric-value">{result.alerts}</div></div>
          </div>
          <div className="table-wrap" style={{ marginTop: 12 }}><table className="table"><thead><tr><th>EVENT ID</th><th>RISK</th><th>SEVERITY</th><th>FAMILY</th></tr></thead><tbody>{result.events.map((row: Data) => <tr key={row.event_id}><td>{row.event_id}</td><td>{(row.risk_score * 100).toFixed(1)}%</td><td>{row.severity}</td><td>{row.predicted_family}</td></tr>)}</tbody></table></div>
        </> : <div className="empty">After a successful ingestion, the API will show scored events and alert counts here.</div>}
      </section>
    </div>
  </div>;
}
