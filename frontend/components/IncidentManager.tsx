"use client";

import { useCallback, useEffect, useState } from "react";
import { ClipboardList, RefreshCw, Save, Send, ShieldCheck } from "lucide-react";
import { apiRequest } from "@/lib/api";

type Data = Record<string, any>;
const statuses = ["New", "Triaging", "Investigating", "Escalated", "Resolved", "Closed"];
const pct = (value?: number) => typeof value === "number" ? (value * 100).toFixed(1) + "%" : "—";

export default function IncidentManager() {
  const [items, setItems] = useState<Data[]>([]);
  const [mutationsEnabled, setMutationsEnabled] = useState(false);
  const [selected, setSelected] = useState("");
  const [detail, setDetail] = useState<Data | null>(null);
  const [status, setStatus] = useState("New");
  const [owner, setOwner] = useState("Unassigned");
  const [author, setAuthor] = useState("Analyst");
  const [note, setNote] = useState("");
  const [filter, setFilter] = useState("All");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const loadItems = useCallback(async () => {
    try {
      const query = filter === "All" ? "" : "?status=" + encodeURIComponent(filter);
      const [result, health] = await Promise.all([apiRequest<Data>("incidents?limit=200" + query), apiRequest<Data>("health")]);
      setMutationsEnabled(Boolean(health.mutations_enabled));
      setItems(result.items || []);
      if (!selected && result.items?.length) setSelected(result.items[0].incident_id);
    } catch (e) { setError(e instanceof Error ? e.message : "Unable to load incident cases."); }
  }, [filter, selected]);

  const loadDetail = useCallback(async (incidentId: string) => {
    if (!incidentId) return;
    try {
      const result = await apiRequest<Data>("incidents/" + encodeURIComponent(incidentId));
      setDetail(result);
      setStatus(result.incident.status);
      setOwner(result.incident.owner);
    } catch (e) { setError(e instanceof Error ? e.message : "Unable to load incident details."); }
  }, []);

  useEffect(() => { void loadItems(); }, [loadItems]);
  useEffect(() => { if (selected) void loadDetail(selected); }, [selected, loadDetail]);

  async function saveCase() {
    if (!selected) return;
    setBusy(true); setError(""); setNotice("");
    try {
      await apiRequest<Data>("incidents/" + encodeURIComponent(selected), {
        method: "PATCH",
        body: JSON.stringify({ status, owner })
      });
      await loadItems(); await loadDetail(selected);
      setNotice("Incident status and assignment saved.");
    } catch (e) { setError(e instanceof Error ? e.message : "Unable to save case."); }
    finally { setBusy(false); }
  }

  async function addNote() {
    if (!selected || note.trim().length < 3) return;
    setBusy(true); setError(""); setNotice("");
    try {
      await apiRequest<Data>("incidents/" + encodeURIComponent(selected) + "/notes", {
        method: "POST",
        body: JSON.stringify({ author, body: note.trim() })
      });
      setNote("");
      await loadDetail(selected);
      setNotice("Analyst note added to the case history.");
    } catch (e) { setError(e instanceof Error ? e.message : "Unable to save analyst note."); }
    finally { setBusy(false); }
  }

  return <div>
    <div className="head"><div><div className="kicker">03 / INCIDENT INVESTIGATION</div><div className="title">Incident case management</div><div className="copy">Assign ownership, manage case lifecycle and retain analyst notes against stable incident identifiers.</div></div><button className="ghost" onClick={() => void loadItems()}><RefreshCw size={12}/>Refresh queue</button></div>
    {!mutationsEnabled && <div className="notice" style={{ marginBottom: 11 }}>Case updates and analyst notes are read-only here. Enable SENTINEL_ALLOW_MUTATIONS only in a trusted local workspace.</div>}
    {error && <div className="notice error" style={{ marginBottom: 11 }}>{error}</div>}
    {notice && <div className="notice" style={{ marginBottom: 11 }}>{notice}</div>}
    <div className="grid2">
      <section className="panel">
        <div className="panel-head"><div><div className="panel-title">Prioritised incident queue</div><div className="panel-sub">Persistent case metadata · generated synthetic detections</div></div><span className="panel-tag">{items.length} CASES</span></div>
        <label className="label">FILTER BY LIFECYCLE</label>
        <select className="field" value={filter} onChange={(event) => setFilter(event.target.value)}><option>All</option>{statuses.map((value) => <option key={value}>{value}</option>)}</select>
        <div className="table-wrap" style={{ marginTop: 11 }}><table className="table"><thead><tr><th>CASE</th><th>SEVERITY</th><th>RISK</th><th>STATUS</th><th>OWNER</th></tr></thead><tbody>{items.map((row) => <tr key={row.incident_id} onClick={() => setSelected(row.incident_id)} style={{ cursor: "pointer", background: selected === row.incident_id ? "rgba(72,213,229,.06)" : undefined }}><td>{row.incident_id}</td><td><span className={"pill " + (row.severity === "Critical" ? "critical" : row.severity === "High" ? "high" : "medium")}>{row.severity}</span></td><td>{pct(row.max_risk)}</td><td>{row.status}</td><td>{row.owner}</td></tr>)}</tbody></table></div>
        {!items.length && <div className="empty">No incidents match this lifecycle filter.</div>}
      </section>

      <section className="panel">
        <div className="panel-head"><div><div className="panel-title">Case investigation</div><div className="panel-sub">Assignment, lifecycle and analyst activity</div></div><ShieldCheck size={16} color="#48d5e5"/></div>
        {detail ? <>
          <div className="panel-tag">{detail.incident.incident_id}</div>
          <div className="metric-value" style={{ fontSize: 27, marginTop: 10 }}>{detail.incident.technique_id || "Unmapped"}</div>
          <div className="panel-sub">{detail.incident.technique} · {detail.incident.predicted_family}</div>
          <div className="formgrid" style={{ marginTop: 14 }}>
            <div><label className="label">CASE STATUS</label><select className="field" value={status} onChange={(event) => setStatus(event.target.value)}>{statuses.map((value) => <option key={value}>{value}</option>)}</select></div>
            <div><label className="label">ASSIGNED ANALYST</label><input className="field" value={owner} onChange={(event) => setOwner(event.target.value)} placeholder="Unassigned"/></div>
          </div>
          <div className="notice" style={{ marginTop: 10 }}>Source: {detail.incident.source_ip} · {detail.incident.event_count} related events · maximum risk {pct(detail.incident.max_risk)}</div>
          <button className="button" style={{ marginTop: 12 }} onClick={saveCase} disabled={busy || !mutationsEnabled}><Save size={12}/>Save case changes</button>
          <div className="panel-head" style={{ marginTop: 18 }}><div><div className="panel-title">Analyst notes</div><div className="panel-sub">Persistent chronological investigation log</div></div><span className="panel-tag">{detail.notes.length} NOTES</span></div>
          <label className="label">AUTHOR LABEL</label><input className="field" value={author} onChange={(event) => setAuthor(event.target.value)}/>
          <label className="label" style={{ marginTop: 9 }}>ADD INVESTIGATION NOTE</label><textarea className="field" rows={3} value={note} onChange={(event) => setNote(event.target.value)} placeholder="Record evidence reviewed, hypotheses and next steps..."/>
          <button className="ghost" style={{ marginTop: 9 }} onClick={addNote} disabled={busy || !mutationsEnabled || note.trim().length < 3}><Send size={12}/>Add note</button>
          <div style={{ marginTop: 12, maxHeight: 220, overflowY: "auto" }}>{detail.notes.map((item: Data) => <div key={item.note_id} className="signal-row"><div className="signal-icon"><ClipboardList size={13}/></div><div><div className="signal-title">{item.author} <span style={{ color: "#6f899d", fontWeight: 400 }}>{new Date(item.created_at).toLocaleString()}</span></div><div className="signal-copy">{item.body}</div></div></div>)}</div>
        </> : <div className="empty">Select an incident to inspect its case details and analyst history.</div>}
      </section>
    </div>
    <div className="notice" style={{ marginTop: 12 }}>Case changes are stored in the local SQLite workspace. Analyst author labels are not authenticated identities; enable mutations only in a trusted environment.</div>
  </div>;
}
