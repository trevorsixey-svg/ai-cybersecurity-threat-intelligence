"use client";

import { useEffect, useState } from "react";
import { Plus, RefreshCw, Trash2 } from "lucide-react";
import { apiRequest } from "@/lib/api";

type Data = Record<string, any>;

export default function IOCManager() {
  const [items, setItems] = useState<Data[]>([]);
  const [mutationsEnabled, setMutationsEnabled] = useState(false);
  const [indicator, setIndicator] = useState("198.51.100.250");
  const [category, setCategory] = useState("Analyst supplied indicator");
  const [confidence, setConfidence] = useState(.85);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  async function load() {
    try { const [result, health] = await Promise.all([apiRequest<Data>("iocs"), apiRequest<Data>("health")]); setItems(result.items || []); setMutationsEnabled(Boolean(health.mutations_enabled)); }
    catch (e) { setError(e instanceof Error ? e.message : "Unable to load IOC feed."); }
  }
  useEffect(() => { void load(); }, []);

  async function add() {
    setBusy(true); setError(""); setNotice("");
    try {
      await apiRequest<Data>("iocs", { method: "POST", body: JSON.stringify({ indicator, category, confidence }) });
      await load(); setNotice("Analyst-managed indicator saved and included in subsequent correlations.");
    } catch (e) { setError(e instanceof Error ? e.message : "Unable to add indicator."); }
    finally { setBusy(false); }
  }

  async function remove(id: string) {
    setBusy(true); setError(""); setNotice("");
    try { await apiRequest<Data>("iocs/" + encodeURIComponent(id), { method: "DELETE" }); await load(); setNotice("Analyst-managed indicator deleted."); }
    catch (e) { setError(e instanceof Error ? e.message : "Unable to delete indicator."); }
    finally { setBusy(false); }
  }

  return <div>
    <div className="head"><div><div className="kicker">04 / INDICATOR INTELLIGENCE</div><div className="title">IOC intelligence management</div><div className="copy">Review the generated lab feed and maintain analyst-supplied IPv4 or IPv6 indicators for subsequent flow correlation.</div></div><button className="ghost" onClick={load}><RefreshCw size={12}/>Refresh</button></div>
    <div className="notice" style={{ marginBottom: 12 }}>Generated indicators are synthetic. Analyst-managed indicators are supplied by the user; no external threat-intelligence enrichment provider is connected.</div>
    {!mutationsEnabled && <div className="notice" style={{ marginBottom: 11 }}>IOC management is read-only on this deployment. Enable SENTINEL_ALLOW_MUTATIONS only in a trusted local workspace.</div>}
    {error && <div className="notice error" style={{ marginBottom: 11 }}>{error}</div>}
    {notice && <div className="notice" style={{ marginBottom: 11 }}>{notice}</div>}
    <div className="grid2">
      <section className="panel">
        <div className="panel-head"><div><div className="panel-title">Add analyst-managed indicator</div><div className="panel-sub">IPv4 and IPv6 address correlation</div></div><Plus size={16} color="#49d7e8"/></div>
        <label className="label">IP INDICATOR</label><input className="field" value={indicator} onChange={(event) => setIndicator(event.target.value)}/>
        <label className="label" style={{ marginTop: 10 }}>CATEGORY / ANALYST CONTEXT</label><input className="field" value={category} onChange={(event) => setCategory(event.target.value)}/>
        <label className="label" style={{ marginTop: 10 }}>CONFIDENCE · {(confidence * 100).toFixed(0)}%</label><input type="range" min="0" max="1" step=".01" value={confidence} onChange={(event) => setConfidence(Number(event.target.value))} style={{ width: "100%", accentColor: "#49d7e8" }}/>
        <button className="button" style={{ marginTop: 12 }} onClick={add} disabled={busy || !mutationsEnabled || indicator.trim().length < 7}><Plus size={12}/>Add IOC</button>
      </section>
      <section className="panel">
        <div className="panel-head"><div><div className="panel-title">Registered indicators</div><div className="panel-sub">Synthetic and analyst-managed records</div></div><span className="panel-tag">{items.length} INDICATORS</span></div>
        <div className="table-wrap"><table className="table"><thead><tr><th>INDICATOR</th><th>TYPE</th><th>CONFIDENCE</th><th>SOURCE</th><th></th></tr></thead><tbody>{items.map((item) => <tr key={item.indicator_id}><td style={{ fontFamily: "monospace" }}>{item.indicator}</td><td>{item.indicator_type}</td><td>{(item.confidence * 100).toFixed(0)}%</td><td>{item.is_custom ? "Analyst-managed" : "Synthetic feed"}</td><td>{item.is_custom && <button className="ghost" onClick={() => void remove(item.ioc_id)} disabled={busy || !mutationsEnabled}><Trash2 size={11}/></button>}</td></tr>)}</tbody></table></div>
      </section>
    </div>
  </div>;
}
