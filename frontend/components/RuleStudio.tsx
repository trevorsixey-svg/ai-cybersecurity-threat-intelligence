"use client";

import { useEffect, useState } from "react";
import { Plus, RefreshCw, Save, Shield, Trash2 } from "lucide-react";
import { apiRequest } from "@/lib/api";

type Data = Record<string, any>;

export default function RuleStudio() {
  const [rules, setRules] = useState<Data[]>([]);
  const [features, setFeatures] = useState<string[]>([]);
  const [operators, setOperators] = useState<string[]>([]);
  const [threshold, setThreshold] = useState(.58);
  const [mutationsEnabled, setMutationsEnabled] = useState(false);
  const [name, setName] = useState("Repeated SSH authentication failures");
  const [feature, setFeature] = useState("failed_logins");
  const [operator, setOperator] = useState("gte");
  const [value, setValue] = useState("6");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  async function load() {
    setError("");
    try {
      const [ruleData, settings] = await Promise.all([apiRequest<Data>("rules"), apiRequest<Data>("settings")]);
      setRules(ruleData.rules || []);
      setFeatures(ruleData.available_features || []);
      setOperators(ruleData.available_operators || []);
      setThreshold(settings.alert_threshold);
      setMutationsEnabled(Boolean(settings.mutations_enabled));
    } catch (e) { setError(e instanceof Error ? e.message : "Unable to load detection configuration."); }
  }
  useEffect(() => { void load(); }, []);

  async function createRule() {
    setBusy(true); setError(""); setNotice("");
    try {
      const numeric = ["src_port","dst_port","duration_ms","bytes_out","bytes_in","packets_out","packets_in","failed_logins","unique_dst_ports_5m","dst_reputation","periodicity_score","is_tls"].includes(feature);
      await apiRequest<Data>("rules", {
        method: "POST",
        body: JSON.stringify({ name, feature, operator, value: numeric ? Number(value) : value, enabled: true })
      });
      await load(); setNotice("Custom detection rule saved and activated.");
    } catch (e) { setError(e instanceof Error ? e.message : "Unable to create detection rule."); }
    finally { setBusy(false); }
  }

  async function toggleRule(rule: Data) {
    setBusy(true); setError(""); setNotice("");
    try { await apiRequest<Data>("rules/" + encodeURIComponent(rule.rule_id), { method: "PATCH", body: JSON.stringify({ enabled: !rule.enabled }) }); await load(); }
    catch (e) { setError(e instanceof Error ? e.message : "Unable to update rule."); }
    finally { setBusy(false); }
  }

  async function deleteRule(ruleId: string) {
    setBusy(true); setError(""); setNotice("");
    try { await apiRequest<Data>("rules/" + encodeURIComponent(ruleId), { method: "DELETE" }); await load(); setNotice("Detection rule deleted."); }
    catch (e) { setError(e instanceof Error ? e.message : "Unable to delete rule."); }
    finally { setBusy(false); }
  }

  async function saveThreshold() {
    setBusy(true); setError(""); setNotice("");
    try { await apiRequest<Data>("settings", { method: "PATCH", body: JSON.stringify({ alert_threshold: threshold }) }); setNotice("Alert threshold saved. New SOC scenarios use this threshold."); }
    catch (e) { setError(e instanceof Error ? e.message : "Unable to save threshold."); }
    finally { setBusy(false); }
  }

  return <div>
    <div className="head"><div><div className="kicker">07 / DETECTION ENGINEERING</div><div className="title">Detection rule studio</div><div className="copy">Create safe declarative rules, enable or disable them and configure the composite alert threshold. No user-supplied code is executed.</div></div><button className="ghost" onClick={load}><RefreshCw size={12}/>Refresh</button></div>
    {!mutationsEnabled && <div className="notice" style={{ marginBottom: 11 }}>Rule and threshold changes are disabled on this deployment. Enable SENTINEL_ALLOW_MUTATIONS only for trusted local development.</div>}
    {error && <div className="notice error" style={{ marginBottom: 11 }}>{error}</div>}
    {notice && <div className="notice" style={{ marginBottom: 11 }}>{notice}</div>}
    <div className="grid2">
      <section className="panel">
        <div className="panel-head"><div><div className="panel-title">Create custom rule</div><div className="panel-sub">Allowed fields and comparison operators are validated by the API</div></div><Plus size={16} color="#48d5e5"/></div>
        <label className="label">RULE NAME</label><input className="field" value={name} onChange={(event) => setName(event.target.value)}/>
        <div className="formgrid" style={{ marginTop: 11 }}>
          <div><label className="label">FEATURE</label><select className="field" value={feature} onChange={(event) => setFeature(event.target.value)}>{features.map((item) => <option key={item}>{item}</option>)}</select></div>
          <div><label className="label">OPERATOR</label><select className="field" value={operator} onChange={(event) => setOperator(event.target.value)}>{operators.map((item) => <option key={item}>{item}</option>)}</select></div>
        </div>
        <label className="label" style={{ marginTop: 11 }}>COMPARISON VALUE</label><input className="field" value={value} onChange={(event) => setValue(event.target.value)}/>
        <button className="button" style={{ marginTop: 13 }} onClick={createRule} disabled={busy || !mutationsEnabled || name.trim().length < 4 || !value.trim()}><Plus size={12}/>Create rule</button>
      </section>
      <section className="panel">
        <div className="panel-head"><div><div className="panel-title">Alert threshold</div><div className="panel-sub">Composite risk threshold for synthetic SOC scenarios and API scoring</div></div><Shield size={16} color="#48d5e5"/></div>
        <div className="metric-value">{(threshold * 100).toFixed(0)}%</div>
        <input type="range" min="0" max="1" step=".01" value={threshold} onChange={(event) => setThreshold(Number(event.target.value))} style={{ width: "100%", accentColor: "#49d7e8", marginTop: 15 }}/>
        <div className="notice" style={{ marginTop: 12 }}>Lower thresholds increase alert volume; higher thresholds reduce sensitivity. Validate any change against representative authorised data before operational use.</div>
        <button className="button" style={{ marginTop: 13 }} onClick={saveThreshold} disabled={busy || !mutationsEnabled}><Save size={12}/>Save threshold</button>
      </section>
    </div>
    <section className="panel" style={{ marginTop: 13 }}>
      <div className="panel-head"><div><div className="panel-title">Custom rule library</div><div className="panel-sub">Rules are stored in SQLite and applied to subsequent detection runs</div></div><span className="panel-tag">{rules.length} RULES</span></div>
      <div className="table-wrap"><table className="table"><thead><tr><th>RULE</th><th>CONDITION</th><th>VALUE</th><th>STATUS</th><th>ACTION</th></tr></thead><tbody>{rules.map((rule) => <tr key={rule.rule_id}><td>{rule.name}</td><td>{rule.feature} {rule.operator}</td><td>{String(rule.value)}</td><td>{rule.enabled ? <span className="pill low">ENABLED</span> : <span className="pill medium">DISABLED</span>}</td><td><button className="ghost" onClick={() => void toggleRule(rule)} disabled={busy || !mutationsEnabled}>{rule.enabled ? "Disable" : "Enable"}</button> <button className="ghost" onClick={() => void deleteRule(rule.rule_id)} disabled={busy || !mutationsEnabled}><Trash2 size={11}/></button></td></tr>)}</tbody></table></div>
      {!rules.length && <div className="empty">No custom rules configured. Create a rule to extend the built-in explainable detection checks.</div>}
    </section>
    <div className="notice" style={{ marginTop: 12 }}>Rule and threshold changes are shared by this local demonstration workspace. Authentication and per-organisation configuration are not yet implemented.</div>
  </div>;
}
