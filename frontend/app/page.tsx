"use client";

import { useCallback,useEffect,useMemo,useState,type ReactNode } from "react";
import {
  Activity,AlertOctagon,AlertTriangle,ArrowUpRight,BarChart3,Bell,BookOpen,CheckCircle2,
  ChevronRight,ClipboardList,Command,Database,Filter,Flame,Globe,LayoutDashboard,Menu,
  Network,RefreshCw,Search,Shield,ShieldAlert,ShieldCheck,Target,Terminal,Wifi,X,Zap
} from "lucide-react";
import {
  Bar,BarChart,CartesianGrid,Cell,Line,LineChart,Pie,PieChart,ResponsiveContainer,
  Tooltip,XAxis,YAxis
} from "recharts";
import { apiRequest } from "@/lib/api";

type Page="Command Centre"|"Threat Hunting"|"Incident Queue"|"IOC Intelligence"|"ATT&CK Matrix"|"Detection Lab";
type Data=Record<string,any>;
type Mode="checking"|"connected"|"demo";
const nav=[
 {label:"Command Centre" as Page,icon:LayoutDashboard,group:"OPERATIONS"},
 {label:"Threat Hunting" as Page,icon:Search,group:"OPERATIONS"},
 {label:"Incident Queue" as Page,icon:ClipboardList,group:"INVESTIGATION"},
 {label:"IOC Intelligence" as Page,icon:Globe,group:"INTELLIGENCE"},
 {label:"ATT&CK Matrix" as Page,icon:Target,group:"INTELLIGENCE"},
 {label:"Detection Lab" as Page,icon:Terminal,group:"ENGINEERING"}
];
const colors=["#49d7e8","#3bd6bd","#f3b45d","#ff7782","#8b9df5","#b2d4e4"];
const riskTone=(severity:string)=>severity==="Critical"?"critical":severity==="High"?"high":severity==="Medium"?"medium":"low";
const pct=(value?:number)=>typeof value==="number"?(value*100).toFixed(1)+"%":"—";

function Heading({kicker,title,copy,action}:{kicker:string;title:string;copy:string;action?:ReactNode}){
 return <div className="head"><div><div className="kicker">{kicker}</div><div className="title">{title}</div><div className="copy">{copy}</div></div>{action}</div>;
}
function Panel({title,sub,tag,children}:{title:string;sub:string;tag?:string;children:ReactNode}){
 return <section className="panel"><div className="panel-head"><div><div className="panel-title">{title}</div><div className="panel-sub">{sub}</div></div>{tag&&<span className="panel-tag">{tag}</span>}</div>{children}</section>;
}
function Metric({label,value,note,icon:Icon,tone="#48d5e5"}:{label:string;value:string;note:string;icon:any;tone?:string}){
 return <div className="metric"><div className="metric-label"><Icon size={13} color={tone}/>{label}</div><div className="metric-value">{value}</div><div className="metric-note">{note}</div></div>;
}
function Severity({value}:{value:string}){return <span className={"pill "+riskTone(value)}>{value.toUpperCase()}</span>;}

export default function SentinelWorkspace(){
 const [page,setPage]=useState<Page>("Command Centre");
 const [mobile,setMobile]=useState(false);
 const [mode,setMode]=useState<Mode>("checking");
 const [overview,setOverview]=useState<Data|null>(null);
 const [events,setEvents]=useState<Data>({total:0,items:[]});
 const [incidents,setIncidents]=useState<Data>({total:0,items:[]});
 const [iocs,setIocs]=useState<Data>({total:0,items:[]});
 const [mitre,setMitre]=useState<Data|null>(null);
 const [severity,setSeverity]=useState("All");
 const [family,setFamily]=useState("All");
 const [detection,setDetection]=useState<Data|null>(null);
 const [flow,setFlow]=useState({src_ip:"198.51.100.20",dst_ip:"203.0.113.10",src_port:51515,dst_port:22,protocol:"TCP",service:"SSH",duration_ms:150,bytes_out:1800,bytes_in:120,packets_out:18,packets_in:2,failed_logins:8,unique_dst_ports_5m:1,dst_reputation:.92,periodicity_score:.1,is_tls:0});
 const [busy,setBusy]=useState(false);
 const [notice,setNotice]=useState("");
 const [error,setError]=useState("");

 const loadOverview=useCallback(async()=>{
  try{
   const health=await apiRequest<Data>("health");
   if(health.status==="ok"){
    setMode("connected");
    const result=await apiRequest<Data>("overview");
    setOverview(result);
    const [eventData,incidentData,iocData,mitreData]=await Promise.all([
     apiRequest<Data>("events?limit=100"),
     apiRequest<Data>("incidents?limit=100"),
     apiRequest<Data>("iocs"),
     apiRequest<Data>("mitre")
    ]);
    setEvents(eventData);setIncidents(incidentData);setIocs(iocData);setMitre(mitreData);
   }
  }catch{setMode("demo");}
 },[]);
 const loadEvents=useCallback(async()=>{
  const query=new URLSearchParams({limit:"150"});
  if(severity!=="All")query.set("severity",severity);
  if(family!=="All")query.set("family",family);
  try{setEvents(await apiRequest<Data>("events?"+query.toString()));}
  catch(e){setError(e instanceof Error?e.message:"Unable to load events.");}
 },[severity,family]);
 useEffect(()=>{void loadOverview();},[loadOverview]);
 useEffect(()=>{if(mode==="connected"&&page==="Threat Hunting")void loadEvents();},[mode,page,loadEvents]);

 async function refresh(){
  setError("");setNotice("");setOverview(null);
  await loadOverview();setNotice("SOC workspace refreshed.");
 }
 async function runDetection(){
  setBusy(true);setError("");setNotice("");setDetection(null);
  try{
   const result=await apiRequest<Data>("detect",{method:"POST",body:JSON.stringify(flow)});
   setDetection(result);setNotice("Flow scored successfully. Review the triage signal and supporting evidence.");
  }catch(e){setError(e instanceof Error?e.message:"Detection request failed.");}
  finally{setBusy(false);}
 }
 const summary=overview?.summary;
 const apiLabel=mode==="connected"?"API CONNECTED":mode==="checking"?"CHECKING SERVICE":"DEMO PREVIEW";
 const families=useMemo(()=>Object.keys(mitre?.mappings||{}),[mitre]);

 return <div className="shell">
  <aside className={"sidebar "+(mobile?"open":"")}>
   <div className="brand"><div className="brand-mark">⬡</div><div><div className="brand-name">SENTINEL AI</div><div className="brand-sub">THREAT INTELLIGENCE</div></div></div>
   {["OPERATIONS","INVESTIGATION","INTELLIGENCE","ENGINEERING"].map(group=><div key={group}><div className="nav-label">{group}</div><div className="nav-list">{nav.filter(item=>item.group===group).map(item=>{const Icon=item.icon;return <button key={item.label} className={"nav-item "+(page===item.label?"active":"")} onClick={()=>{setPage(item.label);setMobile(false);setError("");setNotice("");}}><Icon size={15}/>{item.label}</button>;})}</div></div>)}
   <div className="sidebar-bottom"><div className="status-card"><div className="status-title">TELEMETRY MODE</div><div className="status-value"><span className="dot" style={{background:mode==="connected"?"#3bd6bd":"#f3b45d"}}/>{mode==="connected"?"Synthetic SOC API":"Preview · not live traffic"}</div></div><div className="sidebar-foot">SENTINEL AI · v1.0<br/>Defensive analytics only<br/>Synthetic network telemetry</div></div>
  </aside>
  <main className="main">
   <header className="topbar">
    <div style={{display:"flex",alignItems:"center",gap:11}}><button className="ghost mobile-menu" onClick={()=>setMobile(!mobile)} aria-label="Toggle navigation">{mobile?<X size={14}/>:<Menu size={14}/>}</button><div className="crumb">Security Operations <span style={{color:"#3b5669",margin:"0 7px"}}>/</span><strong>{page}</strong></div></div>
    <div className="top-actions"><span className="connection"><span className="dot" style={{background:mode==="connected"?"#3bd6bd":mode==="checking"?"#78b4d8":"#f3b45d"}}/>{apiLabel}</span><button className="ghost" onClick={refresh} disabled={busy}><RefreshCw size={12}/>Refresh</button><div className="avatar">SOC</div></div>
   </header>
   <div className="content">
    <section className="hero"><div className="hero-ring"/><div className="hero-inner"><div className="eyebrow">DEFENSIVE SECURITY ANALYTICS · AI-ASSISTED TRIAGE</div><h1>See the signal. Understand the threat.</h1><p>A unified security operations workspace for explainable network-flow detection, anomaly scoring, synthetic IOC correlation and MITRE ATT&CK investigation context.</p><div className="chips"><span className="chip">Random Forest detection</span><span className="chip">Isolation Forest anomalies</span><span className="chip">Explainable rules</span><span className="chip">MITRE ATT&CK context</span></div></div></section>
    {error&&<div className="notice error" style={{marginBottom:11}}>{error}</div>}{notice&&<div className="notice" style={{marginBottom:11}}>{notice}</div>}

    {page==="Command Centre"&&<>
     <Heading kicker="01 / SECURITY OPERATIONS" title="SOC command centre" copy="Synthetic telemetry overview, alert posture and investigation priorities." action={<span className="panel-tag">{mode==="connected"?"API TELEMETRY":"PREVIEW MODE"}</span>}/>
     <div className="metrics">
      <Metric label="Network events" value={summary?Number(summary.events).toLocaleString():"—"} note="Generated flow records" icon={Activity}/>
      <Metric label="Detection alerts" value={summary?Number(summary.alerts).toLocaleString():"—"} note="Composite triage threshold" icon={Bell} tone="#f3b45d"/>
      <Metric label="Critical alerts" value={summary?Number(summary.critical_alerts).toLocaleString():"—"} note="Highest severity class" icon={AlertOctagon} tone="#ff7782"/>
      <Metric label="IOC correlations" value={summary?Number(summary.ioc_matches).toLocaleString():"—"} note="Synthetic indicator matches" icon={ShieldAlert} tone="#8b9df5"/>
     </div>
     <div className="grid2" style={{marginTop:12}}>
      <Panel title="Telemetry activity" sub="Daily network-flow volume and alert count · recent 14-day simulation" tag="TREND">
       <div className="chart"><ResponsiveContainer width="100%" height="100%"><LineChart data={overview?.trend||[]}><CartesianGrid stroke="rgba(140,175,196,.1)" vertical={false}/><XAxis dataKey="date" tick={{fill:"#718b9f",fontSize:8}} axisLine={false} tickLine={false}/><YAxis tick={{fill:"#718b9f",fontSize:8}} axisLine={false} tickLine={false}/><Tooltip contentStyle={{background:"#102235",border:"1px solid #2b5063",borderRadius:9,fontSize:9}}/><Line type="monotone" dataKey="events" name="Events" stroke="#49d7e8" strokeWidth={2.2} dot={false}/><Line type="monotone" dataKey="alerts" name="Alerts" stroke="#f3b45d" strokeWidth={2} dot={false}/></LineChart></ResponsiveContainer></div>
      </Panel>
      <Panel title="Severity distribution" sub="Alert-only distribution" tag="RISK POSTURE">
       <div className="chart small"><ResponsiveContainer width="100%" height="100%"><PieChart><Pie data={overview?.severity_distribution||[]} dataKey="count" nameKey="severity" innerRadius={54} outerRadius={82} paddingAngle={4}>{(overview?.severity_distribution||[]).map((item:Data,index:number)=><Cell key={item.severity} fill={item.severity==="Critical"?"#ff6675":item.severity==="High"?"#f3b45d":item.severity==="Medium"?"#62b9e5":"#3bd6bd"}/>)}</Pie><Tooltip contentStyle={{background:"#102235",border:"1px solid #2b5063",borderRadius:9,fontSize:9}}/></PieChart></ResponsiveContainer></div>
       <div className="table-wrap"><table className="table"><tbody>{(overview?.severity_distribution||[]).map((item:Data)=><tr key={item.severity}><td><Severity value={item.severity}/></td><td style={{textAlign:"right"}}>{item.count}</td></tr>)}</tbody></table></div>
      </Panel>
     </div>
     <div className="grid2" style={{marginTop:12}}>
      <Panel title="Attack family concentration" sub="Predicted family counts among alert events" tag="DETECTION MIX">
       <div className="chart small"><ResponsiveContainer width="100%" height="100%"><BarChart data={overview?.family_distribution||[]} margin={{left:0,right:10}}><CartesianGrid stroke="rgba(140,175,196,.1)" vertical={false}/><XAxis dataKey="predicted_family" tick={{fill:"#8299ab",fontSize:8}} axisLine={false} tickLine={false}/><YAxis tick={{fill:"#8299ab",fontSize:8}} axisLine={false} tickLine={false}/><Tooltip contentStyle={{background:"#102235",border:"1px solid #2b5063",borderRadius:9,fontSize:9}}/><Bar dataKey="count" fill="#49d7e8" radius={[4,4,0,0]}/></BarChart></ResponsiveContainer></div>
      </Panel>
      <Panel title="Model performance" sub="Held-out synthetic evaluation metrics" tag="MODEL STATUS">
       {summary?.model_metrics?<div className="metrics" style={{gridTemplateColumns:"repeat(2,minmax(0,1fr))"}}><Metric label="ROC-AUC" value={summary.model_metrics.roc_auc?.toFixed(3)||"—"} note="Classification discrimination" icon={Target}/><Metric label="Precision" value={pct(summary.model_metrics.precision)} note="Alert precision" icon={CheckCircle2}/></div>:<div className="empty">Connect the API to view model evaluation.</div>}
       <div className="notice" style={{marginTop:10}}>Synthetic model metrics are an engineering demonstration, not evidence of production detection performance.</div>
      </Panel>
     </div>
     <Heading kicker="PRIORITY QUEUE" title="Highest-risk recent alerts" copy="Open threat hunting to filter the full synthetic telemetry set." action={<button className="ghost" onClick={()=>setPage("Threat Hunting")}>Open threat hunting <ChevronRight size={12}/></button>}/>
     <div className="panel"><div className="table-wrap"><table className="table"><thead><tr><th>EVENT</th><th>SOURCE</th><th>DESTINATION</th><th>FAMILY</th><th>RISK</th><th>SEVERITY</th></tr></thead><tbody>{(overview?.recent_alerts||[]).slice(0,8).map((row:Data)=><tr key={row.event_id}><td>{row.event_id}</td><td>{row.src_ip}</td><td>{row.dst_ip}</td><td>{row.predicted_family}</td><td>{pct(row.risk_score)}</td><td><Severity value={row.severity}/></td></tr>)}</tbody></table></div>{!overview&&<div className="empty">Connect the API to load the command-centre telemetry.</div>}</div>
    </>}

    {page==="Threat Hunting"&&<>
     <Heading kicker="02 / HUNT & TRIAGE" title="Threat hunting workspace" copy="Filter scored network-flow events by severity and predicted attack family." action={<button className="ghost" onClick={loadEvents}><RefreshCw size={12}/>Refresh events</button>}/>
     <div className="panel" style={{marginBottom:12}}><div className="formgrid"><div><label className="label">SEVERITY</label><select className="field" value={severity} onChange={e=>setSeverity(e.target.value)}><option>All</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select></div><div><label className="label">ATTACK FAMILY</label><select className="field" value={family} onChange={e=>setFamily(e.target.value)}><option>All</option>{families.map(name=><option key={name}>{name}</option>)}</select></div></div></div>
     <div className="panel"><div className="panel-head"><div><div className="panel-title">Scored network events</div><div className="panel-sub">Showing {events.items?.length||0} of {events.total||0} matching events</div></div><span className="panel-tag">FILTERED TELEMETRY</span></div><div className="table-wrap"><table className="table"><thead><tr><th>TIMESTAMP</th><th>EVENT ID</th><th>SOURCE</th><th>DESTINATION</th><th>PROTOCOL</th><th>FAMILY</th><th>RISK</th><th>SEVERITY</th><th>IOC</th></tr></thead><tbody>{(events.items||[]).map((row:Data)=><tr key={row.event_id}><td>{row.timestamp?new Date(row.timestamp).toLocaleString():"—"}</td><td>{row.event_id}</td><td>{row.src_ip}</td><td>{row.dst_ip}</td><td>{row.protocol}</td><td>{row.predicted_family}</td><td>{pct(row.risk_score)}</td><td><Severity value={row.severity}/></td><td>{row.ioc_match?<span className="pill critical">MATCH</span>:"—"}</td></tr>)}</tbody></table></div>{!events.items?.length&&<div className="empty">No events match the selected filters, or the API is not connected.</div>}</div>
    </>}

    {page==="Incident Queue"&&<>
     <Heading kicker="03 / INCIDENT INVESTIGATION" title="Incident queue" copy="Grouped alert cases with severity, event volume, ATT&CK context and first-seen metadata." action={<button className="ghost" onClick={refresh}><RefreshCw size={12}/>Refresh queue</button>}/>
     <div className="metrics"><Metric label="Open synthetic cases" value={incidents.total?String(incidents.total):"—"} note="Grouped by source and family" icon={ClipboardList}/><Metric label="Critical cases" value={String((incidents.items||[]).filter((x:Data)=>x.severity==="Critical").length)} note="Highest risk in returned queue" icon={AlertOctagon} tone="#ff7782"/><Metric label="Assigned cases" value={String((incidents.items||[]).filter((x:Data)=>x.owner!=="Unassigned").length)} note="Owner metadata" icon={ShieldCheck}/><Metric label="New cases" value={String((incidents.items||[]).filter((x:Data)=>x.status==="New").length)} note="Awaiting investigation" icon={Bell} tone="#f3b45d"/></div>
     <div className="panel" style={{marginTop:12}}><div className="panel-head"><div><div className="panel-title">Prioritised incident cases</div><div className="panel-sub">Grouped synthetic cases · sorted by maximum risk and event count</div></div><span className="panel-tag">CASE QUEUE</span></div><div className="table-wrap"><table className="table"><thead><tr><th>CASE</th><th>SEVERITY</th><th>ATTACK FAMILY</th><th>SOURCE</th><th>EVENTS</th><th>MAX RISK</th><th>TECHNIQUE</th><th>STATUS</th></tr></thead><tbody>{(incidents.items||[]).map((row:Data)=><tr key={row.incident_id}><td>{row.incident_id}</td><td><Severity value={row.severity}/></td><td>{row.predicted_family}</td><td>{row.source_ip}</td><td>{row.event_count}</td><td>{pct(row.max_risk)}</td><td>{row.technique_id} · {row.technique}</td><td><span className="pill medium">{row.status}</span></td></tr>)}</tbody></table></div>{!incidents.items?.length&&<div className="empty">No incident records are available. Connect the FastAPI service.</div>}</div>
    </>}

    {page==="IOC Intelligence"&&<>
     <Heading kicker="04 / INDICATOR INTELLIGENCE" title="IOC intelligence feed" copy="Review the synthetic indicator set used to correlate suspicious source addresses with network telemetry."/>
     <div className="notice" style={{marginBottom:12}}>All indicators are generated from synthetic attack scenarios. This is not an external commercial or public threat-intelligence feed.</div>
     <div className="grid3">{(iocs.items||[]).map((item:Data)=><div className="panel" key={item.indicator_id}><div className="panel-head"><span className="panel-tag">{item.indicator_type}</span><span className="pill high">{pct(item.confidence)}</span></div><div style={{fontFamily:"monospace",fontSize:16,color:"#e7faff",fontWeight:800}}>{item.indicator}</div><div className="copy" style={{marginTop:8}}>{item.category}</div><div className="signal-row" style={{marginTop:8}}><div><div className="panel-sub">LAB OBSERVATIONS</div><div className="metric-value" style={{fontSize:21}}>{item.observations_in_lab}</div></div></div><div className="panel-sub">{item.feed_name}</div></div>)}</div>
     {!iocs.items?.length&&<div className="empty">Connect the API to load the synthetic IOC feed.</div>}
    </>}

    {page==="ATT&CK Matrix"&&<>
     <Heading kicker="05 / INVESTIGATIVE CONTEXT" title="MITRE ATT&CK coverage" copy="Technique mappings for the simulated detection families. Mappings support investigation and do not establish attribution."/>
     <div className="grid2">{Object.entries(mitre?.mappings||{}).map(([key,value]:[string,any])=><div className="panel" key={key}><div className="panel-head"><span className="panel-tag">{value.tactic}</span><span className="pill medium">{value.technique_id}</span></div><div className="panel-title" style={{fontSize:14}}>{value.technique}</div><div className="copy" style={{marginTop:7}}>Detection family: <strong style={{color:"#aee9ef"}}>{key}</strong></div><a href={value.url} target="_blank" rel="noreferrer" style={{display:"inline-flex",marginTop:15,color:"#59d8e7",fontSize:9,textDecoration:"none"}}>Open ATT&CK reference ↗</a></div>)}</div>
     {!mitre&&<div className="empty">Connect the API to load the technique mapping catalogue.</div>}
    </>}

    {page==="Detection Lab"&&<>
     <Heading kicker="06 / DETECTION ENGINEERING" title="Flow scoring laboratory" copy="Submit a synthetic or authorised flow record to the defensive detection API and inspect the triage explanation."/>
     <div className="grid2">
      <Panel title="Network-flow sample" sub="Edit the fields and run the model + rule pipeline">
       <div className="formgrid">
        <div><label className="label">SOURCE IP</label><input className="field" value={flow.src_ip} onChange={e=>setFlow({...flow,src_ip:e.target.value})}/></div>
        <div><label className="label">DESTINATION IP</label><input className="field" value={flow.dst_ip} onChange={e=>setFlow({...flow,dst_ip:e.target.value})}/></div>
        <div><label className="label">DESTINATION PORT</label><input className="field" type="number" value={flow.dst_port} onChange={e=>setFlow({...flow,dst_port:Number(e.target.value)})}/></div>
        <div><label className="label">PROTOCOL</label><select className="field" value={flow.protocol} onChange={e=>setFlow({...flow,protocol:e.target.value})}><option>TCP</option><option>UDP</option><option>ICMP</option></select></div>
        <div><label className="label">FAILED LOGINS</label><input className="field" type="number" value={flow.failed_logins} onChange={e=>setFlow({...flow,failed_logins:Number(e.target.value)})}/></div>
        <div><label className="label">OUTBOUND BYTES</label><input className="field" type="number" value={flow.bytes_out} onChange={e=>setFlow({...flow,bytes_out:Number(e.target.value)})}/></div>
        <div><label className="label">DESTINATION REPUTATION (0–1)</label><input className="field" type="number" step=".01" min="0" max="1" value={flow.dst_reputation} onChange={e=>setFlow({...flow,dst_reputation:Number(e.target.value)})}/></div>
        <div><label className="label">PERIODICITY SCORE (0–1)</label><input className="field" type="number" step=".01" min="0" max="1" value={flow.periodicity_score} onChange={e=>setFlow({...flow,periodicity_score:Number(e.target.value)})}/></div>
       </div>
       <button className="button" style={{marginTop:15}} onClick={runDetection} disabled={busy}><Zap size={13}/>{busy?"Scoring flow...":"Score network flow"}</button>
      </Panel>
      <Panel title="Detection verdict" sub="Composite risk, model scores and ATT&CK context" tag="TRIAGE OUTPUT">
       {detection?<><div style={{display:"flex",alignItems:"center",justifyContent:"space-between"}}><div><div className="panel-sub">COMPOSITE RISK SCORE</div><div className="metric-value" style={{fontSize:38}}>{pct(detection.risk_score)}</div></div><Severity value={detection.severity}/></div><div className="grid3" style={{marginTop:14}}><div><div className="panel-sub">ATTACK PROBABILITY</div><div className="metric-value" style={{fontSize:19}}>{pct(detection.attack_probability)}</div></div><div><div className="panel-sub">ANOMALY SCORE</div><div className="metric-value" style={{fontSize:19}}>{pct(detection.anomaly_score)}</div></div><div><div className="panel-sub">IOC MATCH</div><div className="metric-value" style={{fontSize:19}}>{detection.ioc_match?"YES":"NO"}</div></div></div><div className="signal-row" style={{marginTop:12}}><div className="signal-icon"><ShieldAlert size={14}/></div><div><div className="signal-title">Predicted family · {detection.predicted_family}</div><div className="signal-copy">{detection.rule_reasons||"No deterministic rule explanation returned."}</div></div></div><div className="notice" style={{marginTop:12}}>ATT&CK: {detection.mitre?.technique_id} · {detection.mitre?.technique} · {detection.mitre?.tactic}</div><div className="panel-sub" style={{marginTop:12}}>{detection.disclaimer}</div></>:<div className="empty">Submit a flow sample to see the model verdict, anomaly score, rule explanation and MITRE ATT&CK context.</div>}
      </Panel>
     </div>
    </>}
    <div className="foot"><span>SENTINEL AI · DEFENSIVE SECURITY OPERATIONS</span><span>Synthetic telemetry · Explainable triage · No live network actions</span></div>
   </div>
  </main>
 </div>;
}
