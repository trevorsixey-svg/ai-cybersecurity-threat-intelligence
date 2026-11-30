"use client";

import { useEffect, useMemo, useState } from "react";
import { Network, RefreshCw } from "lucide-react";
import { apiRequest } from "@/lib/api";

type Data = Record<string, any>;

export default function NetworkTopology() {
  const [data, setData] = useState<Data>({ nodes: [], edges: [] });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState("");

  async function load() {
    setBusy(true); setError("");
    try { setData(await apiRequest<Data>("topology?limit=350")); }
    catch (e) { setError(e instanceof Error ? e.message : "Unable to load network topology."); }
    finally { setBusy(false); }
  }
  useEffect(() => { void load(); }, []);

  const positions = useMemo(() => {
    const map: Record<string, { x: number; y: number }> = {};
    const nodes = data.nodes || [];
    const cx = 390, cy = 220, rx = 310, ry = 165;
    nodes.forEach((node: Data, index: number) => {
      const angle = (2 * Math.PI * index) / Math.max(nodes.length, 1) - Math.PI / 2;
      map[node.id] = { x: cx + Math.cos(angle) * rx, y: cy + Math.sin(angle) * ry };
    });
    return map;
  }, [data.nodes]);

  const active = data.nodes.find((node: Data) => node.id === selected);

  return <div>
    <div className="head"><div><div className="kicker">08 / NETWORK INTELLIGENCE</div><div className="title">Network relationship map</div><div className="copy">Explore source-to-destination relationships from the synthetic SOC dataset and authorised flow records.</div></div><button className="ghost" onClick={load} disabled={busy}><RefreshCw size={12}/>Refresh map</button></div>
    {error && <div className="notice error" style={{ marginBottom: 11 }}>{error}</div>}
    <div className="panel">
      <div className="panel-head"><div><div className="panel-title">Directed communication topology</div><div className="panel-sub">Node size reflects connected event volume; line intensity reflects maximum composite risk.</div></div><span className="panel-tag">{data.nodes.length} NODES · {data.edges.length} EDGES</span></div>
      <div style={{ width: "100%", overflow: "auto" }}>
        <svg viewBox="0 0 780 450" role="img" aria-label="Network communication topology" style={{ minWidth: 620, width: "100%", height: "auto", background: "radial-gradient(circle at center,rgba(73,215,232,.06),transparent 55%)", borderRadius: 12 }}>
          <defs><marker id="sentinelArrow" markerWidth="7" markerHeight="7" refX="6" refY="3" orient="auto"><path d="M0,0 L6,3 L0,6" fill="#5c9eaf"/></marker></defs>
          {(data.edges || []).map((edge: Data, index: number) => {
            const a = positions[edge.source], b = positions[edge.target];
            if (!a || !b) return null;
            return <line key={index} x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke={edge.max_risk >= .8 ? "#ff7782" : edge.max_risk >= .6 ? "#f3b45d" : "#49a9ba"} strokeOpacity={.2 + edge.max_risk * .55} strokeWidth={Math.min(1 + edge.event_count / 18, 4)} markerEnd="url(#sentinelArrow)"/>;
          })}
          {(data.nodes || []).map((node: Data) => {
            const point = positions[node.id];
            const radius = Math.max(5, Math.min(13, 5 + Math.log1p(node.event_count)));
            const chosen = selected === node.id;
            return <g key={node.id} onClick={() => setSelected(node.id)} style={{ cursor: "pointer" }}>
              <circle cx={point.x} cy={point.y} r={radius + (chosen ? 5 : 2)} fill="none" stroke={chosen ? "#e7fbff" : "#49d7e8"} strokeOpacity={chosen ? .8 : .18}/>
              <circle cx={point.x} cy={point.y} r={radius} fill={node.max_risk >= .8 ? "#ff7782" : node.kind === "source" ? "#49d7e8" : "#3bd6bd"} stroke="#061624" strokeWidth="2"/>
              <title>{node.id} · {node.event_count} events · max risk {(node.max_risk * 100).toFixed(1)}%</title>
              {node.event_count > 8 && <text x={point.x} y={point.y + radius + 13} textAnchor="middle" fill="#8da7b8" fontSize="8">{node.id}</text>}
            </g>;
          })}
        </svg>
      </div>
      {active && <div className="notice" style={{ marginTop: 12 }}>Selected node: <strong>{active.id}</strong> · {active.kind} · {active.event_count} connected events · maximum risk {(active.max_risk * 100).toFixed(1)}%</div>}
      {!data.nodes.length && <div className="empty"><Network size={18}/>No topology records are available.</div>}
    </div>
    <div className="notice" style={{ marginTop: 12 }}>This is a graph of generated and explicitly ingested flow records. It is not a live network map or evidence of a real compromise.</div>
  </div>;
}
