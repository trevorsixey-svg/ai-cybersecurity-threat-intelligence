"""SENTINEL AI — premium defensive security operations workbench."""
from __future__ import annotations
import copy

import json

import networkx as nx
import pandas as pd
import plotly.express as px
import plotly.io as pio
import plotly.graph_objects as go
import streamlit as st

from sentinel_ai.graph import build_communication_graph
from sentinel_ai.mitre import MITRE_MAP
from sentinel_ai.pipeline import run_soc_simulation


# Branded Plotly template used by all analytical charts.
_modern_template = copy.deepcopy(pio.templates["plotly_white"])
_modern_template.layout.update(
    paper_bgcolor="rgba(255,255,255,0)",
    plot_bgcolor="rgba(255,255,255,0)",
    font={"family": "DM Sans, Inter, sans-serif", "size": 12, "color": "#526176"},
    colorway=["#31C4D5", "#1E3A5F", "#27A9C0", "#D8AC58", "#9278D6", "#5E9F84"],
    title={
        "font": {"family": "Manrope, DM Sans, sans-serif", "size": 16, "color": "#17243A"},
        "x": 0.025,
        "xanchor": "left",
    },
    xaxis={
        "showgrid": True,
        "gridcolor": "#E8EEF5",
        "zeroline": False,
        "linecolor": "#DCE5EE",
        "ticks": "outside",
        "tickfont": {"color": "#718096", "size": 11},
    },
    yaxis={
        "showgrid": True,
        "gridcolor": "#E8EEF5",
        "zeroline": False,
        "linecolor": "#DCE5EE",
        "ticks": "outside",
        "tickfont": {"color": "#718096", "size": 11},
    },
    legend={"bgcolor": "rgba(255,255,255,0)", "font": {"size": 11, "color": "#526176"}},
    hoverlabel={
        "bgcolor": "#14243A",
        "bordercolor": "#31C4D5",
        "font": {"color": "#F8FAFC", "family": "DM Sans, sans-serif", "size": 12},
    },
    margin={"l": 48, "r": 24, "t": 62, "b": 46},
)
pio.templates["portfolio_modern"] = _modern_template
pio.templates.default = "portfolio_modern"

st.set_page_config(page_title="SENTINEL AI | Security Operations", page_icon="⬡", layout="wide", initial_sidebar_state="expanded")

st.markdown("""
<style>
@import url("https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700;800&family=Manrope:wght@500;600;700&display=swap");

:root{--ink:#17243a;--muted:#66778d;--line:#dfe7ef;--navy:#0d1b2d;--navy2:#173b55;--teal:#0d9488;--cyan:#39b8c8;--amber:#d79a32;--red:#c84c55;--canvas:#f2f5f9}
.stApp,[data-testid="stAppViewContainer"],[data-testid="stMain"]{background:var(--canvas)!important;color:var(--ink)!important}
.block-container{max-width:1540px;padding:1.3rem 2rem 3rem}
[data-testid="stSidebar"]{background:#fff;border-right:1px solid var(--line)}
[data-testid="stMarkdownContainer"],[data-testid="stMarkdownContainer"] p,[data-testid="stMarkdownContainer"] h1,[data-testid="stMarkdownContainer"] h2,[data-testid="stMarkdownContainer"] h3,[data-testid="stWidgetLabel"],[data-testid="stMetricLabel"],[data-testid="stMetricValue"],label{color:var(--ink)!important}
[data-testid="stCaptionContainer"],[data-testid="stCaptionContainer"] p{color:var(--muted)!important;opacity:1!important}
.hero{padding:2.1rem 2.35rem;border-radius:23px;background:linear-gradient(118deg,#0d1b2d 0%,#173b55 57%,#087b78 100%);color:#fff;position:relative;overflow:hidden;margin-bottom:1.1rem;box-shadow:0 17px 42px rgba(13,34,54,.15)}
.hero:after{content:"";position:absolute;width:310px;height:310px;right:-100px;top:-185px;border:1px solid rgba(255,255,255,.2);border-radius:50%;box-shadow:0 0 0 38px rgba(255,255,255,.045),0 0 0 82px rgba(255,255,255,.025)}
.hero .eyebrow{font-size:.7rem;letter-spacing:.17em;text-transform:uppercase;font-weight:850;color:#b9e8e7}
.hero h1{font-size:clamp(2.2rem,4.2vw,3.3rem);line-height:1.02;letter-spacing:-.05em;color:#fff!important;margin:.7rem 0}
.hero p{color:#e0edf3!important;max-width:920px;line-height:1.65;margin:0}
.hero .chips{display:flex;gap:8px;flex-wrap:wrap;margin-top:1.1rem}
.hero .chips span{font-size:.72rem;color:#e8f7f6;border:1px solid rgba(255,255,255,.23);background:rgba(255,255,255,.08);border-radius:999px;padding:6px 10px}
.section-kicker{font-size:.68rem;letter-spacing:.16em;text-transform:uppercase;color:var(--teal);font-weight:850;margin:.35rem 0 .25rem}
.section-title{font-size:1.43rem;letter-spacing:-.03em;font-weight:780;color:var(--ink);margin:0}
.section-copy{font-size:.9rem;color:var(--muted);margin:.2rem 0 1rem}
[data-testid="stMetric"]{background:#fff!important;border:1px solid var(--line);border-radius:15px;padding:14px 16px;box-shadow:0 5px 16px rgba(24,48,74,.04);transition:box-shadow .16s ease,border-color .16s ease}
[data-testid="stMetric"]:hover{box-shadow:0 10px 24px rgba(24,48,74,.09);border-color:#bdcedd}
[data-testid="stMetricLabel"]{color:var(--muted)!important}[data-testid="stMetricValue"]{font-weight:780;color:var(--ink)!important}
[data-testid="stPlotlyChart"],[data-testid="stDataFrame"]{background:#fff;border:1px solid var(--line);border-radius:14px;padding:7px}
.stButton>button,.stDownloadButton>button{background:#edf4fb!important;color:#23466b!important;border:1px solid #c7d8e9!important;border-radius:10px!important;min-height:2.55rem;font-weight:700;transition:all .16s ease}
.stButton>button:hover,.stDownloadButton>button:hover{background:#dcebf7!important;color:#173b61!important;border-color:#9fbad4!important;box-shadow:0 7px 18px rgba(49,91,145,.12);transform:translateY(-1px)}
.stButton>button[kind="primary"],.stButton>button[data-testid="stBaseButton-primary"]{background:linear-gradient(110deg,#176b91,#0d9488)!important;color:#fff!important;border:0!important}
.stButton>button[kind="primary"]:hover,.stButton>button[data-testid="stBaseButton-primary"]:hover{background:linear-gradient(110deg,#125777,#08766f)!important;color:#fff!important}
.notice{border:1px solid #d7e6ed;background:#eaf3f7;border-radius:12px;padding:.85rem 1rem;color:#31516a;font-size:.85rem;line-height:1.55;margin:.65rem 0 1rem}
.footer{border-top:1px solid var(--line);margin-top:2rem;padding-top:1rem;color:#75849a;font-size:.78rem}
button:focus-visible,input:focus-visible{outline:3px solid rgba(13,148,136,.35)!important;outline-offset:2px}
@media(max-width:900px){.block-container{padding:1rem}.hero{padding:1.55rem}}
@media(max-width:600px){.block-container{padding:.75rem}.hero h1{font-size:1.95rem}.section-title{font-size:1.2rem}[data-testid="stMetric"]{padding:10px}}

/* Premium product-shell design system */
:root{--brand-accent:#31C4D5;--brand-accent-rgb:49,196,213;--brand-dark:#0B1728;--brand-mid:#17384F;--brand-deep:#0B6B69}
.stApp,[data-testid="stAppViewContainer"],[data-testid="stMain"]{background:radial-gradient(ellipse at 92% 0%,rgba(49,196,213,.075),transparent 31%),linear-gradient(180deg,#f8faff 0%,#f2f5fa 100%)!important}
[data-testid="stHeader"]{background:rgba(248,250,255,.78)!important;backdrop-filter:blur(14px)}
.block-container{max-width:1580px!important;padding-top:1.15rem!important;padding-bottom:3.2rem!important}
[data-testid="stSidebar"]{background:linear-gradient(180deg,#0B1728 0%,#17384F 58%,#0B6B69 100%)!important;border-right:1px solid rgba(255,255,255,.08)!important}
[data-testid="stSidebar"] [data-testid="stSidebarContent"]{background:transparent!important}
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"],[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p,[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] strong,[data-testid="stSidebar"] label,[data-testid="stSidebar"] [data-testid="stWidgetLabel"],[data-testid="stSidebar"] [data-testid="stCaptionContainer"],[data-testid="stSidebar"] [data-testid="stCaptionContainer"] p{color:#d9e4f2!important}
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] strong{color:#fff!important}
[data-testid="stSidebar"] hr{border-color:rgba(255,255,255,.12)!important}
.product-brand{display:flex;align-items:center;gap:12px;padding:13px 12px;margin:0 0 15px;border:1px solid rgba(255,255,255,.13);border-radius:16px;background:linear-gradient(135deg,rgba(255,255,255,.11),rgba(255,255,255,.035));box-shadow:0 12px 28px rgba(0,0,0,.12)}
.product-mark{display:grid;place-items:center;flex:0 0 42px;height:42px;border-radius:13px;color:#fff;font-size:22px;font-weight:800;background:linear-gradient(145deg,var(--brand-accent),var(--brand-deep));box-shadow:0 7px 18px rgba(49,196,213,.25)}
.product-copy{display:flex;flex:1;min-width:0;flex-direction:column;gap:3px}.product-copy strong{font-size:.78rem;letter-spacing:.09em;line-height:1.2;color:#fff}.product-copy span{font-size:.62rem;letter-spacing:.12em;text-transform:uppercase;color:#aebed1}.product-index{font-size:.7rem;font-weight:800;color:#cbd8e8;border-left:1px solid rgba(255,255,255,.14);padding-left:10px}
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"]{gap:6px}
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"]>label{width:100%;padding:9px 11px;border:1px solid transparent;border-radius:11px;background:rgba(255,255,255,.035);transition:all .16s ease}
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"]>label:hover{background:rgba(255,255,255,.09);border-color:rgba(255,255,255,.1)}
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"]>label:has(input:checked){background:linear-gradient(100deg,rgba(49,196,213,.28),rgba(255,255,255,.075));border-color:rgba(49,196,213,.48);box-shadow:inset 3px 0 0 var(--brand-accent)}
[data-testid="stSidebar"] [data-testid="stRadio"] label p{font-size:.84rem;font-weight:620;color:#dce8f5!important}
[data-testid="stSidebar"] [data-testid="stRadio"] label:has(input:checked) p{color:#fff!important}
[data-testid="stSidebar"] [data-baseweb="select"]>div{background:rgba(255,255,255,.09)!important;border-color:rgba(255,255,255,.18)!important;color:#fff!important}
[data-testid="stSidebar"] [data-baseweb="select"] input{color:#fff!important}
[data-testid="stSidebar"] .stButton>button{border:1px solid rgba(255,255,255,.18)!important;border-radius:11px!important;background:rgba(255,255,255,.085)!important;color:#f7fbff!important;font-weight:680;transition:all .16s ease}
[data-testid="stSidebar"] .stButton>button:hover{background:rgba(49,196,213,.22)!important;border-color:rgba(49,196,213,.48)!important;transform:translateY(-1px)}
.hero{position:relative;isolation:isolate;overflow:hidden;border:1px solid rgba(255,255,255,.12)!important;border-radius:25px!important;padding:2.35rem 2.55rem!important;background:radial-gradient(circle at 83% 22%,rgba(49,196,213,.34),transparent 27%),linear-gradient(118deg,#0B1728 0%,#17384F 58%,#0B6B69 100%)!important;box-shadow:0 22px 55px rgba(17,31,53,.18)!important}
.hero:before{content:"";position:absolute;inset:0;z-index:-1;pointer-events:none;opacity:.18;background-image:linear-gradient(rgba(255,255,255,.22) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.22) 1px,transparent 1px);background-size:34px 34px;mask-image:linear-gradient(90deg,transparent 5%,#000 100%)}
.hero:after{content:"";position:absolute;z-index:-1;width:310px;height:310px;right:-95px;top:-180px;border:1px solid rgba(255,255,255,.23);border-radius:50%;box-shadow:0 0 0 32px rgba(255,255,255,.045),0 0 0 70px rgba(255,255,255,.025)}
.hero h1{font-size:clamp(2.25rem,4.5vw,3.55rem)!important;letter-spacing:-.055em!important;line-height:1.02!important;color:#fff!important}
.hero p{font-size:.98rem!important;max-width:900px!important;color:#e5eef8!important}
.hero .eyebrow{font-size:.68rem!important;letter-spacing:.19em!important;color:#c8dcf3!important}
.section-title{font-size:1.5rem!important;letter-spacing:-.04em!important;font-weight:790!important}
.section-copy{font-size:.92rem!important;line-height:1.55!important;color:#697b91!important}
.section-kicker{letter-spacing:.17em!important;font-size:.67rem!important;color:var(--brand-accent)!important}
[data-testid="stMetric"]{position:relative;overflow:hidden;background:linear-gradient(180deg,#fff 0%,#fbfcff 100%)!important;border:1px solid #e1e8f1!important;border-radius:17px!important;padding:17px 18px!important;box-shadow:0 8px 22px rgba(22,42,70,.055)!important;transition:transform .18s ease,box-shadow .18s ease,border-color .18s ease}
[data-testid="stMetric"]:before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:linear-gradient(180deg,var(--brand-accent),var(--brand-deep))}
[data-testid="stMetric"]:hover{transform:translateY(-2px);box-shadow:0 15px 30px rgba(22,42,70,.1)!important;border-color:#cbd8e8!important}
[data-testid="stMetricLabel"] p{font-size:.76rem!important;font-weight:680!important;color:#708096!important}
[data-testid="stMetricValue"]{font-size:1.65rem!important;font-weight:790!important;letter-spacing:-.04em;color:#15263d!important}
[data-testid="stPlotlyChart"],[data-testid="stDataFrame"]{background:#fff!important;border:1px solid #e2e9f1!important;border-radius:17px!important;padding:9px!important;box-shadow:0 7px 20px rgba(22,42,70,.04)!important}
[data-testid="stTabs"] [data-baseweb="tab-list"]{gap:7px;border-bottom:1px solid #e3eaf2}
[data-testid="stTabs"] button[role="tab"]{border-radius:10px 10px 0 0;font-weight:680;padding:.75rem 1rem}
[data-testid="stTabs"] button[role="tab"][aria-selected="true"]{color:var(--brand-accent)!important;border-bottom-color:var(--brand-accent)!important}
div[data-testid="stExpander"]{background:#fff;border:1px solid #e2e9f1;border-radius:13px;overflow:hidden}
[data-testid="stTextInput"] input,[data-testid="stNumberInput"] input,[data-testid="stTextArea"] textarea{border-radius:10px!important;border-color:#dbe4ee!important;background:#fff!important}
[data-baseweb="select"]>div{border-radius:10px!important;border-color:#dbe4ee!important}
.stButton>button,.stDownloadButton>button{min-height:2.65rem;border-radius:11px!important;font-weight:720!important;transition:transform .16s ease,box-shadow .16s ease,filter .16s ease}
.stButton>button[kind="primary"],.stButton>button[data-testid="stBaseButton-primary"]{background:linear-gradient(110deg,var(--brand-accent),var(--brand-deep))!important;color:#fff!important;border:0!important;box-shadow:0 7px 18px rgba(49,196,213,.2)!important}
.stButton>button[kind="primary"]:hover,.stButton>button[data-testid="stBaseButton-primary"]:hover{filter:brightness(1.06);transform:translateY(-1px);box-shadow:0 11px 24px rgba(49,196,213,.26)!important}
.stDownloadButton>button{background:#fff!important;border:1px solid #d9e3ee!important;color:#304761!important}
.stDownloadButton>button:hover{border-color:var(--brand-accent)!important;transform:translateY(-1px)}
[data-testid="stAlert"]{border-radius:13px!important}
[data-testid="stProgressBar"]>div>div{background:linear-gradient(90deg,var(--brand-accent),var(--brand-deep))!important}
.footer{border-top:1px solid #e0e7f0;margin-top:2.2rem;padding-top:1.15rem;color:#75849a;font-size:.78rem}
button:focus-visible,input:focus-visible,textarea:focus-visible{outline:3px solid rgba(49,196,213,.34)!important;outline-offset:2px}
@media(max-width:900px){.block-container{padding-left:1rem!important;padding-right:1rem!important}.hero{padding:1.65rem!important}}
@media(max-width:600px){.block-container{padding-top:.75rem!important}.hero{border-radius:17px!important;padding:1.35rem!important}.hero h1{font-size:2rem!important}.section-title{font-size:1.2rem!important}[data-testid="stMetric"]{padding:11px!important}}


/* Modern product refinement: typography, surfaces, motion and responsive spacing */
html,body,[class*="css"]{font-family:"DM Sans","Inter",system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif!important}
h1,h2,h3,h4,[data-testid="stMetricValue"]{font-family:"Manrope","DM Sans",sans-serif!important}
[data-testid="stMain"]{background-image:radial-gradient(ellipse at 5% 18%,rgba(49,196,213,.045),transparent 28%)}
.product-topbar{
  position:relative;display:flex;align-items:center;justify-content:space-between;gap:14px;
  overflow:hidden;padding:11px 15px;margin:0 0 15px;border:1px solid rgba(218,228,240,.92);
  border-radius:16px;background:rgba(255,255,255,.78);
  box-shadow:0 8px 24px rgba(18,38,63,.045);backdrop-filter:blur(18px)
}
.product-topbar:after{content:"";position:absolute;right:-45px;top:-85px;width:180px;height:180px;border-radius:50%;background:radial-gradient(circle,rgba(49,196,213,.12),transparent 68%);pointer-events:none}
.product-topbar__left{display:flex;align-items:center;gap:11px;min-width:0}
.product-topbar__mark{display:grid;place-items:center;width:34px;height:34px;flex:0 0 34px;border-radius:11px;color:#fff;font-size:18px;font-weight:800;background:linear-gradient(145deg,#31C4D5,#31C4D599);box-shadow:0 5px 14px rgba(49,196,213,.22)}
.product-topbar__identity{display:flex;flex-direction:column;gap:2px;min-width:0}
.product-topbar__identity strong{font-size:.72rem;letter-spacing:.1em;color:#182b43;line-height:1.2}
.product-topbar__identity small{font-size:.62rem;letter-spacing:.105em;text-transform:uppercase;color:#8290a3;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.product-topbar__right{display:flex;align-items:center;gap:10px;z-index:1}
.product-topbar__tag{display:inline-flex;align-items:center;gap:7px;border:1px solid rgba(49,196,213,.2);border-radius:999px;padding:6px 10px;background:rgba(49,196,213,.07);font-size:.61rem;font-weight:800;letter-spacing:.1em;color:#3d526b;white-space:nowrap}
.product-topbar__dot{width:6px;height:6px;border-radius:50%;background:#31C4D5;box-shadow:0 0 0 4px rgba(49,196,213,.12)}
.product-topbar__index{font-size:.62rem;font-weight:800;letter-spacing:.1em;color:#8a97a8;white-space:nowrap}
.hero{transition:box-shadow .22s ease,transform .22s ease}
.hero:hover{box-shadow:0 25px 62px rgba(17,31,53,.21)!important}
.hero h1{font-family:"Manrope","DM Sans",sans-serif!important}
.hero .chips span,.hero .hero-chip{backdrop-filter:blur(10px);transition:background .16s ease,border-color .16s ease,transform .16s ease}
.hero .chips span:hover,.hero .hero-chip:hover{background:rgba(255,255,255,.16);border-color:rgba(255,255,255,.36);transform:translateY(-1px)}
.section-title{font-family:"Manrope","DM Sans",sans-serif!important}
[data-testid="stVerticalBlockBorderWrapper"]{border-radius:17px!important;border-color:#e1e8f1!important;background:rgba(255,255,255,.7)!important}
[data-testid="stForm"]{padding:16px 17px!important;border:1px solid #e2e9f1!important;border-radius:17px!important;background:rgba(255,255,255,.76)!important;box-shadow:0 7px 22px rgba(22,42,70,.035)!important}
[data-testid="stPlotlyChart"]{transition:transform .18s ease,box-shadow .18s ease}
[data-testid="stPlotlyChart"]:hover{transform:translateY(-1px);box-shadow:0 13px 28px rgba(22,42,70,.075)!important}
[data-testid="stDataFrame"]{overflow:hidden}
[data-testid="stDataFrame"] iframe{border-radius:11px}
[data-testid="stTabs"] button[role="tab"]{transition:color .16s ease,background .16s ease}
[data-testid="stTabs"] button[role="tab"]:hover{background:rgba(49,196,213,.055)}
[data-testid="stExpander"] summary{font-weight:650}
.stButton>button,.stDownloadButton>button{letter-spacing:.005em}
.stButton>button:active,.stDownloadButton>button:active{transform:translateY(1px) scale(.995)}
[data-testid="stFileUploader"] section{border-radius:14px;border-color:#d7e2ed;background:rgba(255,255,255,.72)}
[data-testid="stAlert"]{box-shadow:0 4px 14px rgba(22,42,70,.035)}
[data-testid="stCaptionContainer"] p{letter-spacing:.005em}
@media(max-width:760px){
 .product-topbar{align-items:flex-start;padding:10px 11px}
 .product-topbar__right{flex-direction:column;align-items:flex-end;gap:5px}
 .product-topbar__index{font-size:.55rem}
 .product-topbar__tag{font-size:.55rem;padding:5px 8px}
 .product-topbar__identity small{max-width:180px}
}
@media(prefers-reduced-motion:reduce){
 *,*::before,*::after{scroll-behavior:auto!important;transition:none!important;animation:none!important}
}


/* GradeHelperAI-inspired premium product experience */
:root{
  --gh-navy:#123B70;
  --gh-blue:#2878D0;
  --gh-blue-deep:#1E5FA8;
  --gh-gold:#F4A62A;
  --gh-ink:#26384D;
  --gh-muted:#697B90;
  --gh-line:#E3EBF4;
  --gh-canvas:#F4F7FB;
}
html,body,[class*="css"]{font-family:"DM Sans",Inter,Arial,sans-serif!important}
h1,h2,h3,h4,[data-testid="stMarkdownContainer"] h1,[data-testid="stMarkdownContainer"] h2,[data-testid="stMarkdownContainer"] h3{font-family:"Manrope","DM Sans",sans-serif!important;letter-spacing:-.025em}
.stApp,[data-testid="stAppViewContainer"],[data-testid="stMain"]{
  background:radial-gradient(ellipse at 92% 0%,rgba(40,120,208,.055),transparent 30%),linear-gradient(180deg,#F8FBFF 0%,var(--gh-canvas) 100%)!important;
  color:var(--gh-ink)!important;
}
[data-testid="stHeader"]{background:rgba(248,251,255,.88)!important;border-bottom:1px solid rgba(227,235,244,.72)!important;backdrop-filter:blur(14px)}
.block-container{max-width:1560px!important;padding:1.25rem clamp(1rem,2.2vw,2.15rem) 3.2rem!important}
[data-testid="stSidebar"]{
  background:#FFFFFF!important;
  border-right:1px solid var(--gh-line)!important;
  box-shadow:8px 0 24px rgba(18,59,112,.035)!important;
}
[data-testid="stSidebar"] [data-testid="stSidebarContent"]{background:#FFFFFF!important}
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"],
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p,
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] strong,
[data-testid="stSidebar"] [data-testid="stWidgetLabel"],
[data-testid="stSidebar"] label,
[data-testid="stSidebar"] [data-testid="stCaptionContainer"],
[data-testid="stSidebar"] [data-testid="stCaptionContainer"] p,
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] li{
  color:var(--gh-ink)!important;
}
[data-testid="stSidebar"] [data-testid="stCaptionContainer"],
[data-testid="stSidebar"] [data-testid="stCaptionContainer"] p{color:var(--gh-muted)!important}
[data-testid="stSidebar"] hr{border-color:var(--gh-line)!important}
[data-testid="stSidebar"] .product-brand{
  background:linear-gradient(135deg,#FFFFFF 0%,#F4F8FD 100%)!important;
  border:1px solid var(--gh-line)!important;
  border-radius:16px!important;
  box-shadow:0 8px 22px rgba(18,59,112,.055)!important;
}
[data-testid="stSidebar"] .product-mark{
  background:linear-gradient(145deg,var(--gh-blue),var(--gh-navy))!important;
  color:#FFFFFF!important;
  box-shadow:0 7px 18px rgba(40,120,208,.22)!important;
}
[data-testid="stSidebar"] .product-copy strong{color:var(--gh-navy)!important;font-family:"Manrope","DM Sans",sans-serif!important}
[data-testid="stSidebar"] .product-copy span{color:var(--gh-muted)!important}
[data-testid="stSidebar"] .product-index{color:var(--gh-blue)!important;border-left-color:var(--gh-line)!important}
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"]{gap:5px!important}
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"]>label{
  width:100%!important;
  padding:9px 11px!important;
  margin:1px 0!important;
  border:1px solid transparent!important;
  border-radius:11px!important;
  background:transparent!important;
  transition:background .16s ease,border-color .16s ease,transform .16s ease!important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"]>label:hover{
  background:#F4F8FD!important;border-color:#E5EEF8!important;transform:translateX(1px)
}
[data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"]>label:has(input:checked){
  background:#EAF3FF!important;
  border-color:#D7E8FA!important;
  box-shadow:inset 3px 0 0 var(--gh-blue)!important;
}
[data-testid="stSidebar"] [data-testid="stRadio"] label p{color:#52677F!important;font-size:.84rem!important;font-weight:620!important}
[data-testid="stSidebar"] [data-testid="stRadio"] label:has(input:checked) p{color:var(--gh-navy)!important;font-weight:760!important}
[data-testid="stSidebar"] [data-baseweb="select"]>div{
  background:#FFFFFF!important;border:1px solid #DCE6F0!important;border-radius:10px!important;color:var(--gh-ink)!important
}
[data-testid="stSidebar"] .stButton>button,
[data-testid="stSidebar"] .stDownloadButton>button{
  background:#F1F6FC!important;color:var(--gh-navy)!important;border:1px solid #D7E5F4!important;border-radius:11px!important;font-weight:700!important
}
[data-testid="stSidebar"] .stButton>button:hover,
[data-testid="stSidebar"] .stDownloadButton>button:hover{
  background:#E6F1FD!important;border-color:#BFD7F1!important;box-shadow:0 6px 16px rgba(40,120,208,.10)!important
}
.hero{
  position:relative!important;isolation:isolate!important;overflow:hidden!important;
  border:1px solid rgba(255,255,255,.22)!important;border-radius:24px!important;
  padding:2.15rem 2.35rem!important;margin-bottom:1.15rem!important;
  background:radial-gradient(circle at 88% 18%,rgba(244,166,42,.22),transparent 24%),linear-gradient(118deg,#123B70 0%,#1D5794 66%,#2878D0 115%)!important;
  box-shadow:0 18px 42px rgba(18,59,112,.15)!important;
}
.hero .eyebrow{color:#F8D99F!important;font-weight:800!important;letter-spacing:.16em!important}
.hero h1{font-family:"Manrope","DM Sans",sans-serif!important;color:#FFFFFF!important;letter-spacing:-.045em!important;line-height:1.08!important}
.hero p{color:#E5EFFA!important;line-height:1.68!important}
.hero .chips span,.hero .hero-chip{border-color:rgba(255,255,255,.25)!important;background:rgba(255,255,255,.09)!important;backdrop-filter:blur(10px)}
.product-topbar{
  background:rgba(255,255,255,.94)!important;border:1px solid var(--gh-line)!important;border-radius:15px!important;
  box-shadow:0 7px 20px rgba(18,59,112,.045)!important;
}
.product-topbar__mark{background:linear-gradient(145deg,var(--gh-blue),var(--gh-navy))!important;color:#FFFFFF!important}
.product-topbar__identity strong{color:var(--gh-navy)!important}
.product-topbar__identity small{color:var(--gh-muted)!important}
.section-kicker,.kicker{color:var(--gh-blue)!important;letter-spacing:.14em!important}
.section-title{font-family:"Manrope","DM Sans",sans-serif!important;color:var(--gh-navy)!important}
.section-copy{color:var(--gh-muted)!important}
[data-testid="stMetric"]{
  background:#FFFFFF!important;border:1px solid var(--gh-line)!important;border-radius:17px!important;
  padding:15px 17px!important;box-shadow:0 5px 17px rgba(18,59,112,.045)!important;
  transition:transform .18s ease,box-shadow .18s ease,border-color .18s ease!important;
}
[data-testid="stMetric"]:hover{
  transform:translateY(-2px);border-color:#C9DDF2!important;box-shadow:0 12px 26px rgba(18,59,112,.085)!important
}
[data-testid="stMetricLabel"],[data-testid="stMetricLabel"] p{color:var(--gh-muted)!important;font-weight:650!important}
[data-testid="stMetricValue"]{color:var(--gh-navy)!important;font-family:"Manrope","DM Sans",sans-serif!important;font-weight:800!important}
[data-testid="stPlotlyChart"],[data-testid="stDataFrame"],[data-testid="stTable"]{
  background:#FFFFFF!important;border:1px solid var(--gh-line)!important;border-radius:16px!important;
  box-shadow:0 5px 18px rgba(18,59,112,.035)!important;
}
[data-testid="stTabs"] [data-baseweb="tab-list"]{
  gap:6px!important;padding:5px!important;background:#EAF1F8!important;border:0!important;border-radius:13px!important
}
[data-testid="stTabs"] button[role="tab"]{
  border:0!important;border-radius:9px!important;padding:.62rem .95rem!important;
  color:#60758C!important;font-weight:680!important;transition:background .16s ease,color .16s ease!important
}
[data-testid="stTabs"] button[role="tab"][aria-selected="true"]{
  background:#FFFFFF!important;color:var(--gh-navy)!important;box-shadow:0 2px 8px rgba(18,59,112,.09)!important
}
.stButton>button,.stDownloadButton>button{
  min-height:2.55rem!important;border-radius:11px!important;font-weight:700!important;
  border:1px solid #D5E4F3!important;background:#F1F6FC!important;color:var(--gh-navy)!important;
  transition:transform .16s ease,box-shadow .16s ease,background .16s ease!important
}
.stButton>button[kind="primary"],.stButton>button[data-testid="stBaseButton-primary"]{
  background:linear-gradient(110deg,#2878D0,#1F5FA8)!important;color:#FFFFFF!important;border:0!important;
  box-shadow:0 7px 18px rgba(40,120,208,.19)!important
}
.stButton>button:hover,.stDownloadButton>button:hover{
  transform:translateY(-1px)!important;box-shadow:0 8px 19px rgba(18,59,112,.12)!important;border-color:#BFD6EE!important
}
.stButton>button[kind="primary"]:hover,.stButton>button[data-testid="stBaseButton-primary"]:hover{
  background:linear-gradient(110deg,#1F6CBF,#174F91)!important;color:#FFFFFF!important
}
[data-testid="stTextInput"] input,[data-testid="stTextArea"] textarea,[data-testid="stNumberInput"] input,
[data-testid="stDateInput"] input,[data-baseweb="select"]>div{
  border-radius:10px!important;border-color:#D9E4EF!important;background:#FFFFFF!important
}
[data-testid="stTextInput"] input:focus,[data-testid="stTextArea"] textarea:focus,[data-testid="stNumberInput"] input:focus{
  border-color:var(--gh-blue)!important;box-shadow:0 0 0 3px rgba(40,120,208,.12)!important
}
div[data-testid="stExpander"],[data-testid="stForm"]{
  background:#FFFFFF!important;border:1px solid var(--gh-line)!important;border-radius:14px!important
}
.notice,.callout{
  border:1px solid #D7E7F7!important;background:#EEF6FF!important;color:#31516F!important;border-radius:13px!important
}
.footer{border-top:1px solid var(--gh-line)!important;color:var(--gh-muted)!important}
button:focus-visible,input:focus-visible,textarea:focus-visible{outline:3px solid rgba(40,120,208,.30)!important;outline-offset:2px}
@media(max-width:900px){
  .block-container{padding-left:1rem!important;padding-right:1rem!important}
  .hero{padding:1.55rem!important;border-radius:18px!important}
}
@media(max-width:600px){
  .block-container{padding-top:.8rem!important}
  .hero h1{font-size:1.95rem!important}
  .section-title{font-size:1.2rem!important}
  [data-testid="stMetric"]{padding:11px!important}
  [data-testid="stTabs"] [data-baseweb="tab-list"]{overflow-x:auto!important}
}
@media(prefers-reduced-motion:reduce){
  *,*::before,*::after{scroll-behavior:auto!important;transition:none!important;animation:none!important}
}


/* Accessibility contrast repair: keep every label readable on the light workspace. */
:root{
  --gh-ink:#1f2f43;
  --gh-muted:#53657a;
  --gh-subtle:#5d6f83;
}
.stApp,[data-testid="stAppViewContainer"],[data-testid="stMain"]{
  color:#26384d!important;
}
[data-testid="stCaptionContainer"],
[data-testid="stCaptionContainer"] *,
[data-testid="stSidebar"] [data-testid="stCaptionContainer"],
[data-testid="stSidebar"] [data-testid="stCaptionContainer"] *{
  color:#53657a!important;
  opacity:1!important;
  filter:none!important;
}
[data-testid="stSidebar"]{
  background:#ffffff!important;
  color:#26384d!important;
}
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"],
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p,
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] li,
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] a,
[data-testid="stSidebar"] [data-testid="stWidgetLabel"],
[data-testid="stSidebar"] [data-testid="stWidgetLabel"] *,
[data-testid="stSidebar"] label,
[data-testid="stSidebar"] label p,
[data-testid="stSidebar"] [data-testid="stRadio"] label p,
[data-testid="stSidebar"] [data-testid="stSlider"] label,
[data-testid="stSidebar"] [data-testid="stNumberInput"] label,
[data-testid="stSidebar"] [data-testid="stSelectbox"] label,
[data-testid="stSidebar"] [data-testid="stTextInput"] label{
  color:#33465c!important;
  opacity:1!important;
}
[data-testid="stSidebar"] .product-copy strong{
  color:#123b70!important;
}
[data-testid="stSidebar"] .product-copy span{
  color:#53657a!important;
  opacity:1!important;
}
[data-testid="stSidebar"] .product-index{
  color:#2878d0!important;
}
[data-testid="stSidebar"] .product-mark{
  color:#ffffff!important;
}
[data-testid="stSidebar"] [data-baseweb="select"]>div{
  background:#ffffff!important;
  border-color:#d6e1ec!important;
  color:#26384d!important;
}
[data-testid="stSidebar"] [data-baseweb="select"] *{
  color:#26384d!important;
}
[data-testid="stSidebar"] input,
[data-testid="stSidebar"] textarea{
  color:#26384d!important;
  -webkit-text-fill-color:#26384d!important;
}
[data-testid="stSidebar"] input::placeholder,
[data-testid="stSidebar"] textarea::placeholder{
  color:#718096!important;
  -webkit-text-fill-color:#718096!important;
  opacity:1!important;
}
/* Primary actions always use white text on a saturated blue surface. */
.stButton>button[kind="primary"],
.stButton>button[data-testid*="primary"],
.stFormSubmitButton>button[kind="primary"],
.stFormSubmitButton>button[data-testid*="primary"],
[data-testid="stBaseButton-primary"],
button[data-testid*="BaseButton-primary"],
[data-testid="stSidebar"] .stButton>button[kind="primary"],
[data-testid="stSidebar"] .stButton>button[data-testid*="primary"]{
  background:linear-gradient(110deg,#2878d0,#174f91)!important;
  color:#ffffff!important;
  -webkit-text-fill-color:#ffffff!important;
  border:1px solid transparent!important;
  font-weight:750!important;
}
.stButton>button[kind="primary"] *,
.stButton>button[data-testid*="primary"] *,
.stFormSubmitButton>button[kind="primary"] *,
[data-testid="stBaseButton-primary"] *,
button[data-testid*="BaseButton-primary"] *{
  color:inherit!important;
  -webkit-text-fill-color:inherit!important;
}
.stButton>button[kind="primary"]:hover,
.stButton>button[data-testid*="primary"]:hover,
[data-testid="stBaseButton-primary"]:hover{
  background:linear-gradient(110deg,#1f6bbd,#123f78)!important;
  color:#ffffff!important;
}
/* Secondary buttons remain pale with dark, readable labels. */
.stButton>button:not([kind="primary"]):not([data-testid*="primary"]),
.stDownloadButton>button,
.stFormSubmitButton>button:not([kind="primary"]):not([data-testid*="primary"]){
  color:#23466b!important;
  -webkit-text-fill-color:#23466b!important;
}
.stButton>button:not([kind="primary"]):not([data-testid*="primary"]) *,
.stDownloadButton>button *,
.stFormSubmitButton>button:not([kind="primary"]):not([data-testid*="primary"]) *{
  color:inherit!important;
  -webkit-text-fill-color:inherit!important;
}
/* Form values, placeholders, dropdowns, radios and checkboxes. */
[data-testid="stTextInput"] input,
[data-testid="stTextArea"] textarea,
[data-testid="stNumberInput"] input,
[data-testid="stDateInput"] input,
[data-testid="stTimeInput"] input,
[data-baseweb="select"]>div{
  color:#26384d!important;
  -webkit-text-fill-color:#26384d!important;
  opacity:1!important;
}
[data-testid="stTextInput"] input::placeholder,
[data-testid="stTextArea"] textarea::placeholder,
[data-testid="stNumberInput"] input::placeholder{
  color:#718096!important;
  -webkit-text-fill-color:#718096!important;
  opacity:1!important;
}
[data-testid="stRadio"] label,
[data-testid="stRadio"] label p,
[data-testid="stCheckbox"] label,
[data-testid="stCheckbox"] label p,
[data-testid="stSelectbox"] label,
[data-testid="stMultiSelect"] label,
[data-testid="stSlider"] label,
[data-testid="stNumberInput"] label,
[data-testid="stTextInput"] label,
[data-testid="stTextArea"] label{
  color:#33465c!important;
  opacity:1!important;
}
/* Tables and dataframe cells use dark text on light surfaces. */
[data-testid="stDataFrame"],
[data-testid="stTable"]{
  color:#26384d!important;
  --gdg-text-dark:#26384d;
  --gdg-text-medium:#53657a;
  --gdg-bg-cell:#ffffff;
  --gdg-bg-header:#edf3f9;
  --gdg-accent-color:#2878d0;
}
/* Alerts, expanders and code blocks have explicit foreground colours. */
[data-testid="stAlert"] [data-testid="stMarkdownContainer"],
[data-testid="stAlert"] [data-testid="stMarkdownContainer"] *{
  color:#33465c!important;
  opacity:1!important;
}
[data-testid="stExpander"] summary,
[data-testid="stExpander"] summary *{
  color:#26384d!important;
}
[data-testid="stCode"] pre,
[data-testid="stCode"] code{
  color:#e7eff8!important;
}
[data-testid="stMarkdownContainer"] a{
  color:#1f65ad!important;
  text-decoration-color:rgba(31,101,173,.45);
}
[data-testid="stMarkdownContainer"] a:hover{
  color:#12477f!important;
}
[data-testid="stTabs"] button[role="tab"]{
  color:#53657a!important;
  opacity:1!important;
}
[data-testid="stTabs"] button[role="tab"][aria-selected="true"]{
  color:#123b70!important;
}


/* Final portfolio accessibility layer: explicit light-surface contrast for Streamlit widgets. */
:root{color-scheme:light}
.stApp,[data-testid="stAppViewContainer"],[data-testid="stMain"]{color:#26384D!important}
[data-testid="stMain"] [data-testid="stMarkdownContainer"] p,[data-testid="stMain"] [data-testid="stMarkdownContainer"] li,[data-testid="stMain"] [data-testid="stWidgetLabel"],[data-testid="stMain"] [data-testid="stCaptionContainer"],[data-testid="stMain"] [data-testid="stCaptionContainer"] *,[data-testid="stMain"] label{color:#33465C!important;opacity:1!important}
[data-testid="stMain"] .hero h1,[data-testid="stMain"] .hero h2,[data-testid="stMain"] .hero h3,[data-testid="stMain"] .hero p,[data-testid="stMain"] .hero span,[data-testid="stMain"] .hero strong,[data-testid="stMain"] .hero small{color:#FFFFFF!important}
[data-testid="stSidebar"],[data-testid="stSidebar"] [data-testid="stSidebarContent"]{background:#FFFFFF!important;color:#26384D!important}
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"],[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] *,[data-testid="stSidebar"] [data-testid="stWidgetLabel"],[data-testid="stSidebar"] [data-testid="stWidgetLabel"] *,[data-testid="stSidebar"] label,[data-testid="stSidebar"] label *,[data-testid="stSidebar"] [data-testid="stCaptionContainer"],[data-testid="stSidebar"] [data-testid="stCaptionContainer"] *{color:#33465C!important;opacity:1!important}
[data-baseweb="select"]>div{background:#FFFFFF!important;color:#26384D!important;border-color:#D6E1EC!important}
[data-baseweb="select"] input,[data-baseweb="select"] [role="combobox"],[data-baseweb="select"] span,[data-baseweb="select"] div{color:#26384D!important;-webkit-text-fill-color:#26384D!important;opacity:1!important}
[data-baseweb="select"] svg{fill:#53657A!important;color:#53657A!important}
[data-baseweb="popover"],[data-baseweb="popover"]>div,[data-baseweb="menu"],[role="listbox"]{background:#FFFFFF!important;color:#26384D!important}
[role="option"],[role="listbox"] [role="option"]{background:#FFFFFF!important;color:#26384D!important;-webkit-text-fill-color:#26384D!important;opacity:1!important}
[role="option"]:hover,[role="option"][aria-selected="true"],[role="option"][data-highlighted="true"]{background:#EAF3FF!important;color:#123B70!important;-webkit-text-fill-color:#123B70!important}
[role="option"] *{color:inherit!important;-webkit-text-fill-color:inherit!important}
[data-testid="stTextInput"] input,[data-testid="stNumberInput"] input,[data-testid="stTextArea"] textarea,[data-testid="stDateInput"] input{background:#FFFFFF!important;color:#26384D!important;-webkit-text-fill-color:#26384D!important;border-color:#D6E1EC!important}
[data-testid="stTextInput"] input::placeholder,[data-testid="stNumberInput"] input::placeholder,[data-testid="stTextArea"] textarea::placeholder{color:#718096!important;-webkit-text-fill-color:#718096!important;opacity:1!important}
[data-testid="stAlert"],[data-testid="stAlert"]>div{background:#EEF6FF!important;color:#24425E!important;border-color:#CFE0F2!important}
[data-testid="stAlert"] [data-testid="stMarkdownContainer"],[data-testid="stAlert"] [data-testid="stMarkdownContainer"] *,[data-testid="stAlert"] p,[data-testid="stAlert"] span{color:#24425E!important;-webkit-text-fill-color:#24425E!important;opacity:1!important}
.notice,.callout{background:#EEF6FF!important;color:#31516F!important;border:1px solid #D7E7F7!important}.notice *,.callout *{color:#31516F!important;opacity:1!important}
[data-testid="stExpander"],[data-testid="stExpander"] details,[data-testid="stForm"]{background:#FFFFFF!important;color:#26384D!important}
[data-testid="stExpander"] summary,[data-testid="stExpander"] summary *,[data-testid="stExpander"] [data-testid="stMarkdownContainer"],[data-testid="stExpander"] [data-testid="stMarkdownContainer"] *{color:#26384D!important;opacity:1!important}
.stButton>button[kind="primary"],.stButton>button[data-testid*="primary"],.stFormSubmitButton>button[kind="primary"],[data-testid="stBaseButton-primary"]{background:#2878D0!important;color:#FFFFFF!important;-webkit-text-fill-color:#FFFFFF!important;border-color:#2878D0!important}
.stButton>button:not([kind="primary"]),.stDownloadButton>button,.stFormSubmitButton>button:not([kind="primary"]){background:#F1F6FC!important;color:#23466B!important;-webkit-text-fill-color:#23466B!important;border-color:#D5E4F3!important}
.stButton>button:disabled,.stDownloadButton>button:disabled{background:#F1F4F7!important;color:#718096!important;-webkit-text-fill-color:#718096!important}
[data-testid="stDataFrame"],[data-testid="stTable"]{--gdg-text-dark:#26384D;--gdg-text-medium:#53657A;--gdg-bg-cell:#FFFFFF;--gdg-bg-header:#EDF3F9;--gdg-accent-color:#2878D0}


/* Portfolio-wide accessibility repair: explicit contrast for Streamlit and BaseWeb widgets. */
:root { color-scheme: light; --portfolio-ink:#26384D; --portfolio-muted:#53657A; --portfolio-border:#D9E4EF; }
html,body,[data-testid="stAppViewContainer"],[data-testid="stMain"],.stApp{color:var(--portfolio-ink)!important}
[data-testid="stMarkdownContainer"],[data-testid="stMarkdownContainer"] p,[data-testid="stMarkdownContainer"] li,[data-testid="stWidgetLabel"],[data-testid="stWidgetLabel"] *,[data-testid="stCaptionContainer"],[data-testid="stCaptionContainer"] p,[data-testid="stMetricLabel"],[data-testid="stMetricValue"],label{color:var(--portfolio-ink)!important;opacity:1!important}
.hero,.hero *{color:#FFFFFF}.hero p{color:#E5EFFA!important}.hero .eyebrow{color:#F8D99F!important}
[data-testid="stSidebar"],[data-testid="stSidebar"] [data-testid="stSidebarContent"]{background:#FFFFFF!important;color:var(--portfolio-ink)!important}
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"],[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] *,[data-testid="stSidebar"] [data-testid="stWidgetLabel"],[data-testid="stSidebar"] [data-testid="stWidgetLabel"] *,[data-testid="stSidebar"] label,[data-testid="stSidebar"] label *,[data-testid="stSidebar"] [data-testid="stCaptionContainer"],[data-testid="stSidebar"] [data-testid="stCaptionContainer"] *{color:var(--portfolio-ink)!important;opacity:1!important}
[data-testid="stSidebar"] [data-testid="stCaptionContainer"],[data-testid="stSidebar"] [data-testid="stCaptionContainer"] *{color:var(--portfolio-muted)!important}
[data-testid="stSidebar"] .product-copy strong{color:#123B70!important}[data-testid="stSidebar"] .product-copy span{color:#53657A!important}[data-testid="stSidebar"] .product-index{color:#2878D0!important}
[data-testid="stSidebar"] [data-testid="stRadio"] label p{color:#33465C!important}[data-testid="stSidebar"] [data-testid="stRadio"] label:has(input:checked) p{color:#123B70!important}
[data-testid="stSelectbox"] [data-baseweb="select"]>div,[data-testid="stMultiSelect"] [data-baseweb="select"]>div,[data-baseweb="select"]>div{background:#FFFFFF!important;color:var(--portfolio-ink)!important;border-color:var(--portfolio-border)!important}
[data-testid="stSelectbox"] [data-baseweb="select"] *,[data-testid="stMultiSelect"] [data-baseweb="select"] *,[data-baseweb="select"] input,[data-baseweb="select"] [role="combobox"]{color:var(--portfolio-ink)!important;-webkit-text-fill-color:var(--portfolio-ink)!important}
[data-baseweb="popover"],[data-baseweb="popover"]>div,[data-baseweb="menu"],ul[role="listbox"]{background:#FFFFFF!important;color:var(--portfolio-ink)!important}
[data-baseweb="popover"] *,[data-baseweb="menu"] *,[role="listbox"] *,[role="option"]{color:var(--portfolio-ink)!important;-webkit-text-fill-color:var(--portfolio-ink)!important}
[role="option"]:hover,[role="option"][aria-selected="true"]{background:#EAF3FF!important;color:#123B70!important}
[data-testid="stTextInput"] input,[data-testid="stNumberInput"] input,[data-testid="stTextArea"] textarea,[data-testid="stDateInput"] input{background:#FFFFFF!important;color:var(--portfolio-ink)!important;-webkit-text-fill-color:var(--portfolio-ink)!important;border-color:var(--portfolio-border)!important}
[data-testid="stTextInput"] input::placeholder,[data-testid="stNumberInput"] input::placeholder,[data-testid="stTextArea"] textarea::placeholder{color:#718096!important;-webkit-text-fill-color:#718096!important;opacity:1!important}
[data-testid="stAlert"]{background:#EEF6FF!important;border:1px solid #CFE0F2!important;color:#294967!important}
[data-testid="stAlert"] [data-testid="stMarkdownContainer"],[data-testid="stAlert"] [data-testid="stMarkdownContainer"] *,[data-testid="stAlert"] p,[data-testid="stAlert"] span{color:#294967!important;-webkit-text-fill-color:#294967!important;opacity:1!important}
.notice,.callout{background:#EEF6FF!important;color:#294967!important;border:1px solid #CFE0F2!important}.notice *,.callout *{color:#294967!important}
.stButton>button,.stDownloadButton>button,.stFormSubmitButton>button{background:#F1F6FC!important;color:#123B70!important;-webkit-text-fill-color:#123B70!important;border:1px solid #D5E4F3!important}
.stButton>button[kind="primary"],.stButton>button[data-testid*="primary"],.stFormSubmitButton>button[kind="primary"],[data-testid="stBaseButton-primary"]{background:#2878D0!important;color:#FFFFFF!important;-webkit-text-fill-color:#FFFFFF!important;border-color:#2878D0!important}
.stButton>button:disabled,.stDownloadButton>button:disabled{background:#F1F4F7!important;color:#7A8796!important;-webkit-text-fill-color:#7A8796!important}
[data-testid="stExpander"] summary,[data-testid="stExpander"] summary *,[data-testid="stTabs"] button[role="tab"]{color:#33465C!important;opacity:1!important}
[data-testid="stTabs"] button[role="tab"][aria-selected="true"]{color:#123B70!important}
[data-testid="stDataFrame"],[data-testid="stTable"]{--gdg-text-dark:#26384D;--gdg-text-medium:#53657A;--gdg-bg-cell:#FFFFFF;--gdg-bg-header:#EDF3F9;--gdg-accent-color:#2878D0}
[data-testid="stCode"] pre,[data-testid="stCode"] code{background:#14243A!important;color:#E7EFF8!important}

</style>
""", unsafe_allow_html=True)


def section(kicker: str, title: str, copy: str) -> None:
    st.markdown(
        f'<div class="section-kicker">{kicker}</div><div class="section-title">{title}</div><div class="section-copy">{copy}</div>',
        unsafe_allow_html=True,
    )


def style_chart(fig: go.Figure, height: int = 350) -> go.Figure:
    fig.update_layout(
        template="portfolio_modern", height=height, margin=dict(l=12, r=12, t=54, b=12),
        paper_bgcolor="rgba(255,255,255,0)", plot_bgcolor="rgba(255,255,255,0)",
        font=dict(family="Arial, sans-serif", color="#53647a", size=12),
        title=dict(font=dict(size=14, color="#1d2c43"), x=0.02, xanchor="left"),
        legend_title_text="",
    )
    fig.update_xaxes(showgrid=False, linecolor="#e6ebf2")
    fig.update_yaxes(gridcolor="#edf1f6", zeroline=False)
    return fig


@st.cache_data(show_spinner=False)
def cached_simulation(n_events: int, seed: int, threshold: float) -> dict:
    return run_soc_simulation(n_events=n_events, seed=seed, threshold=threshold)


def network_figure(events: pd.DataFrame) -> go.Figure:
    graph = build_communication_graph(events, max_edges=30)
    figure = go.Figure()
    if graph.number_of_edges() == 0:
        return style_chart(figure, 360)
    positions = nx.spring_layout(graph, seed=42, k=0.85)
    edge_x, edge_y = [], []
    for source, target in graph.edges():
        x0, y0 = positions[source]
        x1, y1 = positions[target]
        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])
    figure.add_trace(go.Scatter(
        x=edge_x, y=edge_y, mode="lines",
        line=dict(width=1.1, color="#b8c8d6"), hoverinfo="skip", name="Observed flow",
    ))
    node_x, node_y, labels, colours, sizes = [], [], [], [], []
    for node, attributes in graph.nodes(data=True):
        x, y = positions[node]
        node_x.append(x)
        node_y.append(y)
        labels.append(node)
        colours.append("#0d9488" if attributes["role"] == "Source" else "#315f91")
        sizes.append(15 if attributes["role"] == "Source" else 12)
    figure.add_trace(go.Scatter(
        x=node_x, y=node_y, mode="markers+text", text=labels, textposition="top center",
        marker=dict(size=sizes, color=colours, line=dict(width=1, color="#fff")),
        hovertemplate="%{text}<extra>Simulated network node</extra>", name="Network nodes",
    ))
    figure.update_xaxes(visible=False)
    figure.update_yaxes(visible=False)
    return style_chart(figure, 390)


def update_case(incident_id: str, status: str | None = None, owner: str | None = None) -> None:
    cases = st.session_state["soc_incidents"]
    selected = cases["incident_id"].eq(incident_id)
    if status is not None:
        cases.loc[selected, "status"] = status
    if owner is not None:
        cases.loc[selected, "owner"] = owner
    st.session_state["soc_incidents"] = cases


def refresh_scenario() -> None:
    st.session_state["scenario_seed"] += 1
    st.session_state["run_requested"] = True


if "scenario_seed" not in st.session_state:
    st.session_state["scenario_seed"] = 42

with st.sidebar:
    st.markdown(
        """<div class="product-brand"><div class="product-mark">⬡</div><div class="product-copy"><strong>SENTINEL AI</strong><span>SECURITY OPERATIONS CENTRE</span></div><div class="product-index">08</div></div>""",
        unsafe_allow_html=True,
    )
    st.caption("Security operations & threat intelligence")
    st.divider()
    st.markdown("### SCENARIO CONTROLS")
    n_events = st.slider("Network events", 1200, 8000, 4200, 400, key="n_events")
    threshold = st.slider("Alert sensitivity", 0.30, 0.90, 0.58, 0.01, key="alert_threshold")
    st.caption("Lower thresholds surface more events for analyst review.")
    st.caption(f"Scenario seed · {st.session_state['scenario_seed']}")
    run_clicked = st.button("Run detection pipeline", type="primary", use_container_width=True)
    st.button("Generate new scenario", on_click=refresh_scenario, use_container_width=True)
    st.divider()
    st.markdown("### WORKSPACE NAVIGATION")
    page = st.radio(
        "Navigate",
        ["Command centre", "Threat hunting", "Incident queue", "IOC intelligence",
         "ATT&CK coverage", "Model evaluation", "Methodology & exports"],
        label_visibility="collapsed",
    )
    st.divider()
    st.caption("SIMULATION ENVIRONMENT")
    st.markdown("**Synthetic network telemetry**")
    st.caption("No live traffic · No paid cloud services")
    st.markdown("[GitHub repository ↗](https://github.com/trevorsixey-svg/ai-cybersecurity-threat-intelligence)")

configuration = (n_events, int(st.session_state["scenario_seed"]), threshold)
should_run = run_clicked or bool(st.session_state.pop("run_requested", False)) or "soc_result" not in st.session_state
if should_run:
    with st.spinner("Generating telemetry, training detection models and correlating indicators..."):
        result = cached_simulation(*configuration)
        st.session_state["soc_result"] = result
        st.session_state["soc_config"] = configuration
        st.session_state["soc_incidents"] = result["incidents"].copy()
elif st.session_state.get("soc_config") != configuration:
    st.info("Scenario settings have changed. Select Run detection pipeline to apply them.")

result = st.session_state["soc_result"]
events = result["events"]
ioc_feed = result["ioc_feed"]
incidents = st.session_state["soc_incidents"]
summary = result["summary"]
alerts = events.loc[events["alert"]]

st.markdown(
    """<div class="product-topbar">
      <div class="product-topbar__left">
        <span class="product-topbar__mark">⬡</span>
        <span class="product-topbar__identity">
          <strong>SENTINEL AI</strong>
          <small>SECURITY OPERATIONS CENTRE</small>
        </span>
      </div>
      <div class="product-topbar__right">
        <span class="product-topbar__tag"><span class="product-topbar__dot"></span> INTERACTIVE WORKSPACE</span>
        <span class="product-topbar__index">PORTFOLIO / 08 OF 10</span>
      </div>
    </div>""",
    unsafe_allow_html=True,
)

st.markdown(
    """<section class="hero"><div class="eyebrow">AI SECURITY ANALYTICS · THREAT INTELLIGENCE · DEFENSIVE OPERATIONS</div>
    <h1>SENTINEL AI</h1><p>An explainable security operations workbench combining supervised intrusion classification, anomaly detection, transparent detection rules, synthetic IOC correlation and MITRE ATT&amp;CK context.</p>
    <div class="chips"><span>AI threat detection</span><span>Network anomaly analytics</span><span>IOC correlation</span><span>Incident investigation</span></div></section>""",
    unsafe_allow_html=True,
)
st.markdown(
    '<div class="notice"><strong>Research demonstrator:</strong> all network records and threat indicators are synthetic and use documentation-only IP ranges. Risk scores are investigation-prioritisation signals, not proof of compromise. This application does not monitor or block live traffic.</div>',
    unsafe_allow_html=True,
)

if page == "Command centre":
    section("01 / SECURITY OVERVIEW", "Threat landscape at a glance", "A consolidated view of simulated network activity, alert severity and the current detection posture.")
    metrics = st.columns(4)
    metrics[0].metric("Network events", f"{summary['events']:,}")
    metrics[1].metric("Alerts raised", f"{summary['alerts']:,}")
    metrics[2].metric("Critical signals", f"{summary['critical_alerts']:,}")
    metrics[3].metric("IOC correlations", f"{summary['ioc_matches']:,}")
    left, right = st.columns([1.05, 0.95])
    with left:
        severity = alerts.groupby("severity").size().reindex(
            ["Critical", "High", "Medium", "Low"], fill_value=0
        ).rename_axis("severity").reset_index(name="alerts")
        chart = px.bar(
            severity, x="severity", y="alerts", color="severity", title="Alert severity distribution",
            color_discrete_map={"Critical": "#b93843", "High": "#d97735", "Medium": "#d5a13a", "Low": "#16877f"},
        )
        st.plotly_chart(style_chart(chart), use_container_width=True)
    with right:
        families = alerts.groupby("predicted_family").size().sort_values(
            ascending=False
        ).rename_axis("family").reset_index(name="alerts")
        chart = px.pie(
            families, names="family", values="alerts", hole=0.62,
            title="Detected activity by predicted family",
            color_discrete_sequence=["#0d9488", "#315f91", "#d79a32", "#7b6ca8", "#c65b61", "#5b8eaa"],
        )
        st.plotly_chart(style_chart(chart), use_container_width=True)
    section("NETWORK OBSERVABILITY", "Simulated communication graph", "The most frequent source-to-destination relationships in the current scenario.")
    st.plotly_chart(network_figure(events), use_container_width=True)
    hourly = events.set_index("timestamp").resample("6h").size().rename("flows").reset_index()
    chart = px.area(hourly, x="timestamp", y="flows", title="Network activity over time", color_discrete_sequence=["#168b88"])
    st.plotly_chart(style_chart(chart, 320), use_container_width=True)
    st.caption(f"Model test ROC-AUC: {result['model_metrics']['roc_auc']:.3f} · Scenario seed: {summary['seed']} · Synthetic attack prevalence: {summary['attack_prevalence']:.1%}")

elif page == "Threat hunting":
    section("02 / THREAT HUNTING", "Network telemetry explorer", "Filter scored flow records to examine suspicious behaviour and the evidence behind each alert.")
    c1, c2, c3 = st.columns(3)
    protocols = c1.multiselect("Protocol", sorted(events["protocol"].unique()), default=sorted(events["protocol"].unique()))
    severities = c2.multiselect("Severity", ["Critical", "High", "Medium", "Low"], default=["Critical", "High", "Medium"])
    min_risk = c3.slider("Minimum risk score", 0.0, 1.0, 0.45, 0.05)
    source_query = st.text_input("Source IP contains", placeholder="e.g. 198.51.100")
    filtered = events[
        events["protocol"].isin(protocols)
        & events["severity"].isin(severities)
        & events["risk_score"].ge(min_risk)
    ]
    if source_query.strip():
        filtered = filtered[filtered["src_ip"].str.contains(source_query.strip(), regex=False)]
    st.metric("Matching telemetry records", f"{len(filtered):,}")
    columns = [
        "event_id", "timestamp", "src_ip", "dst_ip", "protocol", "dst_port",
        "predicted_family", "risk_score", "severity", "ioc_match", "rule_reasons",
    ]
    st.dataframe(filtered[columns].sort_values("risk_score", ascending=False).head(500), use_container_width=True, hide_index=True)
    if not filtered.empty:
        selected_event = st.selectbox(
            "Inspect event", filtered.sort_values("risk_score", ascending=False)["event_id"].head(500).tolist()
        )
        row = filtered.loc[filtered["event_id"].eq(selected_event)].iloc[0]
        left, right = st.columns(2)
        with left:
            st.markdown("#### Detection evidence")
            st.json({
                "risk_score": round(float(row["risk_score"]), 4),
                "attack_probability": round(float(row["attack_probability"]), 4),
                "anomaly_score": round(float(row["anomaly_score"]), 4),
                "rule_reasons": row["rule_reasons"],
                "IOC_match": bool(row["ioc_match"]),
            })
        with right:
            st.markdown("#### ATT&CK context")
            st.write(f"**Tactic:** {row['tactic']}")
            st.write(f"**Technique:** {row['technique_id']} — {row['technique']}")
            if str(row["technique_url"]).startswith("https://"):
                st.markdown(f"[Open MITRE ATT&CK reference]({row['technique_url']})")
    st.download_button("Download filtered telemetry", filtered[columns].to_csv(index=False), "sentinel_threat_hunt.csv", "text/csv")

elif page == "Incident queue":
    section("03 / INCIDENT RESPONSE WORKSPACE", "Investigation case queue", "Review grouped alerts and update the lifecycle of each synthetic case.")
    if incidents.empty:
        st.success("No incidents were generated at the current alert threshold. Try lowering alert sensitivity and rerunning the pipeline.")
    else:
        c1, c2 = st.columns(2)
        status_filter = c1.multiselect("Case status", ["New", "Investigating", "Contained", "Resolved"], default=["New", "Investigating", "Contained"])
        severity_filter = c2.multiselect("Severity", ["Critical", "High", "Medium", "Low"], default=["Critical", "High", "Medium"])
        visible = incidents[incidents["status"].isin(status_filter) & incidents["severity"].isin(severity_filter)]
        st.dataframe(visible, use_container_width=True, hide_index=True)
        case_id = st.selectbox("Select case", incidents["incident_id"].tolist())
        case = incidents.loc[incidents["incident_id"].eq(case_id)].iloc[0]
        a, b, c = st.columns(3)
        a.metric("Maximum risk", f"{case['max_risk']:.1%}")
        b.metric("Related events", int(case["event_count"]))
        c.metric("Severity", case["severity"])
        owner = st.text_input("Analyst / case owner", value=str(case["owner"]), key=f"owner_{case_id}")
        buttons = st.columns(3)
        if buttons[0].button("Start investigation", use_container_width=True):
            update_case(case_id, "Investigating", owner.strip() or "Unassigned")
            st.rerun()
        if buttons[1].button("Mark contained", use_container_width=True):
            update_case(case_id, "Contained", owner.strip() or "Unassigned")
            st.rerun()
        if buttons[2].button("Resolve case", use_container_width=True):
            update_case(case_id, "Resolved", owner.strip() or "Unassigned")
            st.rerun()
        st.download_button("Export incident register", incidents.to_csv(index=False), "sentinel_incident_register.csv", "text/csv")

elif page == "IOC intelligence":
    section("04 / THREAT INTELLIGENCE", "Indicator correlation workspace", "Correlate synthetic source addresses with a lab-generated indicator list.")
    a, b = st.columns(2)
    a.metric("Synthetic indicators", len(ioc_feed))
    b.metric("Matched network events", int(events["ioc_match"].sum()))
    st.dataframe(ioc_feed, use_container_width=True, hide_index=True)
    matches = events.loc[events["ioc_match"]]
    if not matches.empty:
        chart = px.bar(
            matches.groupby("src_ip").size().sort_values(ascending=False).head(12).rename_axis("indicator").reset_index(name="matched_events"),
            x="indicator", y="matched_events", title="Observed matches by synthetic indicator",
            color_discrete_sequence=["#0d9488"],
        )
        st.plotly_chart(style_chart(chart), use_container_width=True)
        st.dataframe(
            matches[["event_id", "timestamp", "src_ip", "dst_ip", "risk_score", "severity", "predicted_family"]].head(300),
            use_container_width=True, hide_index=True,
        )
    st.warning("This is a synthetic IOC feed created for the demonstration. It is not connected to live threat intelligence providers.")

elif page == "ATT&CK coverage":
    section("05 / ATT&CK MAPPING", "Detection-to-technique context", "Explore the ATT&CK techniques associated with model-predicted activity. These mappings support investigation; they do not establish attribution.")
    mapped = alerts.loc[alerts["technique_id"].ne("Unmapped / likely benign")]
    if mapped.empty:
        st.info("No mapped alert families in the current scenario.")
    else:
        coverage = mapped.groupby(
            ["tactic", "technique_id", "technique", "technique_url"], as_index=False
        ).agg(alerts=("event_id", "count"), maximum_risk=("risk_score", "max")).sort_values("alerts", ascending=False)
        st.dataframe(coverage, use_container_width=True, hide_index=True)
        chart = px.bar(
            coverage, x="technique_id", y="alerts", color="tactic",
            hover_data=["technique", "maximum_risk"], title="Alert volume by mapped ATT&CK technique",
            color_discrete_sequence=["#0d9488", "#315f91", "#d79a32", "#7b6ca8", "#c65b61"],
        )
        st.plotly_chart(style_chart(chart), use_container_width=True)
    st.markdown("#### Reference catalogue")
    catalogue = pd.DataFrame([{"family": family, **mapping} for family, mapping in MITRE_MAP.items()])
    st.dataframe(catalogue, use_container_width=True, hide_index=True)

elif page == "Model evaluation":
    section("06 / MODEL ASSURANCE", "Detection model performance", "Held-out evaluation on a separate synthetic training benchmark. These metrics are not real-world security performance claims.")
    metrics = result["model_metrics"]
    cards = st.columns(4)
    cards[0].metric("ROC-AUC", f"{metrics['roc_auc']:.3f}")
    cards[1].metric("Average precision", f"{metrics['average_precision']:.3f}")
    cards[2].metric("Recall", f"{metrics['recall']:.3f}")
    cards[3].metric("F1 score", f"{metrics['f1']:.3f}")
    st.dataframe(pd.DataFrame([metrics]), use_container_width=True, hide_index=True)
    importance = result["feature_importance"].head(14).sort_values("importance")
    chart = px.bar(importance, x="importance", y="feature", orientation="h", title="Random Forest feature importance", color_discrete_sequence=["#16877f"])
    st.plotly_chart(style_chart(chart, 440), use_container_width=True)
    st.markdown("#### Detection architecture")
    st.write("Random Forest multiclass classifier + Isolation Forest fitted on generated benign flows + transparent rule signals + synthetic IOC matching.")
    st.info("The synthetic generator contains deliberately learnable patterns to exercise the detection pipeline. Do not compare these scores with operational IDS benchmarks.")

else:
    section("07 / RESEARCH & GOVERNANCE", "Methodology, reproducibility and exports", "Inspect the current scenario summary and download artefacts for independent review.")
    with st.expander("Current scenario summary", expanded=True):
        st.json(summary)
    st.download_button("Download scored telemetry", events.to_csv(index=False), "sentinel_scored_telemetry.csv", "text/csv")
    st.download_button("Download IOC feed", ioc_feed.to_csv(index=False), "sentinel_synthetic_ioc_feed.csv", "text/csv")
    st.download_button("Download incident register", incidents.to_csv(index=False), "sentinel_incident_register.csv", "text/csv")
    st.download_button("Download model metrics", json.dumps(result["model_metrics"], indent=2), "sentinel_model_metrics.json", "application/json")
    st.markdown("[Architecture documentation](https://github.com/trevorsixey-svg/ai-cybersecurity-threat-intelligence/blob/main/docs/architecture.md) · [Detection methodology](https://github.com/trevorsixey-svg/ai-cybersecurity-threat-intelligence/blob/main/docs/methodology.md) · [API documentation](https://github.com/trevorsixey-svg/ai-cybersecurity-threat-intelligence/blob/main/docs/api.md)")

st.markdown(
    '<div class="footer"><strong>SENTINEL AI</strong> · Defensive cybersecurity analytics · v1.0.0<br>Synthetic telemetry · Local inference · Research demonstrator</div>',
    unsafe_allow_html=True,
)
