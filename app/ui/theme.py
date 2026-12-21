"""Visual layer: CSS and small HTML builders. All user text is HTML-escaped."""
from __future__ import annotations

import html
import re
from typing import Dict, Iterable, List

from app.protection.redactor import PLACEHOLDER_RE
from app.protection.leak_check import mask

TYPE_STYLE: Dict[str, tuple] = {
    "PERSON": ("#a78bfa", "👤"), "PHONE": ("#38bdf8", "📞"), "EMAIL": ("#34d399", "✉️"),
    "CNIC": ("#f87171", "🪪"), "API_KEY": ("#fb7185", "🔑"), "PASSWORD": ("#fb923c", "🔒"),
    "BANK_ACCOUNT": ("#fbbf24", "🏦"), "IBAN": ("#facc15", "💳"),
    "IP_ADDRESS": ("#2dd4bf", "🌐"), "PROMPT_INJECTION": ("#e879f9", "☠️"),
}
DECISION_STYLE = {
    "ALLOW": ("#22c55e", "✅", "Clear to send", "No configured sensitive entity was detected."),
    "WARN": ("#f59e0b", "⚠️", "Review before sending", "Low-severity information was found."),
    "REDACT": ("#818cf8", "🧼", "Redacted and safe to review", "Sensitive values were replaced with placeholders."),
    "BLOCK": ("#ef4444", "⛔", "Blocked", "A block rule or the leak check stopped this prompt."),
}
ACTION_ICON = {"allow": "⚪", "warn": "🟡", "redact": "🟣", "block": "🔴"}


def esc(value: str) -> str:
    return html.escape(value, quote=True)


def color_of(entity_type: str) -> str:
    return TYPE_STYLE.get(entity_type, ("#94a3b8", "•"))[0]


def icon_of(entity_type: str) -> str:
    return TYPE_STYLE.get(entity_type, ("#94a3b8", "•"))[1]


def _eid(placeholder: str) -> str:
    return placeholder.strip("[]")


CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap');
:root{--bg:#070b16;--card:rgba(255,255,255,.045);--line:rgba(255,255,255,.10);--txt:#e6ebf5;--mut:#93a0b8;--acc:#7c9cff;--acc2:#c084fc}
html,body,[class*="css"]{font-family:'Inter',system-ui,sans-serif}
.stApp{background:radial-gradient(1100px 600px at 10% -10%,rgba(124,156,255,.18),transparent 60%),radial-gradient(900px 500px at 95% 0%,rgba(192,132,252,.16),transparent 55%),var(--bg);color:var(--txt)}
.block-container{padding-top:1.6rem;max-width:1250px}
header[data-testid="stHeader"]{background:transparent}
section[data-testid="stSidebar"]{background:rgba(10,15,30,.92);border-right:1px solid var(--line)}
h1,h2,h3{letter-spacing:-.01em}

/* hero */
.pf-hero{position:relative;overflow:hidden;border:1px solid var(--line);border-radius:22px;padding:26px 30px;margin-bottom:18px;
 background:linear-gradient(120deg,rgba(124,156,255,.16),rgba(192,132,252,.12) 55%,rgba(45,212,191,.10));animation:pf-in .6s ease both}
.pf-hero:before{content:"";position:absolute;inset:-40%;background:conic-gradient(from 0deg,transparent,rgba(124,156,255,.18),transparent 30%);animation:pf-spin 14s linear infinite}
.pf-hero>*{position:relative}
.pf-row{display:flex;gap:18px;align-items:center;flex-wrap:wrap}
.pf-shield{font-size:54px;animation:pf-float 3.2s ease-in-out infinite;filter:drop-shadow(0 8px 18px rgba(124,156,255,.55))}
.pf-title{font-size:2.3rem;font-weight:800;line-height:1.05;background:linear-gradient(90deg,#fff,#a5b4fc 45%,#e9d5ff);-webkit-background-clip:text;background-clip:text;color:transparent}
.pf-sub{color:var(--mut);margin-top:6px;max-width:760px}
.pf-pills{display:flex;gap:10px;flex-wrap:wrap;margin-top:16px}
.pf-pill{border:1px solid var(--line);background:rgba(255,255,255,.06);border-radius:999px;padding:6px 14px;font-size:.82rem;color:var(--txt);backdrop-filter:blur(6px)}
.pf-pill b{color:#fff}
.pf-dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:7px;background:var(--c,#22c55e);box-shadow:0 0 10px var(--c,#22c55e);animation:pf-pulse 2s infinite}

/* cards */
.pf-card{border:1px solid var(--line);background:var(--card);border-radius:18px;padding:16px 18px;backdrop-filter:blur(8px);animation:pf-in .45s ease both}
.pf-h{font-size:.74rem;text-transform:uppercase;letter-spacing:.12em;color:var(--mut);margin-bottom:10px;font-weight:600}
.pf-metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(112px,1fr));gap:12px;margin:14px 0}
.pf-metric{border:1px solid var(--line);background:var(--card);border-radius:16px;padding:14px 16px;transition:transform .2s,border-color .2s;animation:pf-in .5s ease both}
.pf-metric:hover{transform:translateY(-3px);border-color:var(--c,var(--acc))}
.pf-metric .v{font-size:1.9rem;font-weight:800;color:var(--c,#fff)}
.pf-metric .l{font-size:.78rem;color:var(--mut)}

/* decision */
.pf-decision{display:flex;gap:18px;align-items:center;border-radius:20px;padding:18px 22px;border:1px solid color-mix(in srgb,var(--c) 55%,transparent);
 background:linear-gradient(120deg,color-mix(in srgb,var(--c) 22%,transparent),rgba(255,255,255,.03));animation:pf-in .4s ease both}
.pf-decision.BLOCK{animation:pf-in .4s ease both,pf-shake .5s .3s}
.pf-decision .ic{font-size:2.6rem}
.pf-decision .w{font-size:1.5rem;font-weight:800;color:var(--c)}
.pf-decision ul{margin:6px 0 0 18px;padding:0;color:var(--txt);font-size:.9rem}

/* stepper */
.pf-steps{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin:14px 0}
.pf-step{position:relative;border:1px solid var(--line);border-radius:14px;padding:12px;background:var(--card);animation:pf-in .5s ease both;animation-delay:calc(var(--i)*110ms)}
.pf-step .t{font-weight:700;font-size:.86rem}.pf-step .s{font-size:.76rem;color:var(--mut);margin-top:2px}
.pf-step .b{width:26px;height:26px;border-radius:50%;display:grid;place-items:center;font-size:.8rem;margin-bottom:8px;background:var(--c);color:#06101f;font-weight:800}
.pf-step.ok{--c:#34d399}.pf-step.warn{--c:#fbbf24}.pf-step.bad{--c:#f87171}.pf-step.idle{--c:#475569}
.pf-step{border-color:color-mix(in srgb,var(--c) 45%,transparent)}
@media(max-width:900px){.pf-steps{grid-template-columns:1fr 1fr}}

/* gauge */
.pf-gauge{text-align:center}
.pf-gauge svg{width:100%;max-width:230px}
.pf-gauge .arc{stroke-dasharray:0 252;animation:pf-arc 1.1s .2s cubic-bezier(.2,.8,.2,1) forwards}
.pf-gauge .n{font-size:2.1rem;font-weight:800;fill:#fff}.pf-gauge .lb{font-size:.8rem;fill:var(--mut)}

/* highlighted text */
.pf-pane{font-family:'JetBrains Mono',ui-monospace,monospace;font-size:.88rem;line-height:2.05;white-space:pre-wrap;word-break:break-word;color:#dbe4f5}
.pf-mark,.pf-chip{position:relative;display:inline;border-radius:7px;padding:2px 6px;margin:0 1px;color:#fff;cursor:help;transition:box-shadow .15s,transform .15s;
 background:color-mix(in srgb,var(--c) 28%,transparent);border-bottom:2px solid var(--c)}
.pf-chip{font-weight:600;background:color-mix(in srgb,var(--c) 40%,#0b1020)}
.pf-mark::after{content:attr(data-tip);position:absolute;left:50%;bottom:130%;transform:translateX(-50%) translateY(4px);white-space:nowrap;font-size:.72rem;
 background:#0b1224;border:1px solid var(--c);padding:3px 9px;border-radius:8px;opacity:0;pointer-events:none;transition:.15s;z-index:20}
.pf-mark:hover::after{opacity:1;transform:translateX(-50%)}
.pf-prop{border-bottom-style:dashed}
.pf-legend{display:flex;gap:8px;flex-wrap:wrap;margin:6px 0 2px}
.pf-lg{font-size:.76rem;border:1px solid var(--c);color:var(--txt);border-radius:999px;padding:2px 10px;background:color-mix(in srgb,var(--c) 16%,transparent)}
.pf-bar{display:flex;align-items:center;gap:10px;margin:7px 0;font-size:.85rem}
.pf-bar .n{width:130px;color:var(--mut)}.pf-bar .t{flex:1;background:rgba(255,255,255,.06);border-radius:99px;height:12px;overflow:hidden}
.pf-bar .f{height:100%;border-radius:99px;background:var(--c);width:0;animation:pf-w .9s .1s ease forwards}
.pf-test{border:1px solid var(--line);border-left:5px solid var(--c);border-radius:14px;padding:12px 16px;margin:10px 0;background:var(--card)}
.pf-test.ok{--c:#34d399}.pf-test.bad{--c:#f87171}

/* streamlit widgets */
.stTabs [data-baseweb="tab-list"]{gap:6px;background:rgba(255,255,255,.04);padding:5px;border-radius:14px;border:1px solid var(--line)}
.stTabs [data-baseweb="tab"]{border-radius:10px;padding:8px 16px;height:auto}
.stTabs [aria-selected="true"]{background:linear-gradient(120deg,rgba(124,156,255,.35),rgba(192,132,252,.30))}
.stTabs [data-baseweb="tab-highlight"],.stTabs [data-baseweb="tab-border"]{display:none}
[data-testid="stTextArea"] textarea{background:rgba(255,255,255,.05)!important;border:1px solid var(--line)!important;border-radius:14px!important;font-family:'JetBrains Mono',monospace;font-size:.92rem;transition:box-shadow .2s,border-color .2s}
[data-testid="stTextArea"] textarea:focus{border-color:var(--acc)!important;box-shadow:0 0 0 3px rgba(124,156,255,.25)!important}
.stButton>button,.stDownloadButton>button{border-radius:12px;border:1px solid var(--line);background:rgba(255,255,255,.06);transition:transform .15s,box-shadow .15s,border-color .15s}
.stButton>button:hover,.stDownloadButton>button:hover{transform:translateY(-2px);border-color:var(--acc);box-shadow:0 8px 24px rgba(124,156,255,.25)}
.stButton>button[kind="primary"]{background:linear-gradient(120deg,#6d83ff,#b172f5);border:0;color:#fff;font-weight:700}
[data-testid="stCode"] pre{border-radius:14px;border:1px solid var(--line)}

@keyframes pf-in{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
@keyframes pf-float{50%{transform:translateY(-7px) rotate(-3deg)}}
@keyframes pf-spin{to{transform:rotate(360deg)}}
@keyframes pf-pulse{50%{opacity:.35}}
@keyframes pf-shake{20%,60%{transform:translateX(-5px)}40%,80%{transform:translateX(5px)}}
@keyframes pf-arc{to{stroke-dasharray:var(--d) 252}}
@keyframes pf-w{to{width:var(--w)}}
@media (prefers-reduced-motion:reduce){*{animation-duration:.01ms!important;animation-delay:0ms!important}}
</style>
"""


def hero(stats: Dict[str, int], ml_ready: bool) -> str:
    return (
        '<div class="pf-hero"><div class="pf-row"><div class="pf-shield">🛡️</div><div>'
        '<div class="pf-title">PromptFence</div>'
        '<div class="pf-sub">A local AI privacy gateway: detect sensitive text, apply policy, redact every occurrence, '
        'verify nothing leaks — and only then let a protected prompt leave your machine.</div></div></div>'
        '<div class="pf-pills">'
        f'<span class="pf-pill"><span class="pf-dot"></span>Regex engine <b>online</b></span>'
        f'<span class="pf-pill"><span class="pf-dot" style="--c:{"#22c55e" if ml_ready else "#64748b"}"></span>ML detector <b>{"loaded" if ml_ready else "not installed"}</b></span>'
        f'<span class="pf-pill">Scans <b>{stats["scans"]}</b></span>'
        f'<span class="pf-pill">Values protected <b>{stats["protected"]}</b></span>'
        f'<span class="pf-pill">Blocked <b>{stats["blocked"]}</b></span></div></div>'
    )


def decision_card(decision: str, reasons: List[str]) -> str:
    color, icon, title, blurb = DECISION_STYLE[decision]
    items = "".join(f"<li>{esc(r)}</li>" for r in reasons) or f"<li>{esc(blurb)}</li>"
    return (
        f'<div class="pf-decision {decision}" style="--c:{color}"><div class="ic">{icon}</div>'
        f'<div><div class="w">{decision} · {esc(title)}</div><ul>{items}</ul></div></div>'
    )


def stepper(result: Dict) -> str:
    n_ent, n_rep = len(result["entities"]), len(result["detections"])
    leaks = len(result["leaks"])
    d = result["decision"]
    steps = [
        ("Detect", "ok", f"{n_ent} entities" if n_ent else "nothing found"),
        ("Policy", {"ALLOW": "ok", "WARN": "warn", "REDACT": "warn", "BLOCK": "bad"}[d], d.title()),
        ("Redact", "ok" if n_rep else "idle", f"{n_rep} replacements" if n_rep else "no changes"),
        ("Verify", "bad" if leaks else "ok", f"{leaks} leak(s)" if leaks else "no leaks"),
        ("Send", "ok" if result["can_send"] else "bad", "allowed" if result["can_send"] else "blocked"),
    ]
    marks = {"ok": "✓", "warn": "!", "bad": "✕", "idle": "–"}
    return '<div class="pf-steps">' + "".join(
        f'<div class="pf-step {st}" style="--i:{i}"><div class="b">{marks[st]}</div><div class="t">{t}</div><div class="s">{esc(s)}</div></div>'
        for i, (t, st, s) in enumerate(steps)
    ) + "</div>"


def metric_cards(items: Iterable[tuple]) -> str:
    return '<div class="pf-metrics">' + "".join(
        f'<div class="pf-metric" style="--c:{c}"><div class="v">{esc(str(v))}</div><div class="l">{esc(l)}</div></div>'
        for v, l, c in items
    ) + "</div>"


def gauge(score: int, label: str) -> str:
    color = "#34d399" if score == 0 else "#fbbf24" if score < 25 else "#fb923c" if score < 60 else "#f87171"
    dash = round(score / 100 * 251.3, 1)
    return (
        '<div class="pf-card pf-gauge"><div class="pf-h">Risk score</div>'
        '<svg viewBox="0 0 200 118"><path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="rgba(255,255,255,.09)" stroke-width="16" stroke-linecap="round"/>'
        f'<path class="arc" style="--d:{dash}" d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="{color}" stroke-width="16" stroke-linecap="round"/>'
        f'<text x="100" y="88" text-anchor="middle" class="n">{score}</text><text x="100" y="108" text-anchor="middle" class="lb">{esc(label)}</text></svg></div>'
    )


def _hover_css(ids: Iterable[str]) -> str:
    # Hovering any occurrence lights up every occurrence of the same entity.
    rules = "".join(
        f'.pf-compare:has([data-e="{i}"]:hover) [data-e="{i}"]{{box-shadow:0 0 0 2px var(--c),0 0 20px var(--c);transform:scale(1.05);z-index:5}}'
        for i in ids
    )
    return f"<style>{rules}</style>"


def highlight_original(prompt: str, spans: List[Dict], visible: set) -> str:
    out, cur = [], 0
    for s in spans:
        out.append(esc(prompt[cur:s["start"]]))
        seg = esc(prompt[s["start"]:s["end"]])
        if s["type"] in visible:
            tip = f'{s["type"]} → {s["placeholder"]}' + (" (repeat)" if s["propagated"] else "")
            cls = "pf-mark pf-prop" if s["propagated"] else "pf-mark"
            out.append(f'<mark class="{cls}" data-e="{_eid(s["placeholder"])}" data-tip="{esc(tip)}" style="--c:{color_of(s["type"])}">{seg}</mark>')
        else:
            out.append(seg)
        cur = s["end"]
    out.append(esc(prompt[cur:]))
    return "".join(out)


def render_protected(protected: str) -> str:
    out, cur = [], 0
    for m in PLACEHOLDER_RE.finditer(protected):
        out.append(esc(protected[cur:m.start()]))
        out.append(f'<span class="pf-chip" data-e="{_eid(m.group(0))}" style="--c:{color_of(m.group(1))}">{esc(m.group(0))}</span>')
        cur = m.end()
    out.append(esc(protected[cur:]))
    return "".join(out)


def compare_panes(prompt: str, result: Dict, visible: set) -> str:
    ids = {_eid(s["placeholder"]) for s in result["detections"]}
    left = highlight_original(prompt, result["detections"], visible)
    right = render_protected(result["protected"])
    return (
        _hover_css(ids) + '<div class="pf-compare" style="display:grid;grid-template-columns:1fr 1fr;gap:14px">'
        f'<div class="pf-card"><div class="pf-h">Original · highlighted <span style="text-transform:none;letter-spacing:0">(dashed = repeat found by PromptFence)</span></div><div class="pf-pane">{left}</div></div>'
        f'<div class="pf-card"><div class="pf-h">Protected · what may leave this app</div><div class="pf-pane">{right}</div></div></div>'
    )


def legend(entities: List[Dict]) -> str:
    counts: Dict[str, int] = {}
    for e in entities:
        counts[e["type"]] = counts.get(e["type"], 0) + e["occurrences"]
    return '<div class="pf-legend">' + "".join(
        f'<span class="pf-lg" style="--c:{color_of(t)}">{icon_of(t)} {t} · {n}</span>' for t, n in sorted(counts.items())
    ) + "</div>"


def bars(items: List[tuple]) -> str:
    top = max([v for _, v, _ in items] or [1]) or 1
    return "".join(
        f'<div class="pf-bar"><div class="n">{esc(str(n))}</div><div class="t"><div class="f" style="--c:{c};--w:{v / top * 100:.0f}%"></div></div><b>{v}</b></div>'
        for n, v, c in items
    ) or '<div class="pf-sub">No data yet.</div>'


def leak_list(leaks: List[Dict]) -> str:
    return "".join(
        f'<div class="pf-test bad"><b>{icon_of(l["type"])} {esc(l["type"])}</b> still visible '
        f'(<code>{esc(l["preview"])}</code>, {l["count"]}×, found by {"known-value check" if l["kind"] == "known_value" else "re-scan"})</div>'
        for l in leaks
    )


def selftest_card(case: Dict) -> str:
    rows = "".join(f'<div>{"✅" if c["ok"] else "❌"} {esc(c["label"])}</div>' for c in case["checks"])
    return (
        f'<div class="pf-test {"ok" if case["ok"] else "bad"}"><b>{"PASS" if case["ok"] else "FAIL"} · {esc(case["name"])}</b>'
        f'<div style="font-size:.84rem;margin-top:6px">{rows}</div>'
        f'<details style="margin-top:6px"><summary style="cursor:pointer;color:var(--mut)">Show protected output</summary>'
        f'<div class="pf-pane" style="margin-top:6px">{render_protected(case["protected"])}</div></details></div>'
    )


