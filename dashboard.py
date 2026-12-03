"""Render log-sentinel findings as a single self-contained HTML dashboard (no internet needed)."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime
from html import escape

SEV = {"CRITICAL": "#ff4d6d", "HIGH": "#ffb84d", "MEDIUM": "#4dd2ff", "LOW": "#9aa4b2"}
MITRE_URL = "https://attack.mitre.org/techniques/{}/"


def _mitre_link(tid: str) -> str:
    return MITRE_URL.format(tid.replace(".", "/"))


def _chart(hourly: list[int], start: datetime, findings) -> str:
    """Bar chart of failed logins per hour, with each attack pinned where it started."""
    w, h, pad_l, pad_b, pad_t = 900, 270, 40, 28, 78
    n = max(len(hourly), 1)
    top = max(hourly or [1]) or 1
    bw = (w - pad_l) / n
    plot_h = h - pad_b - pad_t
    bars = []
    for i, v in enumerate(hourly):
        bh = v / top * plot_h
        x = pad_l + i * bw
        hot = v >= top * 0.25
        bars.append(
            f'<rect x="{x + 1:.1f}" y="{h - pad_b - bh:.1f}" width="{max(bw - 2, 1):.1f}" height="{bh:.1f}" rx="2" '
            f'fill="{"#ff4d6d" if hot else "#3a4a66"}"><title>Hour {i}: {v} failed logins</title></rect>'
        )
    # x-axis labels every 6 hours
    labels = []
    for i in range(0, n, 6):
        label = (start.hour + i) % 24
        day = (start.hour + i) // 24 + 1
        labels.append(f'<text x="{pad_l + i * bw:.1f}" y="{h - 8}" class="ax">D{day} {label:02d}:00</text>')
    # pins for each attack's start
    # place each label on the first row where it doesn't collide with an earlier one
    pins, rows_end = [], []
    for f in sorted(findings, key=lambda f: f.first_seen):
        t = datetime.fromisoformat(f.first_seen)
        i = int((t - start).total_seconds() // 3600)
        x = pad_l + i * bw + bw / 2
        label_end = x + 14 + len(f.rule) * 6.4
        row = next((r for r, end in enumerate(rows_end) if x > end + 8), len(rows_end))
        if row == len(rows_end):
            rows_end.append(label_end)
        else:
            rows_end[row] = label_end
        lift = row * 18
        pins.append(
            f'<line x1="{x:.1f}" x2="{x:.1f}" y1="{20 + lift:.1f}" y2="{h - pad_b:.1f}" stroke="{SEV[f.severity]}" '
            f'stroke-dasharray="3 3" opacity=".6"/>'
            f'<circle cx="{x:.1f}" cy="{16 + lift:.1f}" r="5" fill="{SEV[f.severity]}"/>'
            f'<text x="{x + 9:.1f}" y="{20 + lift:.1f}" class="pin" fill="{SEV[f.severity]}">{escape(f.rule)}</text>'
        )
    grid = "".join(
        f'<line x1="{pad_l}" x2="{w}" y1="{h - pad_b - plot_h * k:.1f}" y2="{h - pad_b - plot_h * k:.1f}" class="grid"/>'
        f'<text x="{pad_l - 6}" y="{h - pad_b - plot_h * k + 4:.1f}" class="ax" text-anchor="end">{round(top * k)}</text>'
        for k in (0, 0.5, 1)
    )
    return (f'<svg viewBox="0 0 {w} {h}" class="chart" role="img" aria-label="Failed logins per hour">'
            f'{grid}{"".join(bars)}{"".join(labels)}{"".join(pins)}</svg>')


def render_html(findings, events, total_lines: int, source: str, hourly: list[int]) -> str:
    start = min(e.ts for e in events).replace(minute=0, second=0) if events else datetime.now()
    ips = {e.ip for e in events}
    counts = Counter(f.severity for f in findings)

    breach = next((f for f in findings if f.severity == "CRITICAL"), None)
    alert = ""
    if breach:
        alert = (f'<div class="alert"><span class="pulse"></span><div><b>Possible breach.</b> '
                 f'{escape(breach.detail)} (<code>{escape(breach.ip)}</code>). '
                 f'Disable the account and rotate its credentials now.</div></div>')

    stats = "".join(
        f'<div class="stat"><div class="num">{v}</div><div class="lbl">{k}</div></div>'
        for k, v in [("lines scanned", f"{total_lines:,}"), ("SSH auth events", f"{len(events):,}"),
                     ("source IPs", len(ips)), ("findings", len(findings))]
    )
    pills = "".join(
        f'<span class="pill" style="--c:{SEV[s]}">{counts[s]} {s}</span>' for s in SEV if counts[s]
    ) or '<span class="pill" style="--c:#3ddc97">All clear</span>'

    cards = []
    for f in findings:
        users = "".join(f"<span class='chip'>{escape(u)}</span>" for u in f.users[:8])
        cards.append(f"""
        <article class="card" style="--c:{SEV[f.severity]}">
          <div class="row"><span class="sev">{f.severity}</span>
            <a class="mitre" href="{_mitre_link(f.mitre)}" target="_blank">{f.mitre}</a></div>
          <h3>{escape(f.rule)}</h3>
          <p>{escape(f.detail)}</p>
          <div class="meta"><code>{escape(f.ip)}</code> · {f.first_seen[11:16]} → {f.last_seen[11:16]}, {f.first_seen[:10]}</div>
          <div class="chips">{users}</div>
        </article>""")

    # attacker leaderboard
    per_ip = defaultdict(lambda: {"fail": 0, "ok": 0, "users": set()})
    for e in events:
        d = per_ip[e.ip]
        if e.kind == "accepted":
            d["ok"] += 1
        else:
            d["fail"] += 1
            d["users"].add(e.user)
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    flagged: dict[str, str] = {}
    for f in findings:  # keep the worst severity per IP
        if f.ip not in flagged or order[f.severity] < order[flagged[f.ip]]:
            flagged[f.ip] = f.severity
    rows = []
    for ip, d in sorted(per_ip.items(), key=lambda kv: (order.get(flagged.get(kv[0]), 9), -kv[1]["fail"])):
        sev = flagged.get(ip)
        status = f'<span class="tag" style="--c:{SEV[sev]}">{sev}</span>' if sev else '<span class="tag ok">normal</span>'
        bar = min(d["fail"], 60) / 60 * 100
        rows.append(f"<tr><td><code>{ip}</code></td><td><div class='meter'><i style='width:{bar:.0f}%'></i></div>{d['fail']}</td>"
                    f"<td>{len(d['users'])}</td><td>{d['ok']}</td><td>{status}</td></tr>")

    steps = []
    if breach:
        steps.append(f"Disable <b>{escape(breach.users[0])}</b>, rotate its credentials and review its session activity")
    if findings:
        steps += [f"Block {len(flagged)} attacking IPs with <code>fail2ban</code> / <code>iptables</code>",
                  "Require SSH keys: <code>PasswordAuthentication no</code>",
                  "Stop direct root login: <code>PermitRootLogin no</code>"]
    checklist = "".join(f"<li><label><input type='checkbox'> {s}</label></li>" for s in steps)

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>log-sentinel · incident dashboard</title>
<style>
:root{{--bg:#0b0f17;--panel:#121826;--line:#1f2a3d;--text:#e6edf7;--mute:#8b98ad;--acc:#4dd2ff}}
*{{box-sizing:border-box}} body{{margin:0;background:radial-gradient(1200px 600px at 10% -10%,#132036 0,var(--bg) 60%);color:var(--text);
font:15px/1.5 ui-sans-serif,system-ui,Segoe UI,Roboto,sans-serif}}
.wrap{{max-width:1100px;margin:0 auto;padding:32px 24px 60px}}
header{{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;flex-wrap:wrap;margin-bottom:22px}}
.brand{{font:700 26px/1 ui-monospace,Consolas,monospace;letter-spacing:-.5px}} .brand span{{color:var(--acc)}}
.sub{{color:var(--mute);font-size:13px;margin-top:6px}} code{{font-family:ui-monospace,Consolas,monospace;font-size:.92em}}
.pill{{display:inline-block;margin-left:6px;padding:4px 10px;border-radius:999px;font:600 12px ui-monospace,monospace;
color:var(--c);border:1px solid var(--c);background:color-mix(in srgb,var(--c) 12%,transparent)}}
.alert{{display:flex;gap:14px;align-items:center;padding:14px 18px;border-radius:12px;margin-bottom:22px;
background:linear-gradient(90deg,#3a0f1a,#1a1220);border:1px solid #ff4d6d66}}
.pulse{{width:12px;height:12px;border-radius:50%;background:#ff4d6d;flex:none;box-shadow:0 0 0 0 #ff4d6d;animation:p 1.6s infinite}}
@keyframes p{{70%{{box-shadow:0 0 0 12px #ff4d6d00}}100%{{box-shadow:0 0 0 0 #ff4d6d00}}}}
.stats{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:22px}}
.stat,.panel,.card{{background:var(--panel);border:1px solid var(--line);border-radius:14px}}
.stat{{padding:16px 18px}} .num{{font:700 28px ui-monospace,monospace}} .lbl{{color:var(--mute);font-size:13px}}
.panel{{padding:18px 20px;margin-bottom:22px}} h2{{font-size:13px;text-transform:uppercase;letter-spacing:1.5px;color:var(--mute);margin:0 0 12px}}
.chart{{width:100%;height:auto}} .grid{{stroke:var(--line)}} .ax{{fill:var(--mute);font:11px ui-monospace,monospace}}
.pin{{font:600 11px ui-sans-serif,system-ui}}
.cards{{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:14px;margin-bottom:22px}}
.card{{padding:16px 18px;border-left:4px solid var(--c)}} .card h3{{margin:8px 0 4px;font-size:17px}} .card p{{margin:0 0 8px;color:#c7d2e3}}
.row{{display:flex;justify-content:space-between;align-items:center}}
.sev{{font:700 11px ui-monospace,monospace;color:var(--c);letter-spacing:1px}}
.mitre{{font:600 12px ui-monospace,monospace;color:var(--acc);text-decoration:none;border:1px solid #4dd2ff55;padding:2px 8px;border-radius:6px}}
.meta{{color:var(--mute);font-size:13px}} .chips{{margin-top:8px;display:flex;flex-wrap:wrap;gap:6px}}
.chip{{font:12px ui-monospace,monospace;padding:2px 8px;border-radius:6px;background:#1b2436;color:#b8c4d8}}
table{{width:100%;border-collapse:collapse}} th,td{{text-align:left;padding:9px 8px;border-bottom:1px solid var(--line);font-size:14px}}
th{{color:var(--mute);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:1px}}
.meter{{display:inline-block;width:110px;height:6px;background:#1b2436;border-radius:3px;margin-right:8px;vertical-align:middle}}
.meter i{{display:block;height:100%;border-radius:3px;background:linear-gradient(90deg,#ffb84d,#ff4d6d)}}
.tag{{font:700 11px ui-monospace,monospace;color:var(--c)}} .tag.ok{{color:#3ddc97}}
ul.todo{{list-style:none;padding:0;margin:0}} ul.todo li{{padding:6px 0}} input{{accent-color:var(--acc);margin-right:8px}}
footer{{color:var(--mute);font-size:12px;text-align:center;margin-top:30px}}
@media(max-width:700px){{.stats{{grid-template-columns:repeat(2,1fr)}}}}
</style></head><body><div class="wrap">
<header><div><div class="brand">log<span>-</span>sentinel <span>▍</span></div>
<div class="sub">Incident dashboard · <code>{escape(source)}</code> · {start:%d %b %Y}</div></div><div>{pills}</div></header>
{alert}
<section class="stats">{stats}</section>
<section class="panel"><h2>Attack timeline · failed logins per hour</h2>{_chart(hourly, start, findings)}</section>
<h2>Findings</h2><section class="cards">{"".join(cards)}</section>
<section class="panel"><h2>Source IPs</h2><table><tr><th>IP</th><th>Failed logins</th><th>Accounts tried</th><th>Successful</th><th>Status</th></tr>{"".join(rows)}</table></section>
<section class="panel"><h2>Response checklist</h2><ul class="todo">{checklist}</ul></section>
<footer>Generated by log-sentinel · detections mapped to MITRE ATT&amp;CK</footer>
</div></body></html>"""
