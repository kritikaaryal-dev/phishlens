"""Console, JSON, IOC CSV and HTML output."""

from __future__ import annotations

import csv
import html
import json
import os
import sys
from datetime import datetime
from pathlib import Path

from . import __version__
from .models import Report, defang

_VERDICT_COLOR = {"Phishing": "#b42318", "Likely phishing": "#d4500f",
                  "Suspicious": "#b7791f", "Likely safe": "#2f855a"}
_SEV_COLOR = {"critical": "#b42318", "high": "#d4500f", "medium": "#b7791f",
              "low": "#2b6cb0", "info": "#2f855a"}
_ANSI = {"Phishing": "\033[1;97;41m", "Likely phishing": "\033[1;31m",
         "Suspicious": "\033[33m", "Likely safe": "\033[32m", "bold": "\033[1m",
         "dim": "\033[2m", "reset": "\033[0m"}


# --------------------------------------------------------------------------- #
# Console
# --------------------------------------------------------------------------- #

def print_console(reports: list[Report], stream=None) -> None:
    stream = stream or sys.stdout
    color = stream.isatty() and os.environ.get("NO_COLOR") is None
    c = lambda text, style: f"{_ANSI[style]}{text}{_ANSI['reset']}" if color else text

    for r in reports:
        e = r.email
        print(file=stream)
        print(c(f"{Path(e.path).name}", "bold"), file=stream)
        print(f"  Subject : {e.subject}", file=stream)
        print(f"  From    : {e.from_name} <{e.from_address}>" if e.from_name
              else f"  From    : {e.from_address}", file=stream)
        print(f"  Auth    : SPF={r.auth['spf']}  DKIM={r.auth['dkim']}  "
              f"DMARC={r.auth['dmarc']}", file=stream)
        print(f"  Verdict : {c(f' {r.verdict.upper()} ', r.verdict)}  "
              f"(risk score {r.score}/100)", file=stream)
        for f in r.findings:
            sign = "+" if f.points >= 0 else ""
            print(f"    [{sign}{f.points:>3}] {f.title}: {f.detail}", file=stream)
        if not r.findings:
            print("    No warning signs found.", file=stream)

    if len(reports) > 1:
        print(c("\nSummary", "bold"), file=stream)
        for r in sorted(reports, key=lambda r: -r.score):
            print(f"  {r.score:>3}  {r.verdict:<16} {Path(r.email.path).name}", file=stream)
    print(file=stream)


# --------------------------------------------------------------------------- #
# JSON and IOC CSV
# --------------------------------------------------------------------------- #

def report_dict(r: Report) -> dict:
    e = r.email
    return {
        "file": e.path,
        "subject": e.subject,
        "from": {"name": e.from_name, "address": e.from_address},
        "reply_to": e.reply_to,
        "return_path": e.return_path,
        "date": e.date,
        "origin_ip": r.origin_ip,
        "authentication": r.auth,
        "score": r.score,
        "verdict": r.verdict,
        "findings": [f.to_dict() for f in r.findings],
        "urls": [{"url": u.defanged, "domain": u.domain, "flags": u.flags} for u in r.urls],
        "attachments": [{"filename": a.filename, "type": a.content_type, "size": a.size,
                         "sha256": a.sha256, "md5": a.md5, "flags": a.flags}
                        for a in e.attachments],
    }


def write_json(reports: list[Report], path: Path) -> None:
    payload = {"tool": "PhishLens", "version": __version__,
               "generated": datetime.now().isoformat(timespec="seconds"),
               "emails": [report_dict(r) for r in reports]}
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def write_iocs(reports: list[Report], path: Path) -> int:
    rows = []
    seen = set()
    for r in reports:
        for ioc in r.iocs():
            key = (ioc["type"], ioc["value"])
            if key not in seen:
                seen.add(key)
                rows.append({**ioc, "source_email": Path(r.email.path).name,
                             "verdict": r.verdict})
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["type", "value", "context",
                                                "source_email", "verdict"])
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #

_CSS = """
:root{--bg:#f7f8fa;--card:#fff;--ink:#1a202c;--muted:#5a6473;--line:#e3e7ee;--accent:#2b6cb0}
@media (prefers-color-scheme:dark){:root{--bg:#12151b;--card:#1b2029;--ink:#e6e9ef;
--muted:#9aa4b2;--line:#2c3340;--accent:#63a4ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
main{max-width:1050px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:26px;margin:0}h2{font-size:19px;margin:0 0 4px}h3{font-size:15px;margin:22px 0 8px}
.sub{color:var(--muted);margin:4px 0 24px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:20px;
margin-bottom:20px}
.head{display:flex;gap:20px;align-items:flex-start;justify-content:space-between;flex-wrap:wrap}
.meta{color:var(--muted);font-size:14px;margin-top:6px;word-break:break-word}
.score{text-align:center;min-width:130px}
.score .n{font-size:40px;font-weight:800;line-height:1;font-variant-numeric:tabular-nums}
.pill{display:inline-block;padding:3px 10px;border-radius:999px;color:#fff;font-size:12px;
font-weight:700;text-transform:uppercase;letter-spacing:.03em;white-space:nowrap}
.meter{height:8px;border-radius:4px;background:var(--line);margin:8px 0 6px;overflow:hidden}
.meter div{height:8px}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:7px 9px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
td.pts{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:13px;word-break:break-all}
.auth span{display:inline-block;margin-right:14px}
.ok{color:#2f855a;font-weight:700}.bad{color:#b42318;font-weight:700}.na{color:var(--muted)}
.overview td{white-space:nowrap}.overview td:nth-child(2){white-space:normal}
a{color:var(--accent)}footer{color:var(--muted);font-size:13px;margin-top:40px}
"""


def _auth_span(name: str, value: str) -> str:
    cls = "ok" if value == "pass" else "na" if value == "none" else "bad"
    return f'<span>{name}: <span class="{cls}">{html.escape(value)}</span></span>'


def _email_card(r: Report, idx: int) -> str:
    esc = html.escape
    e = r.email
    color = _VERDICT_COLOR[r.verdict]
    rows = []
    for f in r.findings:
        mitre = (f'<a href="https://attack.mitre.org/techniques/{f.mitre.replace(".", "/")}/" '
                 f'target="_blank" rel="noopener">{esc(f.mitre)}</a>') if f.mitre else ""
        rows.append(f'<tr><td><span class="pill" style="background:{_SEV_COLOR[f.severity]}">'
                    f'{f.severity}</span></td><td><strong>{esc(f.title)}</strong><br>'
                    f'{esc(f.detail)}</td><td>{mitre}</td>'
                    f'<td class="pts">{"+" if f.points >= 0 else ""}{f.points}</td></tr>')
    findings = ("<table><tr><th>Severity</th><th>Finding</th><th>ATT&amp;CK</th>"
                "<th style='text-align:right'>Points</th></tr>" + "".join(rows) + "</table>"
                if rows else "<p class='meta'>No warning signs found.</p>")

    url_rows = "".join(
        f"<tr><td><code>{esc(u.defanged)}</code></td>"
        f"<td>{esc(', '.join(u.flags)) or '<span class=na>none</span>'}</td></tr>"
        for u in r.urls)
    urls = (f"<h3>Links ({len(r.urls)})</h3><table><tr><th>URL (defanged)</th><th>Flags</th>"
            f"</tr>{url_rows}</table>") if r.urls else ""

    att_rows = "".join(
        f"<tr><td>{esc(a.filename)}</td><td>{a.size:,} B</td><td><code>{a.sha256}</code></td>"
        f"<td>{esc(', '.join(a.flags)) or '<span class=na>none</span>'}</td></tr>"
        for a in e.attachments)
    atts = (f"<h3>Attachments ({len(e.attachments)})</h3><table><tr><th>File</th><th>Size</th>"
            f"<th>SHA-256</th><th>Flags</th></tr>{att_rows}</table>") if e.attachments else ""

    reply = f"<br>Reply-To: {esc(e.reply_to)}" if e.reply_to else ""
    origin = f"<br>Originating IP: <code>{esc(r.origin_ip)}</code>" if r.origin_ip else ""
    return f"""
<section class="card" id="email-{idx}">
 <div class="head">
  <div style="flex:1;min-width:280px">
   <h2>{esc(e.subject or '(no subject)')}</h2>
   <div class="meta">From: {esc(e.from_name)} &lt;{esc(e.from_address)}&gt;{reply}
   <br>Date: {esc(e.date)}{origin}<br>File: <code>{esc(Path(e.path).name)}</code></div>
   <div class="meta auth" style="margin-top:10px">{_auth_span('SPF', r.auth['spf'])}
   {_auth_span('DKIM', r.auth['dkim'])}{_auth_span('DMARC', r.auth['dmarc'])}</div>
  </div>
  <div class="score"><div class="n" style="color:{color}">{r.score}</div>
   <div class="meter"><div style="width:{r.score}%;background:{color}"></div></div>
   <span class="pill" style="background:{color}">{esc(r.verdict)}</span></div>
 </div>
 <h3>Why</h3>{findings}{urls}{atts}
</section>"""


def write_html(reports: list[Report], path: Path) -> None:
    esc = html.escape
    ordered = sorted(reports, key=lambda r: -r.score)
    overview = ""
    if len(reports) > 1:
        rows = "".join(
            f'<tr><td><span class="pill" style="background:{_VERDICT_COLOR[r.verdict]}">'
            f'{r.score}</span></td><td><a href="#email-{i}">{esc(r.email.subject or "(no subject)")}'
            f'</a></td><td>{esc(r.email.from_address)}</td><td>{esc(r.verdict)}</td></tr>'
            for i, r in enumerate(ordered))
        overview = (f'<section class="card overview"><h2>Overview</h2><table><tr><th>Score</th>'
                    f'<th>Subject</th><th>Sender</th><th>Verdict</th></tr>{rows}</table></section>')
    cards = "".join(_email_card(r, i) for i, r in enumerate(ordered))
    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PhishLens report</title><style>{_CSS}</style></head><body><main>
<h1>PhishLens email analysis</h1>
<p class="sub">{len(reports)} email(s) analyzed · Generated {datetime.now():%Y-%m-%d %H:%M}
· Links are defanged (hxxp, [.]) so they cannot be clicked by accident.</p>
{overview}{cards}
<footer>PhishLens v{__version__}. The score is a triage aid, not a final answer:
confirm before blocking or deleting.</footer>
</main></body></html>"""
    path.write_text(doc, encoding="utf-8")


__all__ = ["print_console", "write_json", "write_iocs", "write_html", "defang"]
