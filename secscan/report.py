"""Render an audit as terminal text, JSON and a self-contained HTML file."""
from __future__ import annotations

import html
import json
import time
from typing import List

from .core import SEV_ORDER, Finding

_COLOR = {"PASS": "\033[32m", "WARN": "\033[33m", "FAIL": "\033[31m", "INFO": "\033[36m"}
_RESET = "\033[0m"
_BOLD = "\033[1m"


def summarize(findings: List[Finding]) -> dict:
    counts = {"PASS": 0, "WARN": 0, "FAIL": 0, "INFO": 0}
    for f in findings:
        counts[f.status] = counts.get(f.status, 0) + 1
    worst = max((SEV_ORDER.get(f.severity, 0) for f in findings if f.status in ("FAIL", "WARN")), default=0)
    return {"counts": counts, "worst_severity": worst}


def new_findings(findings: List[Finding]) -> List[Finding]:
    """Findings that are new since the last scan and are FAIL/WARN."""
    return [f for f in findings if f.is_new and f.status in ("FAIL", "WARN")]


def render_terminal(findings: List[Finding], host: str, color: bool = True) -> str:
    def c(text, code):
        return f"{code}{text}{_RESET}" if color else text

    lines = [c(f"secscan report for {host}", _BOLD), "=" * 60]
    fresh = new_findings(findings)
    if fresh:
        lines.append("")
        lines.append(c(f"NEW since last scan ({len(fresh)}):", _BOLD))
        for f in fresh:
            lines.append(f"  {c(f.status, _COLOR.get(f.status, ''))} {f.check}: {f.title}")
    current = None
    for f in findings:
        if f.check != current:
            current = f.check
            lines.append("")
            lines.append(c(f"[{current}]", _BOLD))
        tag = c(f"{f.status:<4}", _COLOR.get(f.status, ""))
        sev = f" ({f.severity})" if f.status in ("FAIL", "WARN") else ""
        mark = c(" NEW", _COLOR["WARN"]) if f.is_new else ""
        lines.append(f"  {tag} {f.title}{sev}{mark}")
        if f.detail:
            lines.append(f"       {f.detail}")
        if f.fix and f.status in ("FAIL", "WARN"):
            lines.append(c(f"       fix: {f.fix}", _COLOR["INFO"]))
    cnt = summarize(findings)["counts"]
    lines += ["", "=" * 60, f"PASS {cnt['PASS']}  WARN {cnt['WARN']}  FAIL {cnt['FAIL']}  INFO {cnt['INFO']}"]
    return "\n".join(lines)


def render_json(findings: List[Finding], host: str, version: str = "0.2.0") -> str:
    return json.dumps(
        {
            "tool": "secscan",
            "version": version,
            "host": host,
            "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "summary": summarize(findings),
            "findings": [f.as_dict() for f in findings],
        },
        indent=2,
    )


def render_html(findings: List[Finding], host: str, version: str = "0.2.0") -> str:
    cnt = summarize(findings)["counts"]
    fresh = new_findings(findings)
    rows = []
    for f in findings:
        sev = f" <em>({html.escape(f.severity)})</em>" if f.status in ("FAIL", "WARN") else ""
        fix = f"<div class='fix'>fix: {html.escape(f.fix)}</div>" if f.fix and f.status in ("FAIL", "WARN") else ""
        newmark = " <span class='badge new'>NEW</span>" if f.is_new else ""
        rows.append(
            f"<tr><td><span class='badge {f.status.lower()}'>{f.status}</span>{newmark}</td>"
            f"<td>{html.escape(f.check)}</td>"
            f"<td><strong>{html.escape(f.title)}</strong>{sev}"
            f"<div class='detail'>{html.escape(f.detail)}</div>{fix}</td></tr>"
        )
    banner = ""
    if fresh:
        items = "".join(f"<li><b>{html.escape(f.status)}</b> {html.escape(f.check)}: {html.escape(f.title)}</li>" for f in fresh)
        banner = f"<div class='newbox'><h2>New since last scan ({len(fresh)})</h2><ul>{items}</ul></div>"
    gen = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>secscan report - {html.escape(host)}</title>
<style>
:root{{color-scheme:dark}}
body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;padding:1.5rem;background:#0f1115;color:#e6e6e6}}
h1{{font-size:1.3rem;margin:0 0 .25rem}}
h2{{font-size:1rem;margin:.2rem 0 .5rem}}
.meta{{color:#9aa4b2;font-size:.85rem;margin-bottom:1rem}}
.summary{{display:flex;gap:.75rem;margin-bottom:1rem;flex-wrap:wrap}}
.summary div{{padding:.5rem .8rem;border-radius:.5rem;background:#1b1f27;font-weight:600}}
.newbox{{background:#2a2410;border:1px solid #6b5a12;border-radius:.5rem;padding:.8rem 1rem;margin-bottom:1rem}}
.newbox ul{{margin:.2rem 0 0;padding-left:1.1rem}}
table{{width:100%;border-collapse:collapse;background:#151922;border-radius:.5rem;overflow:hidden}}
th,td{{text-align:left;padding:.6rem .7rem;border-bottom:1px solid #232833;vertical-align:top;font-size:.9rem}}
th{{background:#1b1f27}}
.badge{{display:inline-block;padding:.15rem .5rem;border-radius:1rem;font-size:.72rem;font-weight:700}}
.badge.pass{{background:#12351f;color:#5be08b}}
.badge.warn{{background:#3a2f10;color:#ffcf5c}}
.badge.fail{{background:#3a1414;color:#ff8080}}
.badge.info{{background:#122a3a;color:#6cc7ff}}
.badge.new{{background:#6b5a12;color:#ffe9a3;margin-left:.25rem}}
.detail{{color:#a9b2c0;margin-top:.15rem}}
.fix{{color:#6cc7ff;margin-top:.2rem}}
</style></head>
<body>
<h1>secscan report</h1>
<div class="meta">host: {html.escape(host)} &middot; generated: {gen} &middot; secscan {version} &middot; read-only audit</div>
<div class="summary"><div>PASS {cnt['PASS']}</div><div>WARN {cnt['WARN']}</div><div>FAIL {cnt['FAIL']}</div><div>INFO {cnt['INFO']}</div></div>
{banner}
<table><thead><tr><th>Status</th><th>Check</th><th>Finding</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
</body></html>"""
