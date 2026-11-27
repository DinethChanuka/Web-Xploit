"""
Report generator — creates HTML + JSON + text reports with structured findings.
Called at the end of every attack to save a complete record.
"""
from __future__ import annotations

import datetime
import json
import os
from modules.downloads import ensure_dir, host_dir

TOOL_NAME    = "web-Xploit"
TOOL_VERSION = "2.0.0"

DEVIL_ASCII = r"""
  ██╗    ██╗███████╗██████╗       ██╗  ██╗██████╗ ██╗      ██████╗ ██╗████████╗
  ██║    ██║██╔════╝██╔══██╗      ╚██╗██╔╝██╔══██╗██║     ██╔═══██╗██║╚══██╔══╝
  ██║ █╗ ██║█████╗  ██████╔╝       ╚███╔╝ ██████╔╝██║     ██║   ██║██║   ██║
  ██║███╗██║██╔══╝  ██╔══██╗       ██╔██╗ ██╔═══╝ ██║     ██║   ██║██║   ██║
  ╚███╔███╔╝███████╗██████╔╝      ██╔╝ ██╗██║     ███████╗╚██████╔╝██║   ██║
   ╚══╝╚══╝ ╚══════╝╚═════╝       ╚═╝  ╚═╝╚═╝     ╚══════╝ ╚═════╝ ╚═╝   ╚═╝

       ☠  W E B - X P L O I T  ☠  v2.0  |  ADVANCED PENTESTING FRAMEWORK
"""

DEVIL_TEXT_HEADER = f"""
{'='*80}
{DEVIL_ASCII}
{'='*80}
  TOOL    : {TOOL_NAME} v{TOOL_VERSION}
  PURPOSE : Advanced Web & Network Penetration Testing Framework
  WARNING : For authorized security testing only
{'='*80}
"""


# ─────────────────────────── helpers ─────────────────────────────────────────

def _timestamp() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _report_path(host: str, attack_name: str, ext: str = "txt") -> str:
    base = ensure_dir(f"{host_dir(host)}/reports")
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    return os.path.join(base, f"{attack_name}_{ts}.{ext}")


def _sev_color(sev: str) -> str:
    return {
        "CRITICAL":      "#ff2d2d",
        "HIGH":          "#ff6b35",
        "MEDIUM":        "#ffaa00",
        "LOW":           "#44cc88",
        "INFORMATIONAL": "#888888",
    }.get(sev.upper(), "#aaaaaa")


def _status_color(status: str) -> str:
    return {
        "VERIFIED":        "#00cc66",
        "DETECTED":        "#ffaa00",
        "UNVERIFIED":      "#888888",
        "FALSE_POSITIVE":  "#4488ff",
        "NOT_VULNERABLE":  "#44cc88",
        "ERROR":           "#ff4444",
    }.get(status.upper(), "#aaaaaa")


# ─────────────────────────── text report ─────────────────────────────────────

def save_attack_report(
    host: str,
    attack_name: str,
    target_info: str,
    findings: list[str],
    requests_made: int = 0,
    duration: float = 0.0,
    raw_log: str = "",
) -> str:
    """Save a plain-text attack report. Returns file path."""
    path = _report_path(host, attack_name, "txt")
    ts   = _timestamp()

    lines = [DEVIL_TEXT_HEADER]
    lines.append(f"\n  ATTACK REPORT\n  {'─'*40}")
    lines.append(f"  Attack    : {attack_name}")
    lines.append(f"  Target    : {target_info}")
    lines.append(f"  Timestamp : {ts}")
    lines.append(f"  Requests  : {requests_made}")
    lines.append(f"  Duration  : {duration:.1f}s" if duration else "  Duration  : -")
    lines.append(f"\n  FINDINGS ({len(findings)} total)\n  {'─'*40}")

    if findings:
        for item in findings:
            lines.append(f"  [+] {item}")
    else:
        lines.append("  [-] No findings — target appears hardened for this attack vector")

    if raw_log:
        lines.append(f"\n  FULL LOG\n  {'─'*40}")
        lines.append(raw_log)

    lines.append(f"\n{'='*80}")
    lines.append(f"  END OF REPORT — {ts}")
    lines.append(f"{'='*80}\n")

    content = "\n".join(lines)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path


# ─────────────────────────── JSON report ─────────────────────────────────────

def save_json_report(
    host: str,
    attack_name: str,
    target_info: str,
    findings: list[dict],
    requests_made: int = 0,
    duration: float = 0.0,
) -> str:
    """
    Save a machine-readable JSON report from structured FindingResult.to_dict() objects.
    Sensitive fields (passwords, tokens) are automatically redacted.

    Returns file path.
    """
    path = _report_path(host, attack_name, "json")

    _REDACT_KEYS = {"password", "token", "secret", "api_key", "apikey", "key", "credential"}

    def _redact(obj):
        if isinstance(obj, dict):
            return {
                k: "[REDACTED]" if k.lower() in _REDACT_KEYS else _redact(v)
                for k, v in obj.items()
            }
        if isinstance(obj, list):
            return [_redact(i) for i in obj]
        return obj

    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "timestamp": _timestamp(),
        "host": host,
        "attack": attack_name,
        "target": target_info,
        "requests_made": requests_made,
        "duration_s": round(duration, 2),
        "summary": {
            "total": len(findings),
            "verified":  sum(1 for f in findings if f.get("verification_status") == "VERIFIED"),
            "detected":  sum(1 for f in findings if f.get("verification_status") == "DETECTED"),
            "unverified":sum(1 for f in findings if f.get("verification_status") == "UNVERIFIED"),
        },
        "findings": _redact(findings),
    }

    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    return path


# ─────────────────────────── HTML report ─────────────────────────────────────

def save_html_report(
    host: str,
    attack_name: str,
    target_info: str,
    findings: list[dict],
    requests_made: int = 0,
    duration: float = 0.0,
) -> str:
    """
    Save a human-readable HTML report with colour-coded severity / status.
    Returns file path.
    """
    path = _report_path(host, attack_name, "html")
    ts   = _timestamp()

    # Build finding rows
    rows_html = ""
    for f in findings:
        sev    = f.get("severity", "MEDIUM")
        status = f.get("verification_status", "UNVERIFIED")
        sev_c  = _sev_color(sev)
        st_c   = _status_color(status)
        conf   = f"{f.get('confidence', 0)*100:.0f}%"
        evidence_items = f.get("evidence", [])
        evidence_html  = "<br>".join(
            f"<code style='font-size:11px'>[{e.get('technique','')}] {e.get('description','')[:120]}</code>"
            for e in evidence_items
        )
        rows_html += f"""
        <tr>
          <td style='color:{sev_c};font-weight:bold'>{sev}</td>
          <td style='color:{st_c};font-weight:bold'>{status}</td>
          <td>{f.get('vuln_name','')}</td>
          <td><code>{f.get('endpoint','')}</code></td>
          <td><code>{f.get('parameter','')}</code></td>
          <td>{f.get('technique','')}</td>
          <td style='color:{st_c}'>{conf}</td>
          <td style='font-size:12px'>{evidence_html}</td>
          <td style='font-size:12px'>{f.get('remediation','')[:100]}</td>
        </tr>"""

    if not rows_html:
        rows_html = "<tr><td colspan='9' style='color:#888;text-align:center'>No actionable findings</td></tr>"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WEB-XPLOIT Report — {host}</title>
<style>
  body {{font-family:monospace;background:#0a0a0a;color:#e0e0e0;margin:0;padding:20px}}
  h1   {{color:#ff2d2d;letter-spacing:4px;text-transform:uppercase}}
  h2   {{color:#cc0000;border-bottom:1px solid #333;padding-bottom:6px}}
  .meta{{color:#888;font-size:13px;margin-bottom:20px}}
  table{{border-collapse:collapse;width:100%;font-size:13px}}
  th   {{background:#1a1a1a;color:#cc0000;padding:8px 10px;text-align:left;border:1px solid #333}}
  td   {{padding:7px 10px;border:1px solid #222;vertical-align:top}}
  tr:nth-child(even){{background:#111}}
  code {{background:#111;padding:1px 4px;border-radius:3px;color:#ff8844}}
  .badge{{display:inline-block;padding:2px 7px;border-radius:3px;font-size:11px;font-weight:bold}}
</style>
</head>
<body>
<h1>☠ WEB-XPLOIT Security Report</h1>
<div class="meta">
  <strong>Target:</strong> {target_info} &nbsp;|&nbsp;
  <strong>Attack:</strong> {attack_name} &nbsp;|&nbsp;
  <strong>Time:</strong> {ts} &nbsp;|&nbsp;
  <strong>Requests:</strong> {requests_made} &nbsp;|&nbsp;
  <strong>Duration:</strong> {duration:.1f}s
</div>
<h2>Findings ({len(findings)})</h2>
<table>
  <thead>
    <tr>
      <th>Severity</th><th>Status</th><th>Vulnerability</th>
      <th>Endpoint</th><th>Param</th><th>Technique</th>
      <th>Confidence</th><th>Evidence</th><th>Remediation</th>
    </tr>
  </thead>
  <tbody>
    {rows_html}
  </tbody>
</table>
<p style='color:#444;font-size:12px;margin-top:30px'>
  Generated by {TOOL_NAME} v{TOOL_VERSION} — FOR AUTHORIZED TESTING ONLY
</p>
</body>
</html>"""

    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html)
    return path


# ─────────────────────────── vuln report ─────────────────────────────────────

def save_vuln_report(host: str, service: str, port: int, vulns: list[dict]) -> str:
    attack_name = f"vuln_scan_{service}_{port}"
    findings    = []
    for v in vulns:
        sev  = v.get("severity", "?")
        name = v.get("name", v.get("identifier", "?"))
        desc = v.get("description", "")
        findings.append(f"[{sev}] {name} — {desc[:100]}")
    return save_attack_report(
        host=host,
        attack_name=attack_name,
        target_info=f"{service.upper()} {host}:{port}",
        findings=findings,
    )
