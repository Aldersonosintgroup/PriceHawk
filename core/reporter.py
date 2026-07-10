"""
Report generation — HTML, Markdown, and JSON output.
HTML report is self-contained (no external dependencies) and bug-bounty ready.
"""

import json
import re
from datetime import datetime
from pathlib import Path
from typing import List

from core.analyzer import Finding


SEVERITY_COLOR = {
    "critical": "#d32f2f",
    "high":     "#f57c00",
    "medium":   "#fbc02d",
    "low":      "#388e3c",
    "info":     "#1976d2",
}

CONFIDENCE_BADGE = {
    "confirmed":      ("CONFIRMED",      "#d32f2f"),
    "tentative":      ("TENTATIVE",      "#f57c00"),
    "false_positive": ("FALSE POSITIVE", "#757575"),
}


def _severity_rank(s: str) -> int:
    return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(s, 5)


def _badge(text: str, color: str) -> str:
    return (
        f'<span style="background:{color};color:#fff;padding:2px 8px;'
        f'border-radius:3px;font-size:12px;font-weight:bold;">{text}</span>'
    )


def generate_html(findings: List[Finding], target_url: str, output_path: str) -> None:
    findings = sorted(findings, key=lambda f: _severity_rank(f.severity))
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

    summary_counts = {}
    for f in findings:
        summary_counts[f.severity] = summary_counts.get(f.severity, 0) + 1

    finding_html = ""
    for i, f in enumerate(findings, 1):
        sev_color  = SEVERITY_COLOR.get(f.severity, "#757575")
        conf_label, conf_color = CONFIDENCE_BADGE.get(f.confidence, ("UNKNOWN", "#757575"))
        finding_html += f"""
        <div class="finding" id="finding-{i}">
            <div class="finding-header" style="border-left:4px solid {sev_color}">
                <div>
                    <span class="finding-num">#{i}</span>
                    <span class="finding-title">{f.title}</span>
                </div>
                <div>
                    {_badge(f.severity.upper(), sev_color)}
                    &nbsp;
                    {_badge(conf_label, conf_color)}
                </div>
            </div>
            <div class="finding-body">
                <table class="meta-table">
                    <tr><td>Test ID</td><td><code>{f.test_case.id}</code></td></tr>
                    <tr><td>Test Name</td><td>{f.test_case.name}</td></tr>
                    <tr><td>Category</td><td>{f.test_case.category}</td></tr>
                    <tr><td>Parameter</td><td><code>{f.test_case.param.name}</code>
                        ({f.test_case.param.location.value})</td></tr>
                    <tr><td>Original Value</td><td><code>{f.test_case.original_value}</code></td></tr>
                    <tr><td>Injected Value</td><td><code>{f.test_case.injected_value}</code></td></tr>
                    {"<tr><td>Price Δ</td><td><code>" + str(f.price_delta) + "</code></td></tr>" if f.price_delta is not None else ""}
                </table>

                <h4>Detail</h4>
                <p>{f.detail}</p>

                <h4>Description</h4>
                <p>{f.test_case.description}</p>

                <h4>Evidence</h4>
                <pre class="evidence">{f.evidence}</pre>

                <h4>Reproduction Steps</h4>
                <ol>
                    <li>Navigate to: <code>{target_url}</code></li>
                    <li>Intercept the request containing parameter <code>{f.test_case.param.name}</code></li>
                    <li>Change the value from <code>{f.test_case.original_value}</code>
                        to <code>{f.test_case.injected_value}</code></li>
                    <li>Forward the request and observe the response</li>
                    <li>Confirm: {f.test_case.expected_indicator}</li>
                </ol>

                <h4>Remediation</h4>
                <p>Perform all price and quantity validation server-side. Never trust client-supplied
                monetary values. Re-calculate totals on the server using authoritative price data
                before processing any payment. Reject negative, zero, or out-of-range values
                with a 400/422 response and log the attempt.</p>
            </div>
        </div>
        """

    summary_rows = "".join(
        f'<tr><td style="color:{SEVERITY_COLOR.get(sev,"#333")}">{sev.upper()}</td>'
        f'<td>{count}</td></tr>'
        for sev, count in sorted(summary_counts.items(), key=lambda x: _severity_rank(x[0]))
    )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>PriceHawk Report — {target_url}</title>
<style>
  body {{ font-family: -apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;
         margin:0; background:#f5f5f5; color:#212121; }}
  .header {{ background:#212121; color:#fff; padding:24px 32px; }}
  .header h1 {{ margin:0; font-size:24px; }}
  .header .meta {{ font-size:13px; color:#aaa; margin-top:6px; }}
  .container {{ max-width:1100px; margin:24px auto; padding:0 24px; }}
  .summary-box {{ background:#fff; border-radius:6px; padding:20px 24px;
                  margin-bottom:24px; box-shadow:0 1px 3px rgba(0,0,0,.12); }}
  .summary-box h2 {{ margin:0 0 12px; font-size:18px; }}
  .summary-box table {{ border-collapse:collapse; }}
  .summary-box td {{ padding:4px 16px 4px 0; font-size:14px; }}
  .finding {{ background:#fff; border-radius:6px; margin-bottom:16px;
              box-shadow:0 1px 3px rgba(0,0,0,.12); overflow:hidden; }}
  .finding-header {{ display:flex; justify-content:space-between; align-items:center;
                     padding:14px 20px; background:#fafafa; }}
  .finding-num {{ color:#aaa; font-size:13px; margin-right:8px; }}
  .finding-title {{ font-weight:600; font-size:15px; }}
  .finding-body {{ padding:16px 20px; }}
  .meta-table {{ border-collapse:collapse; width:100%; margin-bottom:16px; }}
  .meta-table td {{ padding:5px 10px; font-size:13px; border-bottom:1px solid #eee; }}
  .meta-table td:first-child {{ width:140px; font-weight:600; color:#555; }}
  h4 {{ margin:16px 0 6px; font-size:14px; color:#555; text-transform:uppercase;
        letter-spacing:.5px; }}
  pre.evidence {{ background:#1e1e1e; color:#d4d4d4; padding:14px; border-radius:4px;
                  font-size:12px; overflow-x:auto; white-space:pre-wrap; }}
  code {{ background:#f0f0f0; padding:1px 5px; border-radius:3px; font-size:13px; }}
  ol {{ font-size:14px; line-height:1.8; }}
  p {{ font-size:14px; line-height:1.6; }}
</style>
</head>
<body>
<div class="header">
  <h1>PriceHawk — Price Manipulation Scan Report</h1>
  <div class="meta">
    Target: {target_url} &nbsp;|&nbsp; Generated: {now} &nbsp;|&nbsp;
    Tool: PriceHawk v1.0 — Alderson OSINT Group LLC
  </div>
</div>
<div class="container">
  <div class="summary-box">
    <h2>Summary</h2>
    <table>
      <tr><td><strong>Target</strong></td><td>{target_url}</td></tr>
      <tr><td><strong>Total Findings</strong></td><td>{len(findings)}</td></tr>
      {summary_rows}
    </table>
  </div>
  {"<p style='color:#388e3c;font-weight:600;'>No confirmed or tentative findings. Target appears to validate price parameters correctly.</p>" if not findings else ""}
  {finding_html}
</div>
</body>
</html>"""

    Path(output_path).write_text(html, encoding="utf-8")
    print(f"[PriceHawk] HTML report written to {output_path}")


def generate_markdown(findings: List[Finding], target_url: str, output_path: str) -> None:
    findings = sorted(findings, key=lambda f: _severity_rank(f.severity))
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"# PriceHawk Report",
        f"",
        f"**Target:** {target_url}  ",
        f"**Generated:** {now}  ",
        f"**Tool:** PriceHawk v1.0 — Alderson OSINT Group LLC",
        f"",
        f"---",
        f"",
        f"## Summary",
        f"",
        f"| Severity | Count |",
        f"|----------|-------|",
    ]
    counts: dict = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    for sev in ["critical", "high", "medium", "low", "info"]:
        if sev in counts:
            lines.append(f"| {sev.upper()} | {counts[sev]} |")
    lines += ["", "---", ""]

    for i, f in enumerate(findings, 1):
        conf_label = CONFIDENCE_BADGE.get(f.confidence, ("UNKNOWN", ""))[0]
        lines += [
            f"## Finding #{i}: {f.title}",
            f"",
            f"- **Severity:** {f.severity.upper()}",
            f"- **Confidence:** {conf_label}",
            f"- **Test ID:** `{f.test_case.id}`",
            f"- **Parameter:** `{f.test_case.param.name}` ({f.test_case.param.location.value})",
            f"- **Original Value:** `{f.test_case.original_value}`",
            f"- **Injected Value:** `{f.test_case.injected_value}`",
        ]
        if f.price_delta is not None:
            lines.append(f"- **Price Delta:** `{f.price_delta}`")
        lines += [
            f"",
            f"### Detail",
            f"",
            f"{f.detail}",
            f"",
            f"### Reproduction Steps",
            f"",
            f"1. Navigate to `{target_url}`",
            f"2. Intercept request containing `{f.test_case.param.name}`",
            f"3. Change value from `{f.test_case.original_value}` to `{f.test_case.injected_value}`",
            f"4. Forward and observe response",
            f"",
            f"### Evidence",
            f"",
            f"```",
            f"{f.evidence}",
            f"```",
            f"",
            f"### Remediation",
            f"",
            f"Validate all monetary values server-side. Reject negative, zero, or "
            f"out-of-range amounts before processing payment.",
            f"",
            f"---",
            f"",
        ]

    Path(output_path).write_text("\n".join(lines), encoding="utf-8")
    print(f"[PriceHawk] Markdown report written to {output_path}")


def generate_json(findings: List[Finding], target_url: str, output_path: str) -> None:
    data = {
        "tool": "PriceHawk v1.0",
        "target": target_url,
        "generated": datetime.utcnow().isoformat(),
        "total_findings": len(findings),
        "findings": [
            {
                "id": f.test_case.id,
                "title": f.title,
                "severity": f.severity,
                "confidence": f.confidence,
                "category": f.test_case.category,
                "parameter": f.test_case.param.name,
                "location": f.test_case.param.location.value,
                "original_value": f.test_case.original_value,
                "injected_value": f.test_case.injected_value,
                "price_delta": f.price_delta,
                "detail": f.detail,
                "evidence": f.evidence,
            }
            for f in findings
        ],
    }
    Path(output_path).write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    print(f"[PriceHawk] JSON report written to {output_path}")
