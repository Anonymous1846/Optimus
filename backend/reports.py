"""
Report Generation Module

Generates client-ready reports in HTML, CSV, and Jira-compatible formats.
Supports attack path visualization, per-finding evidence, and executive summaries.
"""

import json
import csv
import io
import logging
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger("optimus.reports")


def generate_html_report(
    workspace_name: str,
    findings: list[dict],
    paths: list[dict],
    graph_summary: dict,
    generated_by: str = "OPTIMUS",
) -> str:
    """
    Generates a client-ready HTML report with:
    - Executive summary with risk scores
    - Attack path descriptions
    - Per-finding evidence and remediation recommendations
    - Graph statistics
    """
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev = f.get("severity", "LOW")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    total_findings = len(findings)
    risk_score = (
        severity_counts.get("CRITICAL", 0) * 10
        + severity_counts.get("HIGH", 0) * 7
        + severity_counts.get("MEDIUM", 0) * 4
        + severity_counts.get("LOW", 0) * 1
    )

    # Build findings HTML
    findings_html = ""
    for i, f in enumerate(findings, 1):
        sev = f.get("severity", "LOW")
        sev_class = {
            "CRITICAL": "background: #dc2626; color: white;",
            "HIGH": "background: #ea580c; color: white;",
            "MEDIUM": "background: #ca8a04; color: white;",
            "LOW": "background: #475569; color: white;",
        }.get(sev, "background: #475569; color: white;")

        findings_html += f"""
        <div style="border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; margin: 12px 0;">
            <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 8px;">
                <span style="{sev_class} padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: 600;">{sev}</span>
                <span style="font-weight: 600; font-size: 16px;">{i}. {f.get("title", "Untitled Finding")}</span>
            </div>
            <p style="color: #475569; margin: 4px 0;">{f.get("description", "")}</p>
            <div style="margin: 8px 0;">
                <strong>Status:</strong> {f.get("status", "OPEN")} &nbsp;|&nbsp;
                <strong>Assigned:</strong> {f.get("assigned_to", "Unassigned")} &nbsp;|&nbsp;
                <strong>Domain:</strong> {f.get("domain", "—")}
            </div>
            {"<div style='margin: 8px 0; padding: 8px; background: #f8fafc; border-radius: 4px;'><strong>Evidence:</strong> " + f.get("evidence_notes", "") + "</div>" if f.get("evidence_notes") else ""}
            {"<div style='margin: 8px 0;'><strong>Remediation:</strong> " + f.get("remediation_action", "") + "</div>" if f.get("remediation_action") else ""}
        </div>
        """

    # Build paths HTML
    paths_html = ""
    for i, p in enumerate(paths, 1):
        path_nodes = p.get("path_nodes", [])
        cost = p.get("total_cost", "—")
        path_chain = " → ".join(path_nodes) if path_nodes else "No path"
        paths_html += f"""
        <div style="border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; margin: 12px 0;">
            <div style="font-weight: 600; margin-bottom: 8px;">Path #{i} (Cost: {cost:.3f})</div>
            <div style="font-family: monospace; background: #f1f5f9; padding: 8px; border-radius: 4px; word-wrap: break-word;">
                {path_chain}
            </div>
        </div>
        """

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>OPTIMUS Security Assessment Report — {workspace_name}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif; line-height: 1.6; color: #1e293b; max-width: 900px; margin: 0 auto; padding: 40px 20px; }}
        h1 {{ font-size: 28px; margin-bottom: 4px; }}
        h2 {{ font-size: 22px; margin: 32px 0 16px; padding-bottom: 8px; border-bottom: 2px solid #e2e8f0; }}
        .meta {{ color: #64748b; font-size: 14px; margin-bottom: 24px; }}
        .summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 12px; margin: 16px 0; }}
        .stat-card {{ text-align: center; padding: 16px; border-radius: 8px; border: 1px solid #e2e8f0; }}
        .stat-number {{ font-size: 32px; font-weight: 700; }}
        .stat-label {{ font-size: 12px; color: #64748b; text-transform: uppercase; }}
        .risk-bar {{ height: 8px; border-radius: 4px; background: #e2e8f0; margin: 16px 0; }}
        .risk-fill {{ height: 100%; border-radius: 4px; transition: width 0.3s; }}
        @media print {{ body {{ padding: 20px; }} }}
    </style>
</head>
<body>
    <h1>🛡️ OPTIMUS Security Assessment Report</h1>
    <div class="meta">
        <strong>Workspace:</strong> {workspace_name} &nbsp;|&nbsp;
        <strong>Generated:</strong> {now} &nbsp;|&nbsp;
        <strong>By:</strong> {generated_by}
    </div>

    <h2>Executive Summary</h2>
    <div class="summary-grid">
        <div class="stat-card">
            <div class="stat-number" style="color: #dc2626;">{severity_counts.get("CRITICAL", 0)}</div>
            <div class="stat-label">Critical</div>
        </div>
        <div class="stat-card">
            <div class="stat-number" style="color: #ea580c;">{severity_counts.get("HIGH", 0)}</div>
            <div class="stat-label">High</div>
        </div>
        <div class="stat-card">
            <div class="stat-number" style="color: #ca8a04;">{severity_counts.get("MEDIUM", 0)}</div>
            <div class="stat-label">Medium</div>
        </div>
        <div class="stat-card">
            <div class="stat-number" style="color: #475569;">{severity_counts.get("LOW", 0)}</div>
            <div class="stat-label">Low</div>
        </div>
        <div class="stat-card">
            <div class="stat-number">{risk_score}</div>
            <div class="stat-label">Risk Score</div>
        </div>
        <div class="stat-card">
            <div class="stat-number">{graph_summary.get("node_count", 0)}</div>
            <div class="stat-label">Nodes</div>
        </div>
    </div>

    <div class="risk-bar">
        <div class="risk-fill" style="width: {min(risk_score, 100)}%; background: {'#dc2626' if risk_score > 60 else '#ea580c' if risk_score > 30 else '#22c55e'};"></div>
    </div>

    {"<h2>Attack Paths (" + str(len(paths)) + ")</h2>" + paths_html if paths else ""}

    <h2>Findings ({total_findings})</h2>
    {findings_html if findings else "<p style='color: #64748b;'>No findings recorded.</p>"}

    <h2>Graph Summary</h2>
    <table style="width: 100%; border-collapse: collapse; margin: 16px 0;">
        <tr style="border-bottom: 1px solid #e2e8f0;">
            <td style="padding: 8px;"><strong>Total Nodes</strong></td>
            <td style="padding: 8px;">{graph_summary.get("node_count", 0)}</td>
        </tr>
        <tr style="border-bottom: 1px solid #e2e8f0;">
            <td style="padding: 8px;"><strong>Total Edges</strong></td>
            <td style="padding: 8px;">{graph_summary.get("edge_count", 0)}</td>
        </tr>
        <tr style="border-bottom: 1px solid #e2e8f0;">
            <td style="padding: 8px;"><strong>Domains Covered</strong></td>
            <td style="padding: 8px;">{', '.join(graph_summary.get("domains", []))}</td>
        </tr>
        <tr style="border-bottom: 1px solid #e2e8f0;">
            <td style="padding: 8px;"><strong>Scans Ingested</strong></td>
            <td style="padding: 8px;">{graph_summary.get("scan_count", 0)}</td>
        </tr>
    </table>

    <hr style="margin: 32px 0; border: none; border-top: 1px solid #e2e8f0;">
    <p style="color: #94a3b8; font-size: 12px; text-align: center;">
        Generated by OPTIMUS Attack Path Analysis Platform • {now}
    </p>
</body>
</html>"""

    return html


def generate_csv_export(findings: list[dict]) -> str:
    """
    Generates a flat CSV export suitable for Jira import or spreadsheet analysis.
    """
    output = io.StringIO()
    fieldnames = [
        "id", "title", "description", "severity", "status", "domain",
        "assigned_to", "node_ids", "edge_ids", "evidence_notes",
        "remediation_action", "created_by", "created_at", "updated_at",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()

    for f in findings:
        row = dict(f)
        # Flatten lists
        if isinstance(row.get("node_ids"), list):
            row["node_ids"] = "; ".join(row["node_ids"])
        if isinstance(row.get("edge_ids"), list):
            row["edge_ids"] = "; ".join(row["edge_ids"])
        writer.writerow(row)

    return output.getvalue()


def generate_jira_tickets(findings: list[dict], project_key: str = "SEC") -> list[dict]:
    """
    Formats findings as Jira-compatible ticket payloads (REST API v2 format).
    """
    severity_to_priority = {
        "CRITICAL": "Highest",
        "HIGH": "High",
        "MEDIUM": "Medium",
        "LOW": "Low",
    }

    tickets = []
    for f in findings:
        ticket = {
            "fields": {
                "project": {"key": project_key},
                "summary": f"[{f.get('severity', 'LOW')}] {f.get('title', 'Security Finding')}",
                "description": (
                    f"*Description:*\n{f.get('description', '')}\n\n"
                    f"*Evidence:*\n{f.get('evidence_notes', 'No evidence captured')}\n\n"
                    f"*Remediation:*\n{f.get('remediation_action', 'See security team')}\n\n"
                    f"*Affected Nodes:* {', '.join(f.get('node_ids', []))}\n"
                    f"*Domain:* {f.get('domain', '—')}\n"
                    f"*Source:* OPTIMUS Attack Path Analysis"
                ),
                "issuetype": {"name": "Bug"},
                "priority": {"name": severity_to_priority.get(f.get("severity", "LOW"), "Medium")},
                "labels": ["security", "optimus", f.get("severity", "LOW").lower()],
            }
        }
        tickets.append(ticket)

    return tickets
