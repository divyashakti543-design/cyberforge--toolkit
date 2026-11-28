"""
services/report_service.py
-----------------------------
Professional Report Generator: compiles scan results from any CyberForge
module into a polished PDF report and/or machine-readable JSON export,
including scan summary, detected issues, AI prediction, risk score, and
remediation recommendations.
"""

import os
import re
import json
from xml.sax.saxutils import escape as _esc

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak,
)

from utils.helpers import new_scan_id, now_iso, to_pretty_json
from utils.logger import get_logger

logger = get_logger(__name__)


_SAFE_PART = re.compile(r"[^A-Za-z0-9_-]+")


def _safe_part(value, default="report", max_len=40) -> str:
    """Strip everything except [A-Za-z0-9_-] so user input can never
    inject path separators or '..' into a generated filename."""
    cleaned = _SAFE_PART.sub("_", str(value or "")).strip("_")[:max_len]
    return cleaned or default


def save_json_report(data: dict, reports_dir: str, prefix: str = "report") -> str:
    scan_id = _safe_part(data.get("scan_id") or new_scan_id(), default=new_scan_id())
    data["scan_id"] = scan_id
    data.setdefault("generated_at", now_iso())

    filename = f"{_safe_part(prefix)}_{scan_id}.json"
    path = os.path.join(reports_dir, filename)
    with open(path, "w", encoding="utf-8") as f:
        f.write(to_pretty_json(data))
    logger.info("JSON report saved to %s", path)
    return path


def _severity_color(severity: str):
    return {
        "Critical": colors.HexColor("#ff4d6d"),
        "High": colors.HexColor("#ff8c42"),
        "Medium": colors.HexColor("#ffd166"),
        "Low": colors.HexColor("#06d6a0"),
        "Minimal": colors.HexColor("#4cc9f0"),
    }.get(severity, colors.grey)


def _build_styles():
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="CFTitle", fontSize=22, textColor=colors.HexColor("#0a1128"),
        spaceAfter=6, fontName="Helvetica-Bold",
    ))
    styles.add(ParagraphStyle(
        name="CFSubtitle", fontSize=11, textColor=colors.HexColor("#495867"),
        spaceAfter=18,
    ))
    styles.add(ParagraphStyle(
        name="CFHeading", fontSize=14, textColor=colors.HexColor("#1b3a6b"),
        spaceBefore=16, spaceAfter=8, fontName="Helvetica-Bold",
    ))
    styles.add(ParagraphStyle(
        name="CFBody", fontSize=10, textColor=colors.HexColor("#222"),
        leading=14,
    ))
    return styles


def generate_pdf_report(data: dict, reports_dir: str, prefix: str = "report") -> str:
    """
    Build a polished PDF report from a generic scan-result dict. Expected
    (optional) top-level keys: title, target, module, risk_score,
    summary (str), issues (list of {severity, issue}), recommendations
    (list of str), raw_data (dict) for an appendix.
    """
    os.makedirs(reports_dir, exist_ok=True)
    scan_id = _safe_part(data.get("scan_id") or new_scan_id(), default=new_scan_id())
    data["scan_id"] = scan_id

    filename = f"{_safe_part(prefix)}_{scan_id}.pdf"
    path = os.path.join(reports_dir, filename)

    doc = SimpleDocTemplate(
        path, pagesize=A4,
        topMargin=2 * cm, bottomMargin=2 * cm, leftMargin=2 * cm, rightMargin=2 * cm,
    )
    styles = _build_styles()
    story = []

    # --- Header ---
    story.append(Paragraph("CyberForge Cybersecurity Toolkit", styles["CFTitle"]))
    story.append(Paragraph(
        f"{_esc(str(data.get('module', 'Security')))} Report &nbsp;|&nbsp; "
        f"Scan ID: {scan_id} &nbsp;|&nbsp; Generated: {now_iso()}",
        styles["CFSubtitle"],
    ))

    # --- Summary table ---
    summary_rows = [["Target", str(data.get("target", "N/A"))]]
    if "risk_score" in data:
        summary_rows.append(["Risk / Security Score", f"{data['risk_score']}"])
    if "verdict" in data:
        summary_rows.append(["Verdict", data["verdict"]])
    if "grade" in data:
        summary_rows.append(["Grade", data["grade"]])

    table = Table(summary_rows, colWidths=[5 * cm, 10 * cm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eef2f7")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cfd8e3")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(table)
    story.append(Spacer(1, 14))

    if data.get("summary"):
        story.append(Paragraph("Executive Summary", styles["CFHeading"]))
        story.append(Paragraph(_esc(str(data["summary"])), styles["CFBody"]))

    # --- Issues ---
    issues = data.get("issues", [])
    if issues:
        story.append(Paragraph("Detected Issues", styles["CFHeading"]))
        rows = [["Severity", "Issue"]]
        for issue in issues:
            rows.append([issue.get("severity", "Info"), issue.get("issue", "")])
        issue_table = Table(rows, colWidths=[3 * cm, 12 * cm])
        style_cmds = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1b3a6b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cfd8e3")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]
        for i, issue in enumerate(issues, start=1):
            style_cmds.append(("TEXTCOLOR", (0, i), (0, i), _severity_color(issue.get("severity", ""))))
        issue_table.setStyle(TableStyle(style_cmds))
        story.append(issue_table)

    # --- AI Prediction (phishing module) ---
    if data.get("ai_prediction"):
        pred = data["ai_prediction"]
        story.append(Paragraph("AI Phishing Detection Result", styles["CFHeading"]))
        story.append(Paragraph(
            f"Prediction: <b>{_esc(str(pred.get('prediction')))}</b> &nbsp; "
            f"Confidence: <b>{_esc(str(pred.get('confidence')))}%</b>",
            styles["CFBody"],
        ))
        for sig in pred.get("phishing_signals", [])[:10]:
            story.append(Paragraph(f"&bull; {_esc(str(sig))}", styles["CFBody"]))

    # --- Recommendations ---
    recs = data.get("recommendations", [])
    if recs:
        story.append(Paragraph("Remediation Recommendations", styles["CFHeading"]))
        for rec in recs:
            story.append(Paragraph(f"&bull; {_esc(str(rec))}", styles["CFBody"]))

    # --- Appendix: raw data ---
    if data.get("raw_data"):
        story.append(PageBreak())
        story.append(Paragraph("Appendix: Raw Scan Data", styles["CFHeading"]))
        raw_json = json.dumps(data["raw_data"], indent=2, default=str)
        for line in raw_json.splitlines()[:400]:
            safe_line = (line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
            story.append(Paragraph(safe_line.replace(" ", "&nbsp;"), ParagraphStyle(
                "mono", fontName="Courier", fontSize=7, leading=9,
            )))

    doc.build(story)
    logger.info("PDF report saved to %s", path)
    return path
