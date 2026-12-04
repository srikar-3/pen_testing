from pathlib import Path

from flask import render_template
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

BASE_DIR = Path(__file__).resolve().parent
REPORTS_DIR = BASE_DIR / "reports"


def generate_html_report(scan):
    REPORTS_DIR.mkdir(exist_ok=True)
    path = REPORTS_DIR / f"scan_{scan['id']}.html"
    path.write_text(render_template("report.html", scan=scan, report_mode=True), encoding="utf-8")
    return path


def generate_pdf_report(scan):
    REPORTS_DIR.mkdir(exist_ok=True)
    path = REPORTS_DIR / f"scan_{scan['id']}.pdf"
    styles = getSampleStyleSheet()
    document = SimpleDocTemplate(str(path), pagesize=letter)
    story = [
        Paragraph("Network Scan Report", styles["Title"]),
        Spacer(1, 12),
        Paragraph(f"Scan ID: {scan['id']}", styles["Normal"]),
        Paragraph(f"Target: {scan['target']}", styles["Normal"]),
        Paragraph(f"Method: {scan['scan_type']}", styles["Normal"]),
        Paragraph(f"Started: {scan['started_at']}", styles["Normal"]),
        Spacer(1, 12),
    ]

    for host in scan["results"]:
        story.append(Paragraph(f"Host: {host['address']} ({host['hostname'] or 'unknown'})", styles["Heading2"]))
        if not host["ports"]:
            story.append(Paragraph("No open ports found.", styles["Normal"]))
        else:
            table_data = [["Port", "Service", "Product", "Version", "Risk"]]
            for port in host["ports"]:
                table_data.append([
                    str(port["port"]), port["service"] or "unknown",
                    port["product"] or "—", port["version"] or "—", port["risk"]
                ])
            table = Table(table_data, repeatRows=1)
            table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172033")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]))
            story.append(table)
        story.append(Spacer(1, 12))

    story.append(Paragraph("Safety notice: preliminary rule-based findings are not confirmed vulnerabilities.", styles["Normal"]))
    document.build(story)
    return path
