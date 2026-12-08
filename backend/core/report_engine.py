"""PDF report generation for BONEL (MVP)."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

# reportlab is optional at runtime: BONEL keeps working (scan + JSON) when it
# is missing, and only the PDF step is skipped with an explicit message.
_REPORTLAB_IMPORT_ERROR: ImportError | None = None
try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
except ImportError as exc:  # pragma: no cover - exercised only without reportlab
    _REPORTLAB_IMPORT_ERROR = exc

from backend.config import settings
from backend.models import ScanResult
from backend.utils.logger import setup_logger

logger = setup_logger()


def _p(text: str, style: ParagraphStyle) -> Paragraph:
    # Minimal escaping for reportlab Paragraph
    safe = (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\n", "<br/>")
    )
    return Paragraph(safe, style)


def generate_pdf_report(result: ScanResult, output_name: str | None = None) -> Path:
    """Generate a simple PDF report from a typed BONEL scan result."""
    if _REPORTLAB_IMPORT_ERROR is not None:
        raise RuntimeError(
            "PDF report generation requires the 'reportlab' package. "
            "Install it with: pip install reportlab (or rerun with --no-report)."
        ) from _REPORTLAB_IMPORT_ERROR

    reports_dir = settings.reports_path
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = output_name or f"bonel_report_{timestamp}"
    out_path = reports_dir / f"{base}.pdf"

    styles = getSampleStyleSheet()
    title_style = styles["Title"]
    h_style = styles["Heading2"]
    body = styles["BodyText"]
    body_small = ParagraphStyle("BodySmall", parent=body, fontSize=9, leading=11)
    mono = ParagraphStyle("Mono", parent=body, fontName="Courier", fontSize=8, leading=10)

    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=A4,
        leftMargin=1.8 * cm,
        rightMargin=1.8 * cm,
        topMargin=1.8 * cm,
        bottomMargin=1.8 * cm,
        title="BONEL Scan Report",
        author="MOI_404",
    )

    story: list[Any] = []
    story.append(Paragraph("BONEL - Network Security Intelligence Report", title_style))
    story.append(Paragraph("Discover. Understand. Secure.", styles["Italic"]))
    story.append(Spacer(1, 0.4 * cm))

    # Metadata
    meta = [
        ["Target", result.target],
        ["Profile", result.profile],
        ["Started (UTC)", result.started_at],
        ["Finished (UTC)", result.finished_at],
        ["Hosts up", str(result.summary.hosts_up)],
        ["Open services", str(result.summary.open_services)],
    ]
    meta_table = Table(meta, colWidths=[4 * cm, 12 * cm])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f2f2f2")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.grey),
                ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.lightgrey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(meta_table)
    story.append(Spacer(1, 0.5 * cm))

    # Hosts and services
    story.append(Paragraph("Discovered Hosts and Services", h_style))
    hosts = result.hosts
    if not hosts:
        story.append(_p("No hosts found in scan results.", body))
    for host in hosts:
        ip = host.ip or "unknown"
        hostname = host.hostname or "-"
        story.append(Spacer(1, 0.2 * cm))
        story.append(_p(f"Host: {ip} ({hostname}) - status: {host.status}", styles["Heading3"]))

        rows = [["Port", "Proto", "State", "Service", "Product / Version"]]
        open_rows = host.open_ports
        display_rows = open_rows if open_rows else host.ports[:10]
        if not display_rows:
            rows.append(["-", "-", "-", "-", "No port data"])
        else:
            for port in display_rows:
                svc = port.service
                name = svc.name if svc and svc.name else "-"
                product = svc.label() if svc else "-"
                rows.append(
                    [
                        str(port.port),
                        str(port.protocol or "-"),
                        str(port.state),
                        str(name),
                        product[:80],
                    ]
                )
        table = Table(rows, colWidths=[1.4 * cm, 1.4 * cm, 1.6 * cm, 2.8 * cm, 9.0 * cm])
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f4e79")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f7f7f7")]),
                    ("BOX", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.lightgrey),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 3),
                ]
            )
        )
        story.append(table)

    # AI Analysis
    story.append(Spacer(1, 0.5 * cm))
    story.append(Paragraph("AI Security Analysis", h_style))
    ai = result.ai_analysis
    if ai is not None and ai.status == "ok":
        story.append(_p(f"Model: {ai.model or 'unknown'}", body_small))
        story.append(Spacer(1, 0.1 * cm))
        # Render markdown as plain text for MVP (safe and simple)
        analysis_text = (ai.summary_markdown or "").strip() or "No analysis content."
        # Limit extremely long output in PDF
        if len(analysis_text) > 12000:
            analysis_text = analysis_text[:12000] + "\n\n[Truncated for PDF]"
        story.append(_p(analysis_text, mono))
    elif ai is not None and ai.status == "error":
        story.append(_p(f"AI analysis unavailable: {ai.error}", body))
    else:
        story.append(_p("AI analysis was not run.", body))

    # Limitations
    story.append(Spacer(1, 0.5 * cm))
    story.append(Paragraph("Limitations & Responsible Use", h_style))
    story.append(
        _p(
            "- This report is based on automated scan data and may contain incomplete or inaccurate information.\n"
            "- Service versions and vulnerability indications require manual verification.\n"
            "- Use BONEL only on systems/networks you own or are explicitly authorized to test.",
            body_small,
        )
    )

    doc.build(story)
    logger.info("PDF report generated: %s", out_path)
    return out_path
