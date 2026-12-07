from collections import Counter
from html import escape
from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Flowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)


NAVY = colors.HexColor("#101D35")
BLUE = colors.HexColor("#2563EB")
CYAN = colors.HexColor("#06B6D4")
CRITICAL = colors.HexColor("#DC2626")
HIGH = colors.HexColor("#EA580C")
MEDIUM = colors.HexColor("#CA8A04")
LOW = colors.HexColor("#16A34A")
INFORMATIONAL = colors.HexColor("#64748B")
SLATE = colors.HexColor("#334155")
MUTED = colors.HexColor("#64748B")
BORDER = colors.HexColor("#E2E8F0")
SURFACE = colors.HexColor("#F8FAFC")
WHITE = colors.white

SEVERITIES = ("critical", "high", "medium", "low", "informational")
SEVERITY_COLORS = {
    "critical": CRITICAL,
    "high": HIGH,
    "medium": MEDIUM,
    "low": LOW,
    "informational": INFORMATIONAL,
}


def _text(value: object | None, fallback: str = "Not provided") -> str:
    if value is None:
        return fallback
    cleaned = str(value).strip()
    return cleaned if cleaned else fallback


def _safe(value: object | None, fallback: str = "Not provided") -> str:
    return escape(_text(value, fallback))


def _severity(value: object) -> str:
    normalized = str(value or "informational").strip().lower()
    return normalized if normalized in SEVERITY_COLORS else "informational"


class RiskGauge(Flowable):
    def __init__(self, score: int, width: float = 150, height: float = 88):
        super().__init__()
        self.score = max(0, min(100, int(score or 0)))
        self.width = width
        self.height = height

    def draw(self) -> None:
        canvas = self.canv
        x0, y0 = 8, 10
        gauge_width = self.width - 16
        gauge_height = 18
        canvas.setFillColor(SURFACE)
        canvas.roundRect(x0, y0, gauge_width, gauge_height, 9, fill=1, stroke=0)
        if self.score > 0:
            color = CRITICAL if self.score >= 75 else HIGH if self.score >= 50 else MEDIUM if self.score >= 25 else LOW
            canvas.setFillColor(color)
            canvas.roundRect(
                x0,
                y0,
                gauge_width * (self.score / 100),
                gauge_height,
                9,
                fill=1,
                stroke=0,
            )
        canvas.setFont("Helvetica-Bold", 31)
        canvas.setFillColor(NAVY)
        canvas.drawCentredString(self.width / 2, 48, str(self.score))
        canvas.setFont("Helvetica-Bold", 8)
        canvas.setFillColor(MUTED)
        canvas.drawCentredString(self.width / 2, 38, "RISK SCORE / 100")


class SeverityDistribution(Flowable):
    def __init__(self, counts: dict[str, int], width: float = 330, height: float = 160):
        super().__init__()
        self.counts = counts
        self.width = width
        self.height = height

    def draw(self) -> None:
        canvas = self.canv
        maximum = max([*self.counts.values(), 1])
        row_height = 25
        label_width = 74
        bar_start = label_width
        bar_width = self.width - label_width - 28
        y = self.height - 20
        for severity in SEVERITIES:
            count = self.counts.get(severity, 0)
            canvas.setFont("Helvetica-Bold", 8)
            canvas.setFillColor(SLATE)
            canvas.drawString(0, y - 3, severity.upper())
            canvas.setFillColor(colors.HexColor("#EEF2F7"))
            canvas.roundRect(bar_start, y - 6, bar_width, 12, 6, fill=1, stroke=0)
            if count:
                filled = bar_width * (count / maximum)
                canvas.setFillColor(SEVERITY_COLORS[severity])
                canvas.roundRect(bar_start, y - 6, filled, 12, 6, fill=1, stroke=0)
            canvas.setFillColor(SLATE)
            canvas.setFont("Helvetica-Bold", 9)
            canvas.drawRightString(self.width - 2, y - 3, str(count))
            y -= row_height


def _metric_card(label: str, value: str, accent: colors.Color) -> Table:
    table = Table(
        [
            [Paragraph(_safe(label), ParagraphStyle(
                "metricLabel",
                fontName="Helvetica-Bold",
                fontSize=7,
                textColor=MUTED,
                leading=9,
            ))],
            [Paragraph(_safe(value), ParagraphStyle(
                "metricValue",
                fontName="Helvetica-Bold",
                fontSize=15,
                textColor=NAVY,
                leading=18,
            ))],
        ],
        colWidths=[1.55 * inch],
        rowHeights=[18, 28],
    )
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), WHITE),
        ("BOX", (0, 0), (-1, -1), 0.8, BORDER),
        ("LINEABOVE", (0, 0), (-1, 0), 3, accent),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, 0), 8),
        ("BOTTOMPADDING", (0, -1), (-1, -1), 8),
    ]))
    return table


def _section_title(text: str, styles: dict[str, ParagraphStyle]) -> Table:
    table = Table(
        [[
            Paragraph(text.upper(), styles["Section"]),
            Paragraph("SECURE CODE ANALYZER", styles["SectionSide"]),
        ]],
        colWidths=[5.25 * inch, 1.25 * inch],
    )
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, 0), BLUE),
        ("BACKGROUND", (1, 0), (1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, -1), WHITE),
        ("LEFTPADDING", (0, 0), (0, 0), 10),
        ("RIGHTPADDING", (0, 0), (0, 0), 8),
        ("ALIGN", (1, 0), (1, 0), "RIGHT"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    return table


def generate_security_report(scan: object) -> bytes:
    output = BytesIO()
    document = SimpleDocTemplate(
        output,
        pagesize=letter,
        rightMargin=0.58 * inch,
        leftMargin=0.58 * inch,
        topMargin=0.72 * inch,
        bottomMargin=0.62 * inch,
        title="Secure Code Analyzer Security Assessment",
        author="Secure Code Analyzer",
        subject="Application security scan report",
    )
    base_styles = getSampleStyleSheet()
    styles = {
        "Body": ParagraphStyle(
            "Body",
            parent=base_styles["Normal"],
            fontName="Helvetica",
            fontSize=8.5,
            leading=12,
            textColor=SLATE,
        ),
        "Small": ParagraphStyle(
            "Small",
            parent=base_styles["Normal"],
            fontName="Helvetica",
            fontSize=7.4,
            leading=10,
            textColor=MUTED,
        ),
        "Section": ParagraphStyle(
            "Section",
            fontName="Helvetica-Bold",
            fontSize=10,
            leading=12,
            textColor=WHITE,
        ),
        "SectionSide": ParagraphStyle(
            "SectionSide",
            fontName="Helvetica-Bold",
            fontSize=6,
            leading=8,
            textColor=WHITE,
        ),
        "Finding": ParagraphStyle(
            "Finding",
            parent=base_styles["Heading3"],
            fontName="Helvetica-Bold",
            fontSize=11,
            leading=14,
            textColor=NAVY,
            spaceAfter=4,
        ),
        "Code": ParagraphStyle(
            "Code",
            fontName="Courier",
            fontSize=7.2,
            leading=9.5,
            textColor=colors.HexColor("#DCE8FF"),
            leftIndent=6,
            rightIndent=6,
        ),
    }

    findings = list(scan.vulnerabilities)
    counts = Counter(_severity(finding.severity) for finding in findings)
    counts = {severity: counts.get(severity, 0) for severity in SEVERITIES}
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    ordered_findings = sorted(
        findings,
        key=lambda item: (
            rank.get(_severity(item.severity), 5),
            str(item.file_name),
            int(item.line_number or 0),
        ),
    )

    def cover_page(canvas, doc) -> None:
        canvas.saveState()
        canvas.setTitle("Secure Code Analyzer Security Assessment")
        canvas.setFillColor(NAVY)
        canvas.rect(0, letter[1] - 88, letter[0], 88, fill=1, stroke=0)
        canvas.setFillColor(CYAN)
        canvas.rect(0, letter[1] - 92, 150, 4, fill=1, stroke=0)
        canvas.setFont("Helvetica-Bold", 9)
        canvas.setFillColor(WHITE)
        canvas.drawString(42, letter[1] - 42, "SECURE CODE ANALYZER")
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#BFD0EA"))
        canvas.drawRightString(letter[0] - 42, letter[1] - 42, "CONFIDENTIAL SECURITY ASSESSMENT")
        canvas.setFillColor(MUTED)
        canvas.setFont("Helvetica", 7)
        canvas.drawString(42, 28, "Generated by Secure Code Analyzer")
        canvas.drawRightString(letter[0] - 42, 28, f"Scan {scan.id}")
        canvas.restoreState()

    def content_page(canvas, doc) -> None:
        canvas.saveState()
        canvas.setFillColor(NAVY)
        canvas.rect(0, letter[1] - 34, letter[0], 34, fill=1, stroke=0)
        canvas.setFillColor(WHITE)
        canvas.setFont("Helvetica-Bold", 8)
        canvas.drawString(42, letter[1] - 21, "SECURE CODE ANALYZER")
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#C8D3E6"))
        canvas.drawRightString(letter[0] - 42, letter[1] - 21, f"ASSESSMENT  |  {scan.id}")
        canvas.setStrokeColor(BORDER)
        canvas.setLineWidth(0.5)
        canvas.line(42, 38, letter[0] - 42, 38)
        canvas.setFillColor(MUTED)
        canvas.setFont("Helvetica", 7)
        canvas.drawString(42, 25, "Confidential - authorized review only")
        canvas.drawRightString(letter[0] - 42, 25, f"Page {doc.page}")
        canvas.restoreState()

    created_at = getattr(scan, "created_at", None)
    completed_at = getattr(scan, "completed_at", None)
    story: list[object] = [
        Spacer(1, 28),
        Paragraph("APPLICATION SECURITY", ParagraphStyle(
            "CoverEyebrow",
            fontName="Helvetica-Bold",
            fontSize=8,
            textColor=CYAN,
            leading=10,
        )),
        Spacer(1, 8),
        Paragraph("Security Assessment Report", ParagraphStyle(
            "CoverTitle",
            fontName="Helvetica-Bold",
            fontSize=28,
            textColor=NAVY,
            leading=32,
        )),
        Spacer(1, 10),
        Paragraph(_safe(scan.filename), ParagraphStyle(
            "CoverFile",
            fontName="Helvetica",
            fontSize=12,
            textColor=SLATE,
            leading=16,
        )),
        Spacer(1, 28),
        Table(
            [[
                _metric_card("RISK SCORE", f"{int(scan.risk_score or 0)} / 100", CRITICAL if int(scan.risk_score or 0) >= 75 else BLUE),
                _metric_card("FINDINGS", str(len(findings)), HIGH),
                _metric_card("LANGUAGE", str(scan.programming_language).upper(), CYAN),
                _metric_card("STATUS", str(scan.status).replace("_", " ").upper(), LOW),
            ]],
            colWidths=[1.62 * inch] * 4,
            hAlign="LEFT",
        ),
        Spacer(1, 24),
        _section_title("Executive Summary", styles),
        Spacer(1, 10),
        Paragraph(
            f"This assessment analyzed <b>{_safe(scan.filename)}</b> using static-analysis engines"
            f" and, where enabled, AI-assisted review. The scan identified"
            f" <b>{len(findings)} finding{'s' if len(findings) != 1 else ''}</b>"
            f" and assigned an estimated risk score of <b>{int(scan.risk_score or 0)}/100</b>. "
            "The score is derived from severity-weighted findings and is not an absolute security guarantee.",
            styles["Body"],
        ),
        Spacer(1, 14),
        Table(
            [[
                RiskGauge(int(scan.risk_score or 0), width=155, height=88),
                SeverityDistribution(counts, width=330, height=130),
            ]],
            colWidths=[2.15 * inch, 4.35 * inch],
            style=[
                ("BACKGROUND", (0, 0), (-1, -1), SURFACE),
                ("BOX", (0, 0), (-1, -1), 0.8, BORDER),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ],
        ),
        Spacer(1, 14),
        _section_title("Assessment Details", styles),
        Spacer(1, 8),
    ]

    metadata = [
        ("Scan ID", _text(scan.id)),
        ("Source file", _text(scan.filename)),
        ("Language", _text(scan.programming_language)),
        ("Lines of code", str(getattr(scan, "lines_of_code", 0) or 0)),
        ("Created", _text(created_at.isoformat() if hasattr(created_at, "isoformat") else created_at)),
        ("Completed", _text(completed_at.isoformat() if hasattr(completed_at, "isoformat") else completed_at)),
        ("AI status", _text(getattr(scan, "ai_status", "unavailable")).replace("_", " ").title()),
    ]
    metadata_table = Table(
        [
            [
                Paragraph(_safe(label), styles["Small"]),
                Paragraph(_safe(value), styles["Body"]),
            ]
            for label, value in metadata
        ],
        colWidths=[1.45 * inch, 5.05 * inch],
        repeatRows=0,
    )
    metadata_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), SURFACE),
        ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(metadata_table)
    story.append(PageBreak())

    story.extend([
        _section_title("Severity Overview", styles),
        Spacer(1, 10),
    ])

    severity_rows = [
        [
            Paragraph("SEVERITY", styles["Small"]),
            Paragraph("COUNT", styles["Small"]),
            Paragraph("TREATMENT", styles["Small"]),
        ]
    ]
    treatment = {
        "critical": "Immediate remediation",
        "high": "Remediate in current cycle",
        "medium": "Plan near-term remediation",
        "low": "Track and remediate",
        "informational": "Review and document",
    }
    for severity in SEVERITIES:
        severity_rows.append([
            Paragraph(
                f'<font color="{SEVERITY_COLORS[severity].hexval()}"><b>{severity.upper()}</b></font>',
                styles["Body"],
            ),
            Paragraph(str(counts[severity]), styles["Body"]),
            Paragraph(treatment[severity], styles["Body"]),
        ])
    severity_table = Table(severity_rows, colWidths=[1.55 * inch, 0.8 * inch, 4.15 * inch], repeatRows=1)
    severity_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
        ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    story.extend([severity_table, Spacer(1, 18), _section_title("Findings Register", styles), Spacer(1, 8)])

    if not ordered_findings:
        story.append(Paragraph(
            "No scanner findings were reported. A clean result does not guarantee that the application is secure.",
            styles["Body"],
        ))
    else:
        for index, finding in enumerate(ordered_findings, start=1):
            severity = _severity(finding.severity)
            severity_color = SEVERITY_COLORS[severity]
            heading = Table(
                [[
                    Paragraph(
                        f'<font color="{severity_color.hexval()}"><b>{severity.upper()}</b></font>',
                        styles["Small"],
                    ),
                    Paragraph(
                        f"{index:02d}. {_safe(finding.vulnerability_type)}",
                        styles["Finding"],
                    ),
                ]],
                colWidths=[0.85 * inch, 5.65 * inch],
            )
            heading.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), SURFACE),
                ("LINEBEFORE", (0, 0), (0, 0), 4, severity_color),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]))
            story.extend([heading, Spacer(1, 5)])

            detail_rows = [
                ("Location", f"{_text(finding.file_name)}:{_text(finding.line_number, 'N/A')}"),
                ("Rule ID", _text(finding.rule_id)),
                ("Scanner", _text(finding.scanner_source)),
                ("Finding status", _text(finding.status).replace("_", " ").title()),
            ]
            detail_table = Table(
                [
                    [
                        Paragraph(_safe(label), styles["Small"]),
                        Paragraph(_safe(value), styles["Body"]),
                    ]
                    for label, value in detail_rows
                ],
                colWidths=[1.45 * inch, 5.05 * inch],
            )
            detail_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), SURFACE),
                ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
                ("INNERGRID", (0, 0), (-1, -1), 0.35, BORDER),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]))
            story.extend([
                detail_table,
                Spacer(1, 6),
                Paragraph("<b>Observation</b>", styles["Body"]),
                Paragraph(_safe(finding.description), styles["Body"]),
                Spacer(1, 5),
            ])

            if finding.code_snippet:
                code = escape(str(finding.code_snippet)).replace("\r\n", "\n").replace("\r", "\n")
                code = code.replace("\n", "<br/>")
                code_table = Table(
                    [[Paragraph(code, styles["Code"])]],
                    colWidths=[6.5 * inch],
                )
                code_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, -1), NAVY),
                    ("BOX", (0, 0), (-1, -1), 0.6, NAVY),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 7),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ]))
                story.extend([
                    Paragraph("<b>Vulnerable code</b>", styles["Body"]),
                    Spacer(1, 3),
                    code_table,
                    Spacer(1, 6),
                ])

            recommendation = finding.recommendation
            if recommendation:
                story.extend([
                    Paragraph(
                        "<b>AI-assisted analysis</b>" if recommendation.ai_generated else "<b>Remediation guidance</b>",
                        styles["Body"],
                    ),
                ])
                if recommendation.ai_generated:
                    story.extend([
                        Paragraph(
                            f"<b>Explanation:</b> {_safe(recommendation.explanation)}",
                            styles["Body"],
                        ),
                        Spacer(1, 3),
                        Paragraph(
                            f"<b>Potential impact:</b> {_safe(recommendation.impact)}",
                            styles["Body"],
                        ),
                        Spacer(1, 3),
                    ])
                story.extend([
                    Paragraph(
                        f"<b>Recommended fix:</b> {_safe(recommendation.secure_recommendation)}",
                        styles["Body"],
                    ),
                    Spacer(1, 4),
                ])
                if recommendation.corrected_code:
                    corrected = escape(str(recommendation.corrected_code)).replace("\r\n", "\n").replace("\r", "\n")
                    corrected = corrected.replace("\n", "<br/>")
                    corrected_table = Table(
                        [[Paragraph(corrected, styles["Code"])]],
                        colWidths=[6.5 * inch],
                    )
                    corrected_table.setStyle(TableStyle([
                        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#17324D")),
                        ("LINEABOVE", (0, 0), (-1, 0), 2, CYAN),
                        ("LEFTPADDING", (0, 0), (-1, -1), 8),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                        ("TOPPADDING", (0, 0), (-1, -1), 7),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                    ]))
                    story.extend([
                        Paragraph("<b>Secure code example</b>", styles["Body"]),
                        Spacer(1, 3),
                        corrected_table,
                        Spacer(1, 4),
                    ])

            story.extend([Spacer(1, 12), Table(
                [[""]],
                colWidths=[6.5 * inch],
                rowHeights=[1],
                style=[("LINEBELOW", (0, 0), (-1, -1), 0.6, BORDER)],
            ), Spacer(1, 8)])

    story.extend([
        PageBreak(),
        _section_title("Methodology & Limitations", styles),
        Spacer(1, 10),
        Paragraph(
            "This report combines deduplicated findings from configured static-analysis engines"
            " (including Semgrep and Bandit where applicable) with optional AI-assisted interpretation."
            " Findings are mapped to severity, file location, rule identity, and remediation guidance.",
            styles["Body"],
        ),
        Spacer(1, 8),
        Paragraph(
            "<b>Risk score:</b> The estimated score is calculated by adding severity weights"
            " (Critical 25, High 15, Medium 8, Low 3, Informational 1) and capping the result at 100."
            " It is a prioritization indicator, not a CVSS score or formal certification.",
            styles["Body"],
        ),
        Spacer(1, 8),
        Paragraph(
            "<b>Limitations:</b> Scanner findings may be incomplete, context-dependent, or false positives."
            " AI-generated explanations and secure code examples require engineering review."
            " This report does not replace threat modeling, dynamic testing, manual code review,"
            " dependency analysis, or penetration testing.",
            styles["Body"],
        ),
        Spacer(1, 18),
        Table(
            [[
                Paragraph(
                    "<b>CONFIDENTIALITY NOTICE</b><br/>"
                    "This report contains security-sensitive information intended only for authorized"
                    " recipients. Distribute and store it according to the organization's security policy.",
                    styles["Body"],
                )
            ]],
            colWidths=[6.5 * inch],
            style=[
                ("BACKGROUND", (0, 0), (-1, -1), SURFACE),
                ("BOX", (0, 0), (-1, -1), 0.8, BORDER),
                ("LINEBEFORE", (0, 0), (0, 0), 4, CYAN),
                ("LEFTPADDING", (0, 0), (-1, -1), 12),
                ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                ("TOPPADDING", (0, 0), (-1, -1), 10),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
            ],
        ),
    ])

    document.build(
        story,
        onFirstPage=cover_page,
        onLaterPages=content_page,
    )
    return output.getvalue()
