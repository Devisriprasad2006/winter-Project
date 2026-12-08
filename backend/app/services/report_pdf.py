from collections import Counter
from html import escape
from io import BytesIO
from pathlib import Path
import re
import unicodedata
from typing import Any

import reportlab
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    CondPageBreak,
    Flowable,
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from backend.app.services.ai.rule_based_analysis import build_rule_based_analysis
from backend.app.services.ai.security_context import redact_source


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

SEVERITIES = (
    "critical",
    "high",
    "medium",
    "low",
    "informational",
    "unclassified",
)
SEVERITY_COLORS = {
    "critical": CRITICAL,
    "high": HIGH,
    "medium": MEDIUM,
    "low": LOW,
    "informational": INFORMATIONAL,
}
UNCLASSIFIED = "unclassified"
SEVERITY_COLORS[UNCLASSIFIED] = MUTED

_FONT_DIR = Path(reportlab.__file__).parent / "fonts"
if "SCAReport" not in pdfmetrics.getRegisteredFontNames():
    pdfmetrics.registerFont(TTFont("SCAReport", str(_FONT_DIR / "Vera.ttf")))
    pdfmetrics.registerFont(TTFont("SCAReport-Bold", str(_FONT_DIR / "VeraBd.ttf")))
    mono_path = Path("C:/Windows/Fonts/consola.ttf")
    if not mono_path.is_file():
        mono_path = _FONT_DIR / "Vera.ttf"
    pdfmetrics.registerFont(TTFont("SCAReport-Mono", str(mono_path)))


def _text(value: object | None, fallback: str = "Not provided") -> str:
    if value is None:
        return fallback
    cleaned = str(value).strip()
    return cleaned if cleaned else fallback


def _clean_unicode(value: object | None, fallback: str = "Not provided") -> str:
    text = unicodedata.normalize("NFC", _text(value, fallback))
    supported = pdfmetrics.getFont("SCAReport").face.charToGlyph
    return "".join(
        character
        if character in "\n\t" or (
            unicodedata.category(character) not in {"Cc", "Cf", "Cs"}
            and ord(character) in supported
        )
        else "?"
        for character in text
    )


def _safe(value: object | None, fallback: str = "Not provided") -> str:
    return escape(_clean_unicode(value, fallback))


def _severity(value: object) -> str:
    normalized = str(value or "informational").strip().lower()
    if normalized in {"info", "informational"}:
        return "informational"
    return normalized if normalized in SEVERITY_COLORS else UNCLASSIFIED


def _fit_font_size(value: str, max_width: float, preferred: float = 15) -> float:
    measured = pdfmetrics.stringWidth(value, "SCAReport-Bold", preferred)
    if measured <= max_width:
        return preferred
    return max(5.5, preferred * max_width / measured)


def _wrap_code_lines(lines: list[str], width: float, font_size: float) -> list[str]:
    wrapped: list[str] = []
    available_width = max(20, width - 18)
    for line in lines:
        remaining = line.expandtabs(4)
        if not remaining:
            wrapped.append("")
            continue
        current = ""
        current_width = 0.0
        for character in remaining:
            char_width = pdfmetrics.stringWidth(character, "SCAReport-Mono", font_size)
            if current and current_width + char_width > available_width:
                wrapped.append(current)
                current = character
                current_width = char_width
            else:
                current += character
                current_width += char_width
        wrapped.append(current)
    return wrapped


class CodeBlock(Flowable):
    def __init__(
        self,
        code: str,
        *,
        font_size: float = 7.1,
        continued: bool = False,
    ) -> None:
        super().__init__()
        redacted = redact_source(code, max_chars=max(len(code), 4000))
        self.source_lines = _clean_unicode(redacted).splitlines() or [""]
        self.font_size = font_size
        self.leading = font_size * 1.45
        self.continued = continued
        self.lines: list[str] = []
        self.padding = 8

    def wrap(self, avail_width: float, _avail_height: float) -> tuple[float, float]:
        self.width = avail_width
        self.lines = _wrap_code_lines(self.source_lines, avail_width, self.font_size)
        top_padding = self.padding + (10 if self.continued else 0)
        self.height = self.padding + top_padding + len(self.lines) * self.leading
        return self.width, self.height

    def split(self, avail_width: float, avail_height: float) -> list[Flowable]:
        self.wrap(avail_width, avail_height)
        top_padding = self.padding + (10 if self.continued else 0)
        line_capacity = int((avail_height - self.padding - top_padding) // self.leading)
        if line_capacity < 1 or len(self.lines) <= line_capacity:
            return []
        first = CodeBlock(
            "\n".join(self.lines[:line_capacity]),
            font_size=self.font_size,
            continued=self.continued,
        )
        remaining = CodeBlock(
            "\n".join(self.lines[line_capacity:]),
            font_size=self.font_size,
            continued=True,
        )
        return [first, remaining]

    def draw(self) -> None:
        canvas = self.canv
        canvas.setFillColor(NAVY)
        canvas.roundRect(0, 0, self.width, self.height, 4, fill=1, stroke=0)
        canvas.setFillColor(colors.HexColor("#DCE8FF"))
        canvas.setFont("SCAReport-Mono", self.font_size)
        top_padding = self.padding + (10 if self.continued else 0)
        y = self.height - top_padding - self.font_size
        for line in self.lines:
            canvas.drawString(self.padding, y, line)
            y -= self.leading
        if self.continued:
            canvas.setFillColor(CYAN)
            canvas.setFont("SCAReport-Bold", 6)
            canvas.drawRightString(self.width - self.padding, self.height - self.padding - 6, "CONTINUED")


class FindingMarker(Flowable):
    def __init__(self, finding_number: int | None):
        super().__init__()
        self.finding_number = finding_number

    def wrap(self, _avail_width: float, _avail_height: float) -> tuple[float, float]:
        return 0, 0

    def draw(self) -> None:
        return None


class FindingDocTemplate(SimpleDocTemplate):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._active_finding: int | None = None
        super().__init__(*args, **kwargs)

    def afterFlowable(self, flowable: Flowable) -> None:
        if isinstance(flowable, FindingMarker):
            self._active_finding = flowable.finding_number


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
        row_height = 19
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
    value_size = _fit_font_size(value, 1.28 * inch)
    table = Table(
        [
            [Paragraph(_safe(label), ParagraphStyle(
                "metricLabel",
                fontName="SCAReport-Bold",
                fontSize=6.7,
                textColor=MUTED,
                leading=8,
            ))],
            [Paragraph(_safe(value), ParagraphStyle(
                "metricValue",
                fontName="SCAReport-Bold",
                fontSize=value_size,
                textColor=NAVY,
                leading=value_size + 2,
            ))],
        ],
        colWidths=[1.55 * inch],
    )
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), WHITE),
        ("BOX", (0, 0), (-1, -1), 0.8, BORDER),
        ("LINEABOVE", (0, 0), (-1, 0), 3, accent),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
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
    document = FindingDocTemplate(
        output,
        pagesize=letter,
        rightMargin=0.58 * inch,
        leftMargin=0.58 * inch,
        topMargin=0.98 * inch,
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
            fontName="SCAReport",
            fontSize=8.5,
            leading=12,
            textColor=SLATE,
        ),
        "Small": ParagraphStyle(
            "Small",
            parent=base_styles["Normal"],
            fontName="SCAReport",
            fontSize=7.4,
            leading=10,
            textColor=MUTED,
        ),
        "TableHeader": ParagraphStyle(
            "TableHeader",
            fontName="SCAReport-Bold",
            fontSize=7.2,
            leading=9,
            textColor=WHITE,
        ),
        "Section": ParagraphStyle(
            "Section",
            fontName="SCAReport-Bold",
            fontSize=10,
            leading=12,
            textColor=WHITE,
        ),
        "SectionSide": ParagraphStyle(
            "SectionSide",
            fontName="SCAReport-Bold",
            fontSize=6,
            leading=8,
            textColor=WHITE,
        ),
        "Finding": ParagraphStyle(
            "Finding",
            parent=base_styles["Heading3"],
            fontName="SCAReport-Bold",
            fontSize=11,
            leading=14,
            textColor=NAVY,
            spaceAfter=4,
        ),
        "Code": ParagraphStyle(
            "Code",
            fontName="SCAReport-Mono",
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
    rank = {
        "critical": 0,
        "high": 1,
        "medium": 2,
        "low": 3,
        "informational": 4,
        "unclassified": 5,
    }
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
        canvas.rect(0, letter[1] - 70, letter[0], 70, fill=1, stroke=0)
        canvas.setFillColor(CYAN)
        canvas.rect(0, letter[1] - 74, 150, 4, fill=1, stroke=0)
        canvas.setFont("Helvetica-Bold", 9)
        canvas.setFillColor(WHITE)
        canvas.drawString(42, letter[1] - 38, "SECURE CODE ANALYZER")
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#BFD0EA"))
        canvas.drawRightString(letter[0] - 42, letter[1] - 38, "CONFIDENTIAL SECURITY ASSESSMENT")
        canvas.setFillColor(MUTED)
        canvas.setFont("Helvetica", 7)
        canvas.drawString(42, 25, "Confidential - authorized review only")
        canvas.drawRightString(letter[0] - 42, 25, f"Page {doc.page}")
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
        active_finding = getattr(doc, "_active_finding", None)
        if active_finding is not None:
            canvas.setFillColor(CYAN)
            canvas.setFont("Helvetica-Bold", 6)
            canvas.drawString(42, letter[1] - 31, f"FINDING {active_finding:02d} CONTINUED")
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
    scan_status = str(scan.status).replace("_", " ").title()
    ai_status = str(getattr(scan, "ai_status", "unavailable")).replace("_", " ").title()
    story: list[object] = [
        Spacer(1, 14),
        Paragraph("APPLICATION SECURITY", ParagraphStyle(
            "CoverEyebrow",
            fontName="SCAReport-Bold",
            fontSize=8,
            textColor=CYAN,
            leading=10,
        )),
        Spacer(1, 8),
        Paragraph("Security Assessment Report", ParagraphStyle(
            "CoverTitle",
            fontName="SCAReport-Bold",
            fontSize=28,
            textColor=NAVY,
            leading=32,
        )),
        Spacer(1, 10),
        Paragraph(_safe(scan.filename), ParagraphStyle(
            "CoverFile",
            fontName="SCAReport",
            fontSize=12,
            textColor=SLATE,
            leading=16,
        )),
        Spacer(1, 18),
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
        Spacer(1, 16),
        _section_title("Executive Summary", styles),
        Spacer(1, 10),
        Paragraph(
            f"This assessment analyzed <b>{_safe(scan.filename)}</b> using static-analysis engines"
            f" and, where enabled, AI-assisted review. The scan identified"
            f" <b>{len(findings)} finding{'s' if len(findings) != 1 else ''}</b>"
            f" and assigned an estimated risk score of <b>{int(scan.risk_score or 0)}/100</b>. "
            f"Scan status is <b>{_safe(scan_status)}</b>; AI analysis status is <b>{_safe(ai_status)}</b>. "
            "The score is derived from severity-weighted findings and is not an absolute security guarantee.",
            styles["Body"],
        ),
        Spacer(1, 14),
        Table(
            [[
                RiskGauge(int(scan.risk_score or 0), width=120, height=78),
                SeverityDistribution(counts, width=305, height=130),
            ]],
            colWidths=[2.0 * inch, 4.85 * inch],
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
        Spacer(1, 12),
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
        ("AI analysis status", ai_status),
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
    story.extend([
        CondPageBreak(1.55 * inch),
        _section_title("Severity Overview", styles),
        Spacer(1, 10),
    ])

    severity_rows = [
        [
            Paragraph("SEVERITY", styles["TableHeader"]),
            Paragraph("COUNT", styles["TableHeader"]),
            Paragraph("TREATMENT", styles["TableHeader"]),
        ]
    ]
    treatment = {
        "critical": "Immediate remediation",
        "high": "Remediate in current cycle",
        "medium": "Plan near-term remediation",
        "low": "Track and remediate",
        "informational": "Review and document",
        "unclassified": "Review severity mapping",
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
    if ordered_findings:
        story.extend([
            severity_table,
            Spacer(1, 12),
            _section_title("Finding Priority Summary", styles),
            Spacer(1, 7),
        ])
        priority_rows = [[
                Paragraph("PRIORITY", styles["TableHeader"]),
                Paragraph("FINDINGS", styles["TableHeader"]),
                Paragraph("RECOMMENDED RESPONSE", styles["TableHeader"]),
        ]]
        priority_actions = {
            "critical": "Start immediate containment and remediation",
            "high": "Prioritize in the current engineering cycle",
            "medium": "Schedule near-term risk reduction",
            "low": "Track and address through routine maintenance",
            "informational": "Review for applicability and document",
            "unclassified": "Confirm severity mapping before prioritization",
        }
        for severity in SEVERITIES:
            if counts[severity]:
                priority_rows.append([
                    Paragraph(
                        f'<font color="{SEVERITY_COLORS[severity].hexval()}"><b>{severity.upper()}</b></font>',
                        styles["Body"],
                    ),
                    Paragraph(str(counts[severity]), styles["Body"]),
                    Paragraph(priority_actions[severity], styles["Body"]),
                ])
        priority_table = Table(
            priority_rows,
            colWidths=[1.35 * inch, 0.8 * inch, 4.35 * inch],
            repeatRows=1,
        )
        priority_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
            ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.extend([
            priority_table,
            Spacer(1, 15),
            _section_title("Detailed Vulnerability Findings", styles),
            Spacer(1, 8),
        ])
    else:
        story.extend([
            severity_table,
            Spacer(1, 15),
            _section_title("Detailed Vulnerability Findings", styles),
            Spacer(1, 8),
            Paragraph(
                "No scanner findings were reported. A clean result does not guarantee that the application is secure.",
                styles["Body"],
            ),
        ])

    def labeled(label: str, value: str) -> list[object]:
        return [
            KeepTogether([
                Paragraph(f"<b>{_safe(label)}</b>", styles["Body"]),
                Paragraph(_safe(value), styles["Body"]),
            ]),
            Spacer(1, 5),
        ]

    best_practices_summary: set[str] = set()
    for index, finding in enumerate(ordered_findings, start=1):
        severity = _severity(finding.severity)
        severity_color = SEVERITY_COLORS[severity]
        recommendation = finding.recommendation
        raw_details = getattr(recommendation, "analysis_details", None) if recommendation else None
        analysis_description = str(finding.description)
        if recommendation and recommendation.explanation:
            analysis_description += f"\n{recommendation.explanation}"
        fallback = build_rule_based_analysis(
            {
                "rule_id": finding.rule_id,
                "vulnerability_type": finding.vulnerability_type,
                "severity": finding.severity,
                "file_name": finding.file_name,
                "line_number": finding.line_number,
                "description": analysis_description,
                "scanner_source": finding.scanner_source,
                "status": finding.status,
                "code_snippet": finding.code_snippet,
            },
            str(scan.programming_language),
        )
        fallback["explanation"] = str(finding.description)
        details = dict(fallback)
        if isinstance(raw_details, dict):
            details.update({
                key: value
                for key, value in raw_details.items()
                if value not in (None, "", [], {})
            })
        if recommendation and recommendation.ai_generated and not raw_details:
            stored_explanation = str(recommendation.explanation or "")
            summary, separator, root_cause = stored_explanation.partition("\n\nRoot cause:")
            if separator:
                details["root_cause"] = root_cause.strip() or fallback["root_cause"]
                details["explanation"] = summary.strip() or fallback["explanation"]
            else:
                details["explanation"] = stored_explanation or fallback["explanation"]
        rule_id = str(finding.rule_id or "")
        verified_cwe = fallback["cwe_id"]
        if verified_cwe is None and re.fullmatch(r"CWE-\d{1,5}", rule_id, re.IGNORECASE):
            verified_cwe = rule_id.upper()
        details["cwe_id"] = verified_cwe
        details["references"] = fallback["references"]
        details["secure_code_source"] = (
            str(raw_details.get("secure_code_source"))
            if isinstance(raw_details, dict) and raw_details.get("secure_code_source")
            else "AI-generated; review before use"
            if recommendation and recommendation.ai_generated and recommendation.corrected_code
            else fallback["secure_code_source"]
        )
        use_rule_based_remediation = bool(fallback["safe_remediation_override"])

        title_table = Table(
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
        title_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), SURFACE),
            ("LINEBEFORE", (0, 0), (0, 0), 4, severity_color),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ]))
        rule_value = _text(finding.rule_id)
        cwe_value = details.get("cwe_id") or "Not verified"
        detail_rows = [
            ("CWE / Rule ID", f"{cwe_value} / {rule_value}"),
            ("Affected file", str(finding.file_name)),
            ("Exact line", str(finding.line_number)),
            ("Scanner source", str(finding.scanner_source)),
            ("Finding status", str(finding.status).replace("_", " ").title()),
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
            CondPageBreak(1.0 * inch),
            FindingMarker(index),
            KeepTogether([title_table, Spacer(1, 5), detail_table]),
            Spacer(1, 6),
        ])
        story.extend(labeled("Vulnerability description", str(finding.description)))
        if details.get("explanation") and details["explanation"] != finding.description:
            story.extend(labeled(
                "AI-assisted explanation" if recommendation and recommendation.ai_generated else "Analysis",
                str(details["explanation"]),
            ))
        story.extend(labeled("Root cause analysis", str(details["root_cause"])))
        story.extend(labeled("Why this code is vulnerable", str(details["why_vulnerable"])))
        story.extend(labeled("Conditional attack scenario", str(details["attack_scenario"])))
        impact = (
            recommendation.impact
            if recommendation and recommendation.impact
            else details.get("impact")
        )
        story.extend(labeled("Potential security impact", str(impact)))
        story.extend(labeled("Exploitation conditions", str(details["exploitation_conditions"])))
        stored_recommendation = (
            recommendation.secure_recommendation
            if recommendation and recommendation.secure_recommendation
            else ""
        )
        if stored_recommendation.strip().lower() in {
            "review the surrounding data flow and apply framework-provided safe apis.",
            "use framework-provided parameterization or output encoding, and review the surrounding data flow.",
            "review this code path and apply secure coding controls.",
        }:
            stored_recommendation = ""
        if use_rule_based_remediation:
            stored_recommendation = str(fallback["recommendation"])
        story.extend(labeled(
            "Recommended remediation",
            stored_recommendation or str(details["recommendation"]),
        ))

        fix_steps = details.get("steps_to_fix")
        if isinstance(fix_steps, list) and fix_steps:
            story.extend([
                Paragraph("<b>Step-by-step fix</b>", styles["Body"]),
                Spacer(1, 3),
            ])
            for step_number, step in enumerate(fix_steps, start=1):
                story.append(Paragraph(
                    f"<b>{step_number}.</b> {_safe(step)}",
                    styles["Body"],
                ))
            story.append(Spacer(1, 5))

        if finding.code_snippet:
            story.extend([
                KeepTogether([
                    Paragraph("<b>Vulnerable code</b>", styles["Body"]),
                    Spacer(1, 3),
                    CodeBlock(str(finding.code_snippet)),
                ]),
                Spacer(1, 6),
            ])
        corrected_code = (
            fallback["secure_code"]
            if use_rule_based_remediation
            else recommendation.corrected_code
            if recommendation and recommendation.corrected_code
            else details.get("secure_code")
        )
        if use_rule_based_remediation:
            details["secure_code_source"] = fallback["secure_code_source"]
        story.extend([
            KeepTogether([
                Paragraph(
                    f"<b>Corrected secure code ({_safe(details['secure_code_source'])})</b>",
                    styles["Body"],
                ),
                Spacer(1, 3),
                CodeBlock(str(corrected_code)) if corrected_code else Paragraph(
                    "No context-validated replacement snippet is available. Follow the remediation steps "
                    "and verify the change against the complete application code before release.",
                    styles["Small"],
                ),
            ]),
        ])
        story.append(Spacer(1, 5))

        best_practices = details.get("security_best_practices")
        if isinstance(best_practices, list) and best_practices:
            best_practices_summary.update(str(practice) for practice in best_practices if practice)
            story.append(Paragraph("<b>Security best practices</b>", styles["Body"]))
            for practice in best_practices:
                story.append(Paragraph(f"• {_safe(practice)}", styles["Body"]))
            story.append(Spacer(1, 5))

        references = details.get("references")
        if isinstance(references, list) and references:
            story.append(Paragraph("<b>References</b>", styles["Body"]))
            for reference in references:
                story.append(Paragraph(_safe(reference), styles["Small"]))
            story.append(Spacer(1, 5))
        story.extend([
            Paragraph(_safe(details["confidence_note"]), styles["Small"]),
            Spacer(1, 14),
            Table(
                [[""]],
                colWidths=[6.5 * inch],
                rowHeights=[1],
                style=[("LINEBELOW", (0, 0), (-1, -1), 0.6, BORDER)],
            ),
            Spacer(1, 9),
        ])
        story.append(FindingMarker(None))

    if ordered_findings:
        roadmap_actions = {
            "critical": "Immediate triage; contain exposure and begin a tracked fix.",
            "high": "Prioritize remediation in the current engineering cycle.",
            "medium": "Schedule near-term remediation and validate affected flows.",
            "low": "Address through planned maintenance and regression coverage.",
            "informational": "Review applicability and document the disposition.",
            "unclassified": "Confirm the severity mapping before assigning a remediation deadline.",
        }
        roadmap_rows = [[
            Paragraph("REMEDIATION WINDOW", styles["TableHeader"]),
            Paragraph("FINDINGS", styles["TableHeader"]),
            Paragraph("ACTION", styles["TableHeader"]),
        ]]
        for severity in SEVERITIES:
            if counts[severity]:
                roadmap_rows.append([
                    Paragraph(
                        f'<font color="{SEVERITY_COLORS[severity].hexval()}"><b>{severity.title()}</b></font>',
                        styles["Body"],
                    ),
                    Paragraph(str(counts[severity]), styles["Body"]),
                    Paragraph(roadmap_actions[severity], styles["Body"]),
                ])
        roadmap = Table(
            roadmap_rows,
            colWidths=[1.55 * inch, 0.8 * inch, 4.15 * inch],
            repeatRows=1,
        )
        roadmap.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.extend([
            CondPageBreak(1.0 * inch),
            _section_title("Remediation Roadmap", styles),
            Spacer(1, 8),
            roadmap,
        ])
        if best_practices_summary:
            story.extend([
                Spacer(1, 15),
                _section_title("Security Best Practices", styles),
                Spacer(1, 8),
            ])
            for practice in sorted(best_practices_summary):
                story.append(Paragraph(f"• {_safe(practice)}", styles["Body"]))
                story.append(Spacer(1, 3))

    story.extend([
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
