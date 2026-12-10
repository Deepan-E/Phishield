"""Generate a print-friendly investigation report in memory."""
from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape

import reportlab
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from services.feedback_service import VERDICTS, outcome

INK = colors.HexColor('#161b22')
SECONDARY = colors.HexColor('#445062')
LINE = colors.HexColor('#d9dfe7')
SURFACE = colors.HexColor('#f2f5f8')
RISK_COLORS = {
    'Low': colors.HexColor('#086143'),
    'Medium': colors.HexColor('#8c5200'),
    'High': colors.HexColor('#a42735'),
}
MARGIN = 44
FONT_DIR = Path(reportlab.__file__).with_name('fonts')
REGULAR, BOLD = 'ReportSans', 'ReportSans-Bold'
pdfmetrics.registerFont(TTFont(REGULAR, str(FONT_DIR / 'Vera.ttf')))
pdfmetrics.registerFont(TTFont(BOLD, str(FONT_DIR / 'VeraBd.ttf')))
pdfmetrics.registerFontFamily(REGULAR, normal=REGULAR, bold=BOLD)

BODY = ParagraphStyle('Body', fontName=REGULAR, fontSize=10, leading=14,
                      spaceAfter=6, textColor=INK, splitLongWords=True)
SMALL = ParagraphStyle('Small', parent=BODY, fontSize=9, leading=12, textColor=SECONDARY)
LABEL = ParagraphStyle('Label', parent=SMALL, fontName=BOLD, spaceAfter=0)
TITLE = ParagraphStyle('Title', parent=BODY, fontName=BOLD, fontSize=27, leading=32)
HEADING = ParagraphStyle('Heading', parent=BODY, fontName=BOLD, fontSize=14,
                         leading=18, spaceBefore=15, keepWithNext=True)
WHITE = ParagraphStyle('TableHeader', parent=LABEL, textColor=colors.white)


def safe_text(value):
    # The embedded face does not represent all email scripts. Escape those
    # code points visibly, and keep email-derived text out of PDF markup.
    text = str(value if value is not None else '')
    text = text.replace('\r\n', '\n').replace('\r', '\n')
    text = ''.join(char if char in '\n\t' or char.isprintable() else ascii(char)[1:-1]
                   for char in text)
    text = text.encode('latin-1', errors='backslashreplace').decode('latin-1')
    return escape(text).replace('\n', '<br/>').replace('\t', '    ') or 'Not available'


def paragraph(value, style=BODY):
    return Paragraph(safe_text(value), style)


def evidence_table(title, findings, width):
    rows = [[paragraph(title, HEADING), ''],
            [paragraph('Category / points', WHITE), paragraph('Recorded evidence', WHITE)]]
    for finding in findings:
        points = f"+{finding['weight']}" if finding['weight'] else '0'
        rows.append([paragraph(f"{finding['category']}\n{points}", LABEL), paragraph(finding['reason'])])
    table = Table(rows, colWidths=[112, width - 112], repeatRows=2, splitInRow=1, spaceBefore=10, hAlign='LEFT')
    table.setStyle(TableStyle([
        ('SPAN', (0, 0), (-1, 0)),
        ('LEFTPADDING', (0, 0), (-1, 0), 0),
        ('BACKGROUND', (0, 1), (-1, 1), INK),
        ('ROWBACKGROUNDS', (0, 2), (-1, -1), [SURFACE, colors.white]),
        ('LINEBELOW', (0, 2), (-1, -1), 0.5, LINE),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('LEFTPADDING', (0, 1), (-1, -1), 10),
        ('RIGHTPADDING', (0, 0), (-1, -1), 10),
        ('TOPPADDING', (0, 0), (-1, -1), 5),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
    ]))
    return table


def generate_report(record):
    output = BytesIO()
    reference = f"Investigation #{record['id']}"
    doc = SimpleDocTemplate(output, pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN,
                            topMargin=65, bottomMargin=53, title=f'PHISHIELD {reference}',
                            author='PHISHIELD')
    # Flowables are inset by the default frame's padding on either side.
    width = doc.width - 12
    color = RISK_COLORS.get(record['risk_level'], INK)
    score_style = ParagraphStyle('Score', parent=TITLE, fontSize=23, leading=28, textColor=color)
    findings = record.get('findings', [])
    scored = sorted((row for row in findings if row['weight'] > 0),
                    key=lambda row: -row['weight'])
    checks = [row for row in findings if row['weight'] <= 0]
    score = Table([[paragraph(f"{record['risk_score']} / 100", score_style),
                    paragraph(f"{record['risk_level']} risk\n{len(scored)} scored findings", LABEL)]],
                  colWidths=[width * 0.45, width * 0.55], hAlign='LEFT')
    score.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), SURFACE),
        ('LINEBEFORE', (0, 0), (0, 0), 3, color),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('LEFTPADDING', (0, 0), (-1, -1), 14),
        ('TOPPADDING', (0, 0), (-1, -1), 10),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 10),
    ]))

    story = [paragraph('Email investigation report', TITLE), paragraph(reference, LABEL),
             Spacer(1, 12), score, Spacer(1, 5),
             paragraph('Rule-based score. A low score does not establish safety.', SMALL),
             paragraph('Message details', HEADING)]
    for label, key in [('Subject', 'subject'), ('Sender', 'sender'),
                       ('Created (database time)', 'created_at'), ('Review status', 'status')]:
        story.append(Paragraph(f'<b>{label}</b> &nbsp; {safe_text(record.get(key))}', BODY))

    if scored:
        story.append(evidence_table('Scored findings', scored, width))
    else:
        story.extend([paragraph('Scored findings', HEADING), paragraph('No scored findings were recorded.')])
    story.extend([paragraph('Investigation notes', HEADING),
                  paragraph(record.get('notes') or 'No notes recorded.')])
    if record.get('verdicts'):
        verdict = record['verdicts'][0]
        story.extend([paragraph('Latest investigator verdict', HEADING),
                      paragraph(f"{VERDICTS[verdict['verdict']]} | "
                                f"{outcome(verdict['verdict'], record['risk_score'])}"),
                      paragraph(verdict.get('created_at'), SMALL)])
        if verdict.get('reasoning'):
            story.append(paragraph(verdict['reasoning']))
    story.extend([paragraph('Scope and handling', HEADING),
                  paragraph('This report contains saved evidence and review information. '
                            'Reported authentication is unverified. Weights can exceed the capped score '
                            'when added together. Handle this report as sensitive and avoid opening suspicious links.', SMALL),
                  paragraph('Unsupported characters appear as Unicode escapes.', SMALL)])
    if checks:
        story.append(evidence_table('Informational checks', checks, width))

    def draw_page(canvas, document):
        page_width, page_height = A4
        left, right = MARGIN + 6, page_width - MARGIN - 6
        canvas.saveState()
        canvas.setFillColor(INK)
        canvas.rect(0, page_height - 44, page_width, 44, fill=1, stroke=0)
        canvas.setFillColor(colors.white)
        canvas.setFont(BOLD, 12)
        canvas.drawString(left, page_height - 28, 'PHISHIELD')
        canvas.setFont(REGULAR, 9)
        canvas.drawRightString(right, page_height - 28, reference)
        canvas.setStrokeColor(LINE)
        canvas.line(left, 38, right, 38)
        canvas.setFillColor(SECONDARY)
        canvas.drawString(left, 24, 'PHISHIELD  /  Sensitive investigation material')
        canvas.drawRightString(right, 24, f'Page {document.page}')
        canvas.restoreState()

    doc.build(story, onFirstPage=draw_page, onLaterPages=draw_page)
    output.seek(0)
    return output
