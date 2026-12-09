"""Generate a PDF from a stored investigation; no network or disk writes."""
from io import BytesIO
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle


def safe_text(value):
    # Built-in PDF fonts cover Latin-1. Preserve unsupported characters as
    # visible Unicode escapes rather than silently dropping information.
    text = str(value if value is not None else '')
    text = ''.join(ch if ch in '\n\t' or ord(ch) >= 32 else '\\x%02x' % ord(ch) for ch in text)
    text = text.encode('latin-1', errors='backslashreplace').decode('latin-1')
    text = escape(text).replace('\n', '<br/>').replace('\t', '    ')
    return text or 'Not available'


def generate_report(record):
    output = BytesIO()
    doc = SimpleDocTemplate(output, pagesize=A4, rightMargin=42, leftMargin=42,
                            topMargin=48, bottomMargin=48,
                            title=f"PHISHIELD Investigation {record['id']}", author='PHISHIELD')
    styles = getSampleStyleSheet()
    body = ParagraphStyle('Evidence', parent=styles['BodyText'], fontSize=10, leading=15,
                          spaceAfter=5, splitLongWords=True)
    small = ParagraphStyle('Small', parent=body, fontSize=9, leading=13, textColor=colors.HexColor('#525252'))
    title = ParagraphStyle('ReportTitle', parent=styles['Title'], alignment=0, fontSize=24,
                           leading=30, textColor=colors.HexColor('#171717'))
    heading = ParagraphStyle('SectionTitle', parent=styles['Heading2'], fontSize=13,
                             leading=18, spaceBefore=13, spaceAfter=7)
    def p(value, style=body):
        return Paragraph(safe_text(value), style)
    def field(label, value):
        return [Paragraph('<b>' + escape(label) + '</b>', small), p(value)]
    story = [p('PHISHIELD', title), p(f"EMAIL INVESTIGATION REPORT  /  #{record['id']}", small),
             Spacer(1, 12), p(f"{record['risk_score']}/100  |  {record['risk_level']} risk", heading),
             p('Rule-based assessment; this score is not a probability of phishing.', small)]
    fields = [field('Sender', record.get('sender')), field('Subject', record.get('subject')),
              field('Created (database time)', record.get('created_at')), field('Review status', record.get('status'))]
    table = Table(fields, colWidths=[125, doc.width-125], splitInRow=1, hAlign='LEFT')
    table.setStyle(TableStyle([('VALIGN',(0,0),(-1,-1),'TOP'), ('BACKGROUND',(0,0),(-1,-1),colors.HexColor('#f5f5f5')),
                               ('BOTTOMPADDING',(0,0),(-1,-1),8), ('TOPPADDING',(0,0),(-1,-1),8)]))
    story += [table, p('Supporting evidence and check coverage', heading)]
    findings = record.get('findings', [])
    if not findings:
        story.append(p('No findings were recorded.'))
    for n, finding in enumerate(findings, 1):
        story.append(p(f"{n}. {finding['category']} | +{finding['weight']} points" if finding['weight'] else
                       f"{n}. {finding['category']} | Informational (0 points)", heading))
        story.append(p(finding['reason']))
    story += [p('Investigation notes', heading), p(record.get('notes') or 'No notes recorded.'),
              p('Interpretation and privacy', heading),
              p('A low score does not establish safety. Authentication results are reported indicators, not independent verification. Review status does not establish whether an email is safe. This report contains saved evidence, not the complete original email. Treat it as sensitive; do not open suspicious links.', small),
              p('Characters outside the built-in font range are represented as Unicode escape sequences. Individual weights may sum above the capped score of 100.', small)]
    def footer(canvas, document):
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor('#d4d4d4'))
        canvas.line(42, 36, A4[0]-42, 36)
        canvas.setFont('Helvetica', 8)
        canvas.setFillColor(colors.HexColor('#525252'))
        canvas.drawString(42, 23, 'PHISHIELD  /  Investigation report')
        canvas.drawRightString(A4[0]-42, 23, f'Page {document.page}')
        canvas.restoreState()
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    output.seek(0)
    return output
