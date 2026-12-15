"""Renderização local de laudos, sem buscar recursos externos."""
from html import escape
import os
from pathlib import Path
from itertools import groupby
from io import BytesIO

from markdown_it import MarkdownIt


def render_html(source):
    parser = MarkdownIt("commonmark", {"html": False}).enable("table").disable(["image", "link", "autolink"])
    return """<!doctype html>
<html lang="pt-BR"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Laudo de auditoria</title>
<style>
body{max-width:900px;margin:auto;padding:4vw;font:16px/1.6 system-ui;color:#19334b;overflow-wrap:anywhere}
h1,h2,h3,h4{line-height:1.25;break-after:avoid}
h2{border-top:3px solid #098276;padding-top:1em}
h3,blockquote{color:#08665e}blockquote{margin:0}
pre,code,blockquote{background:#edf5f6;padding:.25em}pre,blockquote{padding:1em;white-space:pre-wrap;word-break:break-word}
hr{display:none}table{border-collapse:collapse;width:100%;font-size:90%}
td,th,p,li{white-space:pre-wrap}
td,th{padding:.45em;text-align:left;border-bottom:1px solid #cbd9df}
th{background:#16364c;color:white}tr:nth-child(even){background:#f4f8fa}
@media print{body{padding:0;font-size:10pt}th{color:black}}
</style><main>""" + parser.render(source) + "</main></html>"


def render_pdf(source):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Table, TableStyle, Spacer, PageBreak

    for name, filename in (("Body", "Vera.ttf"), ("Head", "VeraBd.ttf")):
        pdfmetrics.registerFont(TTFont(name, filename))
    fallback = None

    def font_for(char, primary):
        nonlocal fallback
        if char.isspace() or pdfmetrics.getFont(primary).face.charToGlyph.get(ord(char)):
            return primary
        if fallback is None:
            path = Path(os.environ.get("AUDIT_PDF_FONT", "/System/Library/Fonts/STHeiti Light.ttc"))
            if path.is_file():
                try:
                    fallback = TTFont("AuditFallback", str(path))
                except Exception as exc:
                    raise ValueError("Fonte PDF inválida. Informe uma fonte TrueType em AUDIT_PDF_FONT.") from exc
                pdfmetrics.registerFont(fallback)
        if fallback and fallback.face.charToGlyph.get(ord(char)):
            return fallback.fontName
        raise ValueError(f"Sem glifo para U+{ord(char):04X}. Configure AUDIT_PDF_FONT com uma fonte compatível.")

    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=46, rightMargin=46,
                            topMargin=54, bottomMargin=52, title="Laudo de auditoria")
    navy, teal = "#16364c", "#08665e"

    def paragraph(text, size=9, bold=False, color=navy, **options):
        style = ParagraphStyle("text", fontName="Head" if bold else "Body", fontSize=size,
                               leading=size*1.4, textColor=colors.HexColor(color), **options)
        chunks = []
        for name, chars in groupby(text, lambda ch: font_for(ch, style.fontName)):
            value = escape("".join(chars)).replace("\n", "<br/>")
            chunks.append(value if name == style.fontName else f'<font name="{name}">{value}</font>')
        return Paragraph("".join(chunks), style)

    def page(canvas, doc):
        canvas.setFillColor(colors.HexColor(teal))
        canvas.setFont("Head", 8)
        canvas.drawString(46, A4[1]-35, "AUDITORIA DE SEGURANÇA    /    CONFIDENCIAL")
        canvas.drawRightString(A4[0]-46, 28, f"Página {doc.page}")

    story = []
    heading = 0
    rows = None
    bullet = False
    for token in MarkdownIt("commonmark", {"html": False}).enable("table").disable(
            ["image", "link", "autolink"]).parse(source):
        if token.type == "heading_open":
            heading = int(token.tag[1])
        elif token.type == "table_open":
            rows = []
        elif token.type == "tr_open":
            rows.append([])
        elif token.type == "table_close":
            table = Table(rows, repeatRows=1, colWidths=[(doc.width-12)/len(rows[0])]*len(rows[0]),
                          splitInRow=1)
            table.setStyle(TableStyle([
                ("BACKGROUND", (0,0), (-1,0), colors.HexColor(navy)),
                ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.HexColor("#edf5f6"), colors.white]),
                ("VALIGN", (0,0), (-1,-1), "TOP"),
            ]))
            story.extend([table, Spacer(1, 8)])
            rows = None
        elif token.type == "list_item_open":
            bullet = True
        elif token.type in ("fence", "code_block"):
            story.append(paragraph(token.content.rstrip(), 8, backColor=colors.HexColor("#edf5f6")))
        elif token.type == "inline":
            text = "".join("\n" if t.type.endswith("break") else t.content for t in token.children)
            if rows is not None:
                rows[-1].append(paragraph(text, 8, len(rows)==1, "#ffffff" if len(rows)==1 else navy))
            elif heading:
                if text == "Detalhamento Técnico dos Achados":
                    story.append(PageBreak())
                story.append(paragraph(text, [0,18,14,11,10,9,9][heading], True, teal if heading>1 else navy,
                                       spaceBefore=10, spaceAfter=5, keepWithNext=True))
                heading = 0
            else:
                story.append(paragraph(("•  " if bullet else "") + text, spaceAfter=4))
                bullet = False
    doc.build(story, onFirstPage=page, onLaterPages=page)
    return buffer.getvalue()
