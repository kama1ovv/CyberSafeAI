"""Local downloads. Large dependencies are loaded only for the selected format."""
from io import BytesIO
import os
from pathlib import Path
from threading import Lock

_font_lock = Lock()


def pdf(text, title):
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.pdfgen.canvas import Canvas
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.utils import simpleSplit
    from flask import abort

    font = "CyberSafeText"
    with _font_lock:
        if font not in pdfmetrics.getRegisteredFontNames():
            paths = (Path(os.getenv("WINDIR", "C:/Windows")) / "Fonts/arial.ttf",
                     Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
                     Path("/System/Library/Fonts/Supplemental/Arial.ttf"))
            path = next((p for p in paths if p.is_file()), None)
            if path is None:
                abort(400, description="Для PDF нужен шрифт Arial или DejaVu Sans. Доступны также HTML и Excel.")
            pdfmetrics.registerFont(TTFont(font, str(path)))
    buffer = BytesIO()
    doc = Canvas(buffer, pagesize=A4)
    doc.setTitle(title)
    width, height = A4

    def page():
        doc.setFillColorRGB(.10, .10, .12)
        doc.roundRect(40, height-97, width-80, 58, 14, fill=1, stroke=0)
        doc.setFillColorRGB(1, 1, 1)
        doc.setFont(font, 16)
        doc.drawString(58, height-74, "CyberSafe AI   /   " + title)
        doc.setFillColorRGB(.15, .15, .17)
        doc.setFont(font, 10)
        doc.drawRightString(width-45, 30, str(doc.getPageNumber()))
        doc.setFont(font, 11)
        return height-126

    y = page()
    for line in text.splitlines()[1:]:
        for part in simpleSplit(line, font, 11, width-100) or [""]:
            if y < 55:
                doc.showPage()
                y = page()
            doc.drawString(50, y, part)
            y -= 18 if part else 10
    doc.save()
    return buffer.getvalue()


def spreadsheet(text, series, monthly):
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter
    from openpyxl.chart import LineChart, Reference
    book = Workbook()
    info = book.active
    info.title = "Результат"
    for line in text.splitlines():
        key, sep, value = line.partition(" — ")
        if series and "Дата UTC" in line:
            info.append(["Статистика", "Лист «Динамика»"])
            continue
        if series and " · " in line and line[:4].isdigit():
            continue
        info.append([key, int(value) if value.isdecimal() and len(value)<12 else value])
    if series:
        sheet = book.create_sheet("Динамика")
        sheet.append(["Месяц UTC" if monthly else "Дата UTC", "Проверок", "С риском"])
        for day, _, count, flagged in series:
            sheet.append([day, count, flagged])
            sheet.cell(sheet.max_row,1).number_format = "mm.yyyy" if monthly else "dd.mm.yyyy"
        chart = LineChart()
        chart.title = "Динамика проверок"
        chart.add_data(Reference(sheet, min_col=2, max_col=3, min_row=1, max_row=sheet.max_row), titles_from_data=True)
        chart.set_categories(Reference(sheet, min_col=1, min_row=2, max_row=sheet.max_row))
        sheet.add_chart(chart, "E2")
    for ws in book:
        ws.freeze_panes = "A2"
        for i in range(1, ws.max_column+1):
            ws.column_dimensions[get_column_letter(i)].width = 66 if ws==info else 18
        for row in ws:
            for cell in row:
                if isinstance(cell.value, str):
                    cell.data_type = "s"
                cell.alignment = Alignment(wrap_text=True, vertical="center")
                if cell.row == 1:
                    cell.font = Font(color="FFFFFF", bold=True)
                    cell.fill = PatternFill("solid", fgColor="18181B")
    stream = BytesIO()
    book.save(stream)
    return stream.getvalue()
