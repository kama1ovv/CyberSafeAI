"""Shared rendering of the transparent interface mark for Qt and inline email."""
from functools import lru_cache
from pathlib import Path

from PySide6.QtCore import QByteArray, QBuffer, QIODevice, Qt
from PySide6.QtGui import QImage, QPainter
from PySide6.QtSvg import QSvgRenderer


def brand_image(dark, size):
    # QImage also works in a mail worker without a QApplication or display.
    svg = (Path(__file__).parent / "templates" / "brand_mark.svg").read_bytes()
    renderer = QSvgRenderer(QByteArray(svg.replace(b"currentColor", b"#fff" if dark else b"#000")))
    if not renderer.isValid():
        raise ValueError("Некорректный SVG логотипа.")
    image = QImage(size, size, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)
    with QPainter(image) as painter:
        renderer.render(painter)
    return image


@lru_cache(maxsize=2)
def email_logo(dark):
    buffer = QBuffer()
    if not buffer.open(QIODevice.OpenModeFlag.WriteOnly) or not brand_image(dark, 120).save(buffer, "PNG"):
        raise OSError("Ошибка подготовки логотипа.")
    return bytes(buffer.data())
