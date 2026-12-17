"""Responsive desktop startup while the database and Flask app are prepared."""
from queue import Empty, Queue
from threading import Thread

from PySide6.QtCore import Qt, QTimer, QEventLoop
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import QApplication, QLabel, QProgressBar, QPushButton, QVBoxLayout, QWidget

from .branding import brand_image


def startup_mark(dark, scale):
    mark = QPixmap.fromImage(brand_image(dark, round(48 * scale)))
    mark.setDevicePixelRatio(scale)
    return mark


class LoadingWindow(QWidget):
    tips = (
        "Сомневаетесь в ссылке? Сравните до десяти адресов без перехода на сайты.",
        "Включите приватную проверку, если результат не нужно сохранять в истории.",
        "В разделе обучения можно повторить только те вопросы, где вы ошиблись.",
        "В аналитике можно сохранить динамику проверок в Excel.",
    )

    def __init__(self, theme="system"):
        super().__init__(None, Qt.WindowType.FramelessWindowHint)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setWindowTitle("CyberSafe AI")
        self.setFixedSize(464, 340)
        dark = theme == "dark" or (
            theme == "system" and QApplication.styleHints().colorScheme() == Qt.ColorScheme.Dark
        )
        ink, paper, shade = ("#f4f4f5","#1f1f23","#38383f") if dark else ("#18181b","#ffffff","#ededf0")
        self.setStyleSheet(f"""
            QWidget#card {{background:{paper};border-radius:24px;border:1px solid {shade}}}
            QLabel, QPushButton {{color:{ink};font:14px 'Segoe UI';background:transparent}}
            QLabel#title {{font:600 28px 'Segoe UI'}}
            QPushButton {{background:{shade};border-radius:16px;padding:7px 16px}}
            QPushButton:hover {{background:{ink};color:{paper}}}
            QProgressBar {{background:{shade};border:0;border-radius:3px;max-height:6px}}
            QProgressBar::chunk {{background:{ink};border-radius:3px}}
        """)
        card = QWidget(self)
        card.setObjectName("card")
        card.setGeometry(self.rect())
        layout = QVBoxLayout(card)
        layout.setContentsMargins(32,26,32,26)
        mark = QLabel()
        mark.setObjectName("startupMark")
        mark.setPixmap(startup_mark(dark, self.devicePixelRatioF()))
        layout.addWidget(mark)
        title = QLabel("CyberSafe AI")
        title.setObjectName("title")
        layout.addWidget(title)
        self.status = QLabel("Подключаем базу данных…")
        layout.addWidget(self.status)
        self.bar = QProgressBar()
        self.bar.setRange(0,0)
        self.bar.setTextVisible(False)
        layout.addWidget(self.bar)
        layout.addSpacing(12)
        self.index = 0
        self.hint = QLabel(self.tips[0])
        self.hint.setWordWrap(True)
        self.hint.setMinimumHeight(48)
        layout.addWidget(self.hint)
        button = QPushButton("Другой совет  →")
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        button.clicked.connect(self.tip)
        layout.addWidget(button,0,Qt.AlignmentFlag.AlignLeft)
        self.move(QApplication.primaryScreen().availableGeometry().center()-self.rect().center())

    def tip(self):
        self.index = (self.index + 1) % len(self.tips)
        self.hint.setText(self.tips[self.index])

    def mousePressEvent(self, event):
        if event.button()==Qt.MouseButton.LeftButton:
            self.windowHandle().startSystemMove()

    def prepare(self, factory):
        loop = QEventLoop()
        results = Queue()
        self.destroyed.connect(loop.quit)
        QApplication.instance().lastWindowClosed.connect(loop.quit)
        def work():
            try:
                results.put(factory())
            except Exception as exc:
                results.put(exc)

        def poll():
            try:
                self.result = results.get_nowait()
            except Empty:
                return
            timer.stop()
            loop.quit()

        self.result = None
        timer = QTimer(self)
        timer.timeout.connect(poll)
        timer.start(20)
        self.show()
        Thread(target=work, name="cybersafe-init", daemon=True).start()
        loop.exec()
        timer.stop()
        if isinstance(self.result, Exception):
            raise self.result
        return self.result
