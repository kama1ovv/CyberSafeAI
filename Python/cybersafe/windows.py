"""Per-Windows-user connection choice. The distributed files contain no service keys."""
import hashlib
import hmac
import os
import re
import ssl
from pathlib import Path
from tempfile import TemporaryDirectory

from dotenv import load_dotenv
from PySide6.QtWidgets import (QDialog, QHBoxLayout, QLabel, QLineEdit,
                               QPushButton, QVBoxLayout)

from .desktop import server_url


def parse_connection(value):
    """An invite contains an origin, a capability and, on LAN, a certificate fingerprint."""
    from PySide6.QtNetwork import QSslCertificate
    from .sharing import private_address
    address, separator, fragment = value.partition("#")
    url = server_url(address)
    if not separator:
        return url, None, None
    token, _, pin = fragment.partition(".")
    if not re.fullmatch("[0-9a-f]{48}", token):
        raise ValueError("Скопируйте приглашение целиком.")
    if not pin:
        if not re.fullmatch(r"[a-z0-9-]+\.trycloudflare\.com", url.host()) or url.port(443) != 443:
            raise ValueError("Проверьте адрес приглашения.")
        return url, token, None
    if not private_address(url.host()) or not re.fullmatch("[0-9a-f]{64}", pin):
        raise ValueError("Неверное приглашение локальной сети.")
    pem = ssl.get_server_certificate((url.host(), url.port(443)), timeout=5)
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    if not hmac.compare_digest(pin, fingerprint):
        raise ValueError("Сертификат не совпал. Получите новое приглашение.")
    return url, token, QSslCertificate(pem.encode("ascii"))


def configure(application, *, choose=False, demo=False, personal=False):
    directory = Path(os.environ["LOCALAPPDATA"]) / "CyberSafeAI"
    directory.mkdir(exist_ok=True, parents=True)
    saved = directory / "server.txt"
    default = Path(__file__).resolve().parent.parent / "server.txt"
    owner = directory / "owner.txt"
    address = os.getenv("CYBERSAFE_SERVER_URL", "").strip()
    if personal:
        return "personal"
    if demo:
        return TemporaryDirectory(prefix="CyberSafeAI-demo-")
    if not address and owner.is_file() and not choose:
        # Only the owner's Windows profile contains this pointer to the development directory.
        source = Path(owner.read_text(encoding="utf-8").strip())
        if (source / ".env").is_file() and (source / "app.py").is_file():
            load_dotenv(source / ".env")
            os.environ.setdefault("CYBERSAFE_INSTANCE_DIR", str(source / "instance"))
            return True
    for path in (saved, default):
        if not address and path.is_file():
            address = path.read_text(encoding="utf-8").strip()
    if address and not choose:
        try:
            os.environ["CYBERSAFE_SERVER_URL"] = server_url(address).toString()
            return True
        except ValueError:
            address = ""

    dialog = QDialog()
    dialog.setWindowTitle("CyberSafe AI")
    dialog.setMinimumWidth(460)
    layout = QVBoxLayout(dialog)
    layout.setContentsMargins(28, 25, 28, 25)
    layout.setSpacing(15)
    layout.addWidget(QLabel("<h2>CyberSafe AI</h2>"))
    personal_button = QPushButton("На этом устройстве")
    personal_button.setMinimumHeight(42)
    personal_button.clicked.connect(lambda: dialog.done(3))
    layout.addWidget(personal_button)
    hint = QLabel("Вход или регистрация по коду из письма. Профиль и история останутся на этом ПК.")
    hint.setWordWrap(True)
    layout.addWidget(hint)
    layout.addWidget(QLabel("<b>Общая база</b>"))
    label = QLabel("Вставьте приглашение из раздела «Администрирование → Подключения» на основном ПК. "
                   "Не вводите адрес базы данных или пароль.")
    label.setWordWrap(True)
    layout.addWidget(label)
    field = QLineEdit(address)
    field.setPlaceholderText("Вставьте приглашение или постоянный HTTPS-адрес")
    field.setMinimumHeight(38)
    layout.addWidget(field)
    message = QLabel("В деморежиме доступны учебные профили. Изменения сохраняются до закрытия окна.")
    message.setWordWrap(True)
    layout.addWidget(message)
    row = QHBoxLayout()
    sample, connect = QPushButton("Деморежим"), QPushButton("Подключиться")
    for button in (sample, connect):
        button.setMinimumHeight(38)
        row.addWidget(button)
    layout.addLayout(row)
    personal_button.setDefault(True)
    personal_button.setFocus()
    field.textChanged.connect(lambda text: (connect if text.strip() else personal_button).setDefault(True))

    connection = None
    def save():
        nonlocal connection
        try:
            url, invitation, certificate = parse_connection(field.text().strip())
        except ValueError as error:
            message.setText(str(error))
            return
        except OSError:
            message.setText("Сервер недоступен. Проверьте сеть и запросите новое приглашение.")
            return
        if invitation:
            connection = (invitation, certificate)
        else:
            saved.write_text(url.toString(), encoding="utf-8")
        os.environ["CYBERSAFE_SERVER_URL"] = url.toString()
        dialog.accept()

    connect.clicked.connect(save)
    sample.clicked.connect(lambda: dialog.done(2))
    result = dialog.exec()
    if result == 3:
        return "personal"
    if result == 2:
        return TemporaryDirectory(prefix="CyberSafeAI-demo-")
    return (connection or True) if result == QDialog.DialogCode.Accepted else False
