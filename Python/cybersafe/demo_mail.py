"""Use the public OTP service only for isolated, on-device profiles."""
import secrets
from pathlib import Path

import httpx
from flask import current_app

# The public origin contains no credentials. The server holds the provider key.
ORIGIN = "https://cybersafe-demo-otp.kamalovvchingizz.workers.dev"


def personal_app(directory):
    """Keep this device's accounts separate from both owner and temporary data."""
    from sqlalchemy.engine import URL
    from . import create_app

    directory = Path(directory).resolve()
    return create_app({
        "PERSONAL": True, "DEMO_CODES": bool(ORIGIN), "TRUSTED_HOSTS": ["127.0.0.1"],
        "SQLALCHEMY_DATABASE_URI": URL.create("sqlite+pysqlite", database=str(directory / "profiles.sqlite3")),
        "AI_API_KEY": "", "BREVO_API_KEY": "", "SMTP_USER": "", "SMTP_PASSWORD": "",
        "SMTP_HOST": "", "SMTP_FROM": "",
    }, instance_dir=directory)


def enabled():
    return bool(current_app.config.get("DEMO_CODES") and ORIGIN)


def request_code(action, recipient, purpose, request_id, code=None):
    from .mail import MailError
    if not enabled():
        raise MailError("Сервис подтверждения не подключён.")
    payload = dict(id=request_id, purpose=purpose, email=recipient)
    if code is not None:
        payload["code"] = code
    try:
        result = httpx.post(f"{ORIGIN}/{action}", json=payload, follow_redirects=False, timeout=12)
        if result.status_code == 429:
            raise MailError("Подождите 90 секунд между письмами. Если суточный лимит исчерпан, повторите попытку завтра.")
        if result.status_code == 400:
            raise MailError("Укажите свой действующий почтовый адрес.")
        if result.status_code in (502, 503):
            raise MailError("Почтовый сервис временно недоступен. Попробуйте ещё раз позже.")
        result.raise_for_status()
        message = result.json()
        if isinstance(message, dict) and type(message.get("ok")) is bool:
            return message["ok"]
    except (httpx.HTTPError, ValueError):
        pass
    raise MailError("Не удалось связаться с сервисом кодов. Проверьте интернет и повторите позже.")


def challenge_id():
    return secrets.token_hex(32)


def send(recipient, purpose, request_id):
    from .mail import MailError
    if not request_code("send", recipient, purpose, request_id):
        raise MailError("Сервис не подтвердил отправку письма.")


def verify(recipient, purpose, request_id, code):
    return request_code("verify", recipient, purpose, request_id, code)
