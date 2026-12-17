from base64 import b64encode
import hmac
import re
import secrets
import smtplib
import ssl
from contextlib import contextmanager
from datetime import timedelta
from email.message import EmailMessage
from email.utils import make_msgid, parseaddr

import httpx

from flask import current_app, render_template
from sqlalchemy import delete, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from . import demo_mail
from .models import EmailCode, User, db, utcnow

COOLDOWN = timedelta(seconds=90)
VALID_FOR = timedelta(minutes=10)
MAX_TRIES = 5


class MailError(Exception):
    pass


def mail_ready():
    settings = current_app.config
    return bool((settings["SMTP_HOST"] or settings["BREVO_API_KEY"]) and settings["SMTP_FROM"])


def codes_ready():
    return demo_mail.enabled() or mail_ready()


def _brevo_request(method, endpoint, **options):
    try:
        response = httpx.request(method, "https://api.brevo.com/v3/" + endpoint,
                                 headers={"api-key": current_app.config["BREVO_API_KEY"]},
                                 timeout=12, follow_redirects=False, **options)
        response.raise_for_status()
    except (httpx.HTTPError, ValueError) as exc:
        raise MailError("Brevo не подтвердил запрос. Проверьте ключ API, адрес отправителя и лимит писем.") from exc


def probe_brevo():
    _brevo_request("GET", "account")


def _send_brevo(message):
    # The JSON API takes HTML, not a MIME tree. Inline only our own two logo images.
    html = message.get_body(preferencelist=("html",)).get_content()
    for part in message.walk():
        if part.get_content_type() == "image/png" and part.get("Content-ID"):
            image = b64encode(part.get_payload(decode=True)).decode("ascii")
            html = html.replace("cid:" + part["Content-ID"].strip("<>"), "data:image/png;base64," + image)
    name, sender = parseaddr(str(message["From"]))
    _brevo_request("POST", "smtp/email", json={
        "sender": {"email": sender, "name": name or "CyberSafe AI"},
        "to": [{"email": parseaddr(str(message["To"]))[1]}],
        "subject": str(message["Subject"]),
        "htmlContent": html,
        "textContent": message.get_body(preferencelist=("plain",)).get_content(),
    })


@contextmanager
def smtp_connection():
    config = current_app.config
    security = config["SMTP_SECURITY"]
    if security not in {"starttls", "ssl"}:
        raise MailError("Выберите STARTTLS или SSL в настройках SMTP.")
    context = ssl.create_default_context()
    address = (config["SMTP_HOST"], config["SMTP_PORT"])
    try:
        connection = (smtplib.SMTP_SSL(*address, timeout=10, context=context) if security == "ssl"
                      else smtplib.SMTP(*address, timeout=10))
        with connection:
            if security == "starttls":
                connection.starttls(context=context)
            if config["SMTP_USER"]:
                connection.login(config["SMTP_USER"], config["SMTP_PASSWORD"])
            yield connection
    except (OSError, smtplib.SMTPException) as exc:
        raise MailError("Не удалось выполнить операцию с почтой. Повторите позже или сообщите владельцу приложения.") from exc


def compose_message(recipient, subject, body, *, template="email_message.html", **content):
    """Build a plain alternative and a self-contained HTML part with two inline marks."""
    mail = EmailMessage()
    mail["From"] = current_app.config["SMTP_FROM"]
    mail["To"] = recipient
    mail["Subject"] = subject
    mail.set_content(body)
    try:
        from .branding import email_logo
        logos = {name: (make_msgid(domain="cybersafe-ai.invalid"), email_logo(name == "dark"))
                 for name in ("light", "dark")}
    except (OSError, ValueError, ImportError):
        current_app.logger.warning("Email brand unavailable, using a text header")
        logos = {}
    html = render_template(template, title=subject.removeprefix("CyberSafe AI — "),
                           body=body, logos={k: cid[1:-1] for k, (cid, _) in logos.items()}, **content)
    mail.add_alternative(html, subtype="html")
    alternative = mail.get_payload()[-1]
    for cid, image in logos.values():
        alternative.add_related(image, maintype="image", subtype="png", cid=cid, disposition="inline")
    return mail


def send_message(recipient, subject, body, **content):
    message = compose_message(recipient, subject, body, **content)
    if current_app.config["BREVO_API_KEY"]:
        _send_brevo(message)
    else:
        with smtp_connection() as connection:
            connection.send_message(message)


_CODE_MESSAGES = {
    "register": (
        "Подтверждение регистрации", "Завершите регистрацию",
        "Введите код на экране регистрации в CyberSafe AI, чтобы подтвердить почту и создать профиль.",
        "Если вы не создавали профиль, проигнорируйте это письмо. Без кода регистрация не завершится.",
    ),
    "change": (
        "Смена адреса почты", "Подтвердите новый адрес",
        "Введите код в разделе «Профиль → Смена почты». Новый адрес будет использоваться для входа и восстановления пароля.",
        "Если вы не меняли почту, проигнорируйте это письмо. Прежний адрес останется привязан к аккаунту.",
    ),
    "verify": (
        "Подтверждение почты", "Подтвердите почту",
        "Откройте «Профиль → Подтверждение почты» в CyberSafe AI и введите код. После этого вы сможете восстановить пароль по почте.",
        "Если вы не запрашивали подтверждение, проигнорируйте это письмо.",
    ),
    "reset": (
        "Сброс пароля", "Восстановление пароля",
        "Введите код на экране «Восстановление пароля» в CyberSafe AI и задайте новый пароль.",
        "Если вы не запрашивали сброс, проигнорируйте это письмо. Ваш пароль останется прежним.",
    ),
}


def _send_code(recipient, purpose, code):
    subject, heading, step, unexpected = _CODE_MESSAGES[purpose]
    lifetime = VALID_FOR // timedelta(minutes=1)
    validity = f"Код действует {lifetime} минут. Используйте его один раз."
    caution = "Никому не сообщайте код, даже сотрудникам поддержки."
    body = (f"{heading} в CyberSafe AI\n\n{step}\n\nВаш код: {code}\n{validity}\n\n"
            f"{caution}\n\n{unexpected}\n\nКоманда CyberSafe AI")
    send_message(recipient, f"CyberSafe AI — {subject}", body, template="email_code.html",
                 heading=heading, step=step, code=code, lifetime=lifetime, caution=caution, unexpected=unexpected)


def _digest(user_id, purpose, issued, code):
    secret = current_app.secret_key
    if isinstance(secret, str):
        secret = secret.encode()
    payload = f"email-code:{user_id}:{purpose}:{issued.isoformat()}:{code}"
    return hmac.digest(secret, payload.encode(), "sha256").hex()


def issue_code(user, purpose):
    if not codes_ready():
        raise MailError("Отправка писем пока не настроена. Обратитесь к владельцу приложения.")
    user_id, recipient = user.id, user.email
    now = utcnow()
    code = f"{secrets.randbelow(1000000):06d}"
    digest = demo_mail.challenge_id() if demo_mail.enabled() else _digest(f"{user_id}:{recipient}", purpose, now, code)
    insert = sqlite_insert if db.engine.dialect.name == "sqlite" else pg_insert
    values = {"digest": digest, "issued_at": now, "expires_at": now + VALID_FOR, "attempts": 0}
    command = insert(EmailCode).values(user_id=user_id, purpose=purpose, **values)
    command = command.on_conflict_do_update(
        index_elements=[EmailCode.user_id, EmailCode.purpose], set_=values,
        where=EmailCode.issued_at <= now - COOLDOWN,
    )
    stored = db.session.execute(command).rowcount
    db.session.commit()
    if not stored:
        raise MailError("Подождите 90 секунд перед повторной отправкой кода.")
    try:
        if demo_mail.enabled():
            demo_mail.send(recipient, purpose, digest)
        else:
            _send_code(recipient, purpose, code)
    except (MailError, ValueError) as exc:
        db.session.execute(delete(EmailCode).where(
            EmailCode.user_id == user_id, EmailCode.purpose == purpose, EmailCode.digest == digest,
        ))
        db.session.commit()
        if isinstance(exc, ValueError):
            raise MailError("Проверьте настройки адреса отправителя.") from exc
        raise


def consume_code(user_id, purpose, code):
    if not re.fullmatch(r"[0-9]{6}", code):
        return False
    row = db.session.get(EmailCode, (user_id, purpose))
    now = utcnow()
    if row is None or row.expires_at <= now or row.attempts >= MAX_TRIES:
        return False
    condition = (EmailCode.user_id == user_id, EmailCode.purpose == purpose, EmailCode.digest == row.digest,
                 EmailCode.attempts < MAX_TRIES, EmailCode.expires_at > now)
    recipient = db.session.get(User, user_id).email
    if demo_mail.enabled():
        valid = demo_mail.verify(recipient, purpose, row.digest, code)
    else:
        valid = hmac.compare_digest(row.digest, _digest(f"{user_id}:{recipient}", purpose, row.issued_at, code))
    if not valid:
        db.session.execute(update(EmailCode).where(*condition).values(attempts=EmailCode.attempts + 1))
        return False
    return bool(db.session.execute(delete(EmailCode).where(*condition)).rowcount)
