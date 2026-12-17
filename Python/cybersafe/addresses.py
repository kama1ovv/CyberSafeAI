"""Time-limited, session-bound verification before adding an email address."""
import hashlib
import hmac
import math
import re
import secrets

from flask import g, session
from sqlalchemy import delete, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from . import demo_mail
from .mail import COOLDOWN, MAX_TRIES, VALID_FOR, MailError, _digest, _send_code, codes_ready
from .models import AddressChallenge as Challenge, User, db, utcnow


def _binding(purpose, recipient):
    identity = session.get("csrf_token", "")
    if purpose == "change":
        identity += f":{g.user.id}:{g.login_session.id}:{g.user.email}:{g.user.password_hash}"
    return hashlib.sha256(f"{identity}:{recipient}".encode()).hexdigest()


def remaining(issued):
    return max(0, math.ceil((issued + COOLDOWN - utcnow()).total_seconds())) if issued else 0


def pending(purpose):
    recipient = session.get("address_" + purpose)
    if recipient:
        row = db.session.get(Challenge, (purpose, recipient))
        if row and row.expires_at > utcnow() and row.binding == _binding(purpose, recipient):
            return recipient, remaining(row.issued_at)
    return "", 0


def send(purpose, recipient):
    if not codes_ready():
        raise MailError("Отправка писем не настроена. Обратитесь к администратору.")
    if db.session.scalar(select(User.id).where(User.email == recipient)):
        raise ValueError("Эта почта уже привязана к аккаунту.")
    now = utcnow()
    code = f"{secrets.randbelow(1000000):06d}"
    binding = _binding(purpose, recipient)
    digest = demo_mail.challenge_id() if demo_mail.enabled() else _digest(binding, purpose, now, code)
    values = dict(binding=binding, digest=digest, issued_at=now, expires_at=now + VALID_FOR, attempts=0)
    insert = sqlite_insert if db.engine.dialect.name == "sqlite" else pg_insert
    db.session.execute(delete(Challenge).where(Challenge.expires_at <= now))
    stmt = insert(Challenge).values(purpose=purpose, recipient=recipient, **values)
    stored = db.session.execute(stmt.on_conflict_do_update(
        index_elements=[Challenge.purpose, Challenge.recipient], set_=values,
        where=Challenge.issued_at <= now - COOLDOWN,
    )).rowcount
    db.session.commit()
    if not stored:
        raise MailError("Код уже запрошен. Повторная отправка доступна через 90 секунд.")
    try:
        if demo_mail.enabled():
            demo_mail.send(recipient, purpose, digest)
        else:
            _send_code(recipient, purpose, code)
    except (MailError, ValueError):
        db.session.execute(delete(Challenge).where(Challenge.digest == digest))
        db.session.commit()
        raise
    session["address_" + purpose] = recipient


def verify(purpose, code):
    recipient = session.get("address_" + purpose)
    row = db.session.get(Challenge, (purpose, recipient)) if recipient else None
    now = utcnow()
    if not row or row.expires_at <= now or row.binding != _binding(purpose, recipient):
        raise ValueError("Запросите новый код для этого адреса.")
    condition = (Challenge.purpose == purpose, Challenge.recipient == recipient, Challenge.digest == row.digest,
                 Challenge.expires_at > now, Challenge.attempts < MAX_TRIES)
    valid = False
    if row.attempts < MAX_TRIES and re.fullmatch(r"[0-9]{6}", code):
        if demo_mail.enabled():
            valid = demo_mail.verify(recipient, purpose, row.digest, code)
        else:
            valid = hmac.compare_digest(_digest(row.binding, purpose, row.issued_at, code), row.digest)
    if not valid:
        db.session.execute(update(Challenge).where(*condition).values(attempts=Challenge.attempts + 1))
        db.session.commit()
        raise ValueError("Проверьте код. После пяти ошибок понадобится новый.")
    if not db.session.execute(delete(Challenge).where(*condition)).rowcount:
        raise ValueError("Запросите новый код.")
    return recipient
