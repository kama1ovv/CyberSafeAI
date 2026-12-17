"""Import the supported fields of a CyberSafe AI 2.x SQLite backup."""

import re
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select

from .auth import normalize_email
from .models import CheckRecord, User, db, utcnow


USER_COLUMNS = {"id", "name", "email", "salt", "pw_hash", "created"}
CHECK_COLUMNS = {"id", "user_id", "kind", "risk", "created"}
CHECK_KINDS = {
    "Ссылка": ("link", "Импортированная проверка ссылки"),
    "Сообщение": ("email", "Импортированная проверка сообщения"),
}
RISK_LEVELS = {"Низкий": "low", "Средний": "medium", "Высокий": "high"}
SALT_PATTERN = re.compile(r"[0-9a-fA-F]{32}")
DIGEST_PATTERN = re.compile(r"[0-9a-fA-F]{64}")


def _old_date(value):
    if isinstance(value, str):
        try:
            # The old application recorded local time without a UTC offset.
            parsed = datetime.fromisoformat(value)
            return parsed.astimezone(timezone.utc).replace(tzinfo=None)
        except (ValueError, OverflowError):
            pass
    return utcnow()


def _validate_schema(source):
    tables = {
        row[0] for row in source.execute("SELECT name FROM sqlite_schema WHERE type='table'")
    }
    required = {"users": USER_COLUMNS, "checks": CHECK_COLUMNS}
    for name, expected in required.items():
        found = {row[1] for row in source.execute(f"PRAGMA table_info({name})")}
        if name not in tables or not expected <= found:
            raise ValueError("База не соответствует формату прежней версии CyberSafe AI.")


def _import_users(source, counts):
    existing = set(db.session.scalars(select(User.email)))
    targets = {}
    for old_id, name, raw_email, salt, digest, created in source.execute(
        "SELECT id, name, email, salt, pw_hash, created FROM users ORDER BY id"
    ):
        try:
            email = normalize_email(raw_email if isinstance(raw_email, str) else "")
        except ValueError:
            counts["skipped_users"] += 1
            continue
        display_name = (
            "".join(char for char in name.strip() if char.isprintable())[:80]
            if isinstance(name, str)
            else ""
        )
        if (
            email in existing
            or not display_name
            or not isinstance(salt, str)
            or not SALT_PATTERN.fullmatch(salt)
            or not isinstance(digest, str)
            or not DIGEST_PATTERN.fullmatch(digest)
        ):
            counts["skipped_users"] += 1
            continue
        user = User(
            name=display_name,
            email=email,
            password_hash=f"legacy_pbkdf2${salt.lower()}${digest.lower()}",
            created_at=_old_date(created),
            role="user",
        )
        db.session.add(user)
        targets[old_id] = user
        existing.add(email)
        counts["users"] += 1
    db.session.flush()
    return {old_id: user.id for old_id, user in targets.items()}


def _import_checks(source, user_ids, counts):
    for old_id, old_kind, risk, created in source.execute(
        "SELECT user_id, kind, risk, created FROM checks ORDER BY id"
    ):
        user_id = user_ids.get(old_id)
        kind = CHECK_KINDS.get(old_kind)
        severity = RISK_LEVELS.get(risk)
        if user_id is None or kind is None or severity is None:
            counts["skipped_checks"] += 1
            continue
        db.session.add(
            CheckRecord(
                user_id=user_id,
                kind=kind[0],
                severity=severity,
                display=kind[1],
                findings=[],
                created_at=_old_date(created),
            )
        )
        counts["checks"] += 1


def import_legacy(path):
    """Copy accounts and check metadata into the active database in one transaction."""
    source_path = Path(path).expanduser().resolve()
    if not source_path.is_file():
        raise ValueError("Файл прежней базы не найден.")
    counts = dict(users=0, checks=0, skipped_users=0, skipped_checks=0)
    try:
        with closing(sqlite3.connect(f"{source_path.as_uri()}?mode=ro", uri=True)) as source:
            source.execute("PRAGMA query_only=ON")
            source.execute("PRAGMA trusted_schema=OFF")
            source.execute("BEGIN")
            _validate_schema(source)
            user_ids = _import_users(source, counts)
            _import_checks(source, user_ids, counts)
        db.session.commit()
    except sqlite3.DatabaseError:
        db.session.rollback()
        raise ValueError("Не удалось прочитать прежнюю базу SQLite.") from None
    except Exception:
        db.session.rollback()
        raise
    return counts
