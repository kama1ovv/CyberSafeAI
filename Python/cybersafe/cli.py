import argparse
import os
import shutil
import sqlite3
import sys
import tempfile
from contextlib import closing
from email.utils import parseaddr
from getpass import getpass
from pathlib import Path

from flask import current_app
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.security import generate_password_hash

from . import create_app
from .auth import add_audit, normalize_email, revoke_sessions, validate_name, validate_password
from .mail import MailError, mail_ready, probe_brevo, send_message, smtp_connection
from .models import CheckRecord, Notification, Report, Ticket, User, db


def _admin(args):
    email = normalize_email(args.email)
    user = db.session.scalar(select(User).where(User.email == email).with_for_update())
    if args.promote:
        if not user or not user.active:
            raise ValueError("Для повышения нужен существующий активный профиль.")
        user.role = "superadmin"
        revoke_sessions(user.id)
        add_audit("cli_promote_superadmin", f"Профиль №{user.id}")
    else:
        if user:
            raise ValueError("Профиль уже существует. Для повышения используйте --promote.")
        name = validate_name(args.name or "Владелец")
        password = getpass("Пароль суперадминистратора: ")
        validate_password(password)
        if getpass("Повторите пароль: ") != password:
            raise ValueError("Пароли не совпадают.")
        user = User(email=email, name=name, password_hash=generate_password_hash(password), role="superadmin")
        db.session.add(user)
        db.session.flush()
        add_audit("cli_create_superadmin", f"Профиль №{user.id}")
    db.session.commit()
    print(f"Суперадминистратор готов: {email}")


def _db_info():
    db.session.execute(select(1)).scalar_one()
    if db.engine.dialect.name == "sqlite":
        print(f"SQLite: {db.engine.url.database}")
    else:
        print(f"PostgreSQL: {db.engine.url.database}")
    for label, model in (
        ("Профили", User), ("Проверки", CheckRecord), ("Обращения", Ticket),
        ("Жалобы", Report), ("Уведомления", Notification),
    ):
        print(f"{label}: {db.session.scalar(select(func.count()).select_from(model))}")


def _check_services(send_test):
    connection = db.session.connection()
    connection.execute(select(1)).scalar_one()
    if connection.dialect.name == "postgresql":
        client = connection.connection.driver_connection
        tls = "TLS включён" if client.pgconn.ssl_in_use else "TLS выключен"
        print(f"PostgreSQL: подключение работает, {tls}.")
    else:
        print("SQLite: подключение работает.")
    db.session.remove()

    config = current_app.config
    if not mail_ready():
        raise ValueError("SMTP: укажите сервер и подтверждённый адрес отправителя в .env.")
    if not config["BREVO_API_KEY"] and config["SMTP_HOST"].lower() == "smtp-relay.brevo.com" and not (
        config["SMTP_USER"] and config["SMTP_PASSWORD"]
    ):
        raise ValueError("Brevo: укажите SMTP-логин и SMTP-ключ в .env.")
    if send_test:
        recipient = normalize_email(parseaddr(config["SMTP_FROM"])[1])
        send_message(recipient, "CyberSafe AI — проверка подключения",
                     "Это тестовое письмо из CyberSafe AI. Приложение подключилось к базе и отправило письмо по SMTP.")
        print("Сервис принял тестовое письмо для адреса отправителя.")
    elif config["BREVO_API_KEY"]:
        probe_brevo()
        print("Brevo API доступен.")
    else:
        with smtp_connection():
            print("SMTP: защищённое подключение работает.")


def _backup(output):
    if db.engine.dialect.name != "sqlite":
        raise ValueError("Для PostgreSQL используйте резервные копии у провайдера или pg_dump.")
    source = Path(db.engine.url.database).resolve()
    target = Path(output).expanduser().resolve()
    browser = target.with_suffix(".db")
    if target.exists() or target == source or browser.exists() or browser == source:
        raise ValueError("Укажите новое имя файла для резервной копии.")
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(prefix=".cybersafe-", suffix=".sqlite3", dir=target.parent)
    os.close(descriptor)
    working = Path(name)
    try:
        with closing(sqlite3.connect(f"{source.as_uri()}?mode=ro", uri=True)) as origin:
            with closing(sqlite3.connect(working)) as copy:
                origin.backup(copy)
        os.link(working, target)
        if browser != target:
            with browser.open("xb") as destination, working.open("rb") as origin:
                shutil.copyfileobj(origin, destination)
            print(f"Файл DB Browser сохранён: {browser}")
    finally:
        working.unlink(missing_ok=True)
    print(f"Копия базы сохранена: {target}")


def _parser():
    parser = argparse.ArgumentParser(description="Команды обслуживания CyberSafe AI")
    commands = parser.add_subparsers(dest="command", required=True)
    owner = commands.add_parser("create-admin", help="Создать суперадминистратора")
    owner.add_argument("--email", required=True)
    owner.add_argument("--name", help="Имя нового профиля")
    owner.add_argument("--promote", action="store_true", help="Повысить существующий активный профиль")
    commands.add_parser("owner", help="Запустить основную базу владельца из .env")
    commands.add_parser("personal", help="Открыть личные профили на этом устройстве")
    commands.add_parser("demo", help="Открыть временную учебную базу")
    commands.add_parser("db-info", help="Проверить подключение к базе и количество записей")
    services = commands.add_parser("check-services", help="Проверить базу данных и SMTP")
    services.add_argument("--send-test", action="store_true", help="Отправить одно тестовое письмо на адрес отправителя")
    backup = commands.add_parser("backup", help="Снять резервную копию текущей SQLite")
    backup.add_argument("--output", required=True)
    legacy = commands.add_parser("import-legacy", help="Импортировать аккаунты из сборки 2.x")
    legacy.add_argument("--source", required=True)
    server = commands.add_parser("serve", help="Запустить центральный HTTP-сервис")
    server.add_argument("--host", default="127.0.0.1")
    server.add_argument("--port", default=8080, type=int)
    return parser


def main():
    args = _parser().parse_args()
    if args.command in {"personal", "owner"}:
        from .desktop import run_desktop
        return run_desktop(personal=args.command == "personal")
    if args.command == "demo":
        from .desktop import run_desktop
        with tempfile.TemporaryDirectory(prefix="cybersafe-demo-") as folder:
            return run_desktop(demo_dir=folder)
    try:
        app = create_app()
        with app.app_context():
            if args.command == "create-admin":
                _admin(args)
            elif args.command == "db-info":
                _db_info()
            elif args.command == "check-services":
                _check_services(args.send_test)
            elif args.command == "backup":
                _backup(args.output)
            elif args.command == "import-legacy":
                from .legacy import import_legacy

                counts = import_legacy(args.source)
                print(f"Импортировано профилей: {counts['users']}, проверок: {counts['checks']}. "
                      f"Пропущено профилей: {counts['skipped_users']}, проверок: {counts['skipped_checks']}.")
        if args.command == "serve":
            from waitress import serve

            print(f"CyberSafe AI слушает {args.host}:{args.port}")
            snapshot = app.extensions.get("local_snapshot")
            if snapshot:
                snapshot.start()
            try:
                serve(app, host=args.host, port=args.port, max_request_body_size=app.config["MAX_CONTENT_LENGTH"])
            finally:
                if snapshot:
                    snapshot.stop()
    except MailError as exc:
        code = getattr(exc.__cause__, "smtp_code", None)
        suffix = f" Код SMTP: {code}." if isinstance(code, int) else ""
        print(f"{exc}{suffix}", file=sys.stderr)
        return 1
    except (ValueError, OSError, SQLAlchemyError) as exc:
        message = str(exc) if isinstance(exc, (ValueError, OSError)) else (
            "Операция с базой не выполнена. Проверьте подключение и права доступа."
        )
        print(message, file=sys.stderr)
        return 1
    return 0
