import hmac
import os
import secrets
import sqlite3
import sys
from pathlib import Path

from dotenv import load_dotenv
ROOT = Path(__file__).resolve().parent.parent

ROLE_LABELS = {"user": "Пользователь", "admin": "Администратор поддержки", "superadmin": "Суперадминистратор"}
KIND_LABELS = {"link": "Ссылка", "email": "Письмо", "password": "Пароль", "qr": "QR-код",
               "sms": "SMS", "screenshot": "Мессенджеры"}
SEVERITY_LABELS = {"low": "Низкий", "medium": "Средний", "high": "Высокий"}


def _secret_key(instance):
    configured = os.getenv("CYBERSAFE_SECRET_KEY")
    if configured:
        if len(configured) < 32:
            raise ValueError("CYBERSAFE_SECRET_KEY должен содержать не меньше 32 символов.")
        return configured
    path = instance / "secret.key"
    try:
        with path.open("x", encoding="ascii") as handle:
            handle.write(secrets.token_hex(32))
    except FileExistsError:
        pass
    key = path.read_text(encoding="ascii").strip()
    if len(key) < 32:
        raise ValueError("Локальный файл instance/secret.key повреждён.")
    return key


def _database_url(instance):
    from sqlalchemy.engine import URL, make_url

    configured = os.getenv("DATABASE_URL", "").strip()
    if not configured:
        return URL.create("sqlite+pysqlite", database=str(instance / "cybersafe.sqlite3"))
    url = make_url(configured)
    if url.drivername not in {"postgres", "postgresql", "postgresql+psycopg"}:
        raise ValueError("В DATABASE_URL укажите строку подключения PostgreSQL.")
    return url.set(drivername="postgresql+psycopg")


def _sqlite_settings(connection, _):
    if isinstance(connection, sqlite3.Connection):
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 6000")
        connection.create_function("casefold", 1, str.casefold, deterministic=True)


def csrf_token():
    from flask import session

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


def _check_csrf():
    from flask import abort, request, session

    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        expected = session.get("csrf_token", "")
        submitted = request.form.get("csrf_token", "")
        if not expected or not hmac.compare_digest(expected.encode(), submitted.encode()):
            abort(400, description="Форма устарела. Вернитесь на страницу и повторите действие.")


def create_app(config=None, *, instance_dir=None):
    # The desktop loads these in its startup worker, after the window is visible.
    from flask import Flask, render_template, request
    from sqlalchemy import event
    from sqlalchemy.exc import SQLAlchemyError

    from . import ai, auth
    from .models import db
    from .schema import initialize_database
    from .preferences import ACCOUNT_SECTIONS

    if not getattr(sys, "frozen", False) and not (config or {}).get("DEMO") and not (config or {}).get("PERSONAL"):
        load_dotenv(ROOT / ".env")
    instance = Path(instance_dir or os.getenv("CYBERSAFE_INSTANCE_DIR") or ROOT / "instance").resolve()
    app = Flask(__name__, instance_path=str(instance))
    instance.mkdir(parents=True, exist_ok=True)
    options = config or {}
    https = not (options.get("PERSONAL") or options.get("DEMO")) and os.getenv("CYBERSAFE_HTTPS") == "1"
    if https and not (options.get("SECRET_KEY") or os.getenv("CYBERSAFE_SECRET_KEY")):
        raise ValueError("Для общего HTTPS-сервера задайте постоянный CYBERSAFE_SECRET_KEY.")
    app.config.from_mapping(
        SECRET_KEY=options.get("SECRET_KEY") or _secret_key(instance),
        SQLALCHEMY_DATABASE_URI=options.get("SQLALCHEMY_DATABASE_URI") or _database_url(instance),
        SQLALCHEMY_ENGINE_OPTIONS={"pool_pre_ping": True},
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=https,
        SESSION_REFRESH_EACH_REQUEST=False,
        PERMANENT_SESSION_LIFETIME=auth.SESSION_LIFETIME,
        MAX_CONTENT_LENGTH=7 * 1024 * 1024,
        MAX_FORM_MEMORY_SIZE=96 * 1024,
        **ai.provider_settings(),
        BREVO_API_KEY=os.getenv("CYBERSAFE_BREVO_API_KEY", "").strip() if not options.get("TESTING") else "",
        SMTP_HOST=os.getenv("CYBERSAFE_SMTP_HOST", "").strip(),
        SMTP_PORT=int(os.getenv("CYBERSAFE_SMTP_PORT", "587")),
        SMTP_SECURITY=os.getenv("CYBERSAFE_SMTP_SECURITY", "starttls").strip().lower(),
        SMTP_USER=os.getenv("CYBERSAFE_SMTP_USER", "").strip(),
        SMTP_PASSWORD=os.getenv("CYBERSAFE_SMTP_PASSWORD", ""),
        SMTP_FROM=os.getenv("CYBERSAFE_SMTP_FROM", "").strip(),
    )
    app.config.update(options)
    postgres = str(app.config["SQLALCHEMY_DATABASE_URI"]).startswith("postgresql")
    if postgres and "SQLALCHEMY_ENGINE_OPTIONS" not in options:
        app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {"pool_use_lifo": True}
    db.init_app(app)
    from .snapshot import Snapshot

    with app.app_context():
        if db.engine.dialect.name == "sqlite":
            event.listen(db.engine, "connect", _sqlite_settings)
        elif postgres:
            from .database import configure_postgres
            configure_postgres(app, db, check_idle="SQLALCHEMY_ENGINE_OPTIONS" not in options)
        initialize_database(db.engine, db.metadata)
        if db.engine.dialect.name == "postgresql" and not app.config.get("HOSTED"):
            app.extensions["local_snapshot"] = Snapshot(db.engine, db.metadata, app.instance_path)

    from .incidents import bp as incidents_bp
    from .main import bp as main_bp, unread_notification_count
    from .snapshot_views import snapshots
    from .support import desk
    from .chat import chat
    from .diagnostics import health
    from .sharing import sharing, Connections
    if app.config.get("DESKTOP_HOST") and not app.config.get("DEMO"):
        app.extensions["connections"] = Connections(app)
    app.register_blueprint(sharing)

    app.register_blueprint(auth.bp)
    app.register_blueprint(main_bp)
    app.register_blueprint(incidents_bp)
    app.register_blueprint(desk)
    app.register_blueprint(chat)
    app.register_blueprint(health)
    app.register_blueprint(snapshots)
    app.before_request(_check_csrf)
    app.before_request(auth.load_user)
    app.jinja_env.globals.update(
        can_host="connections" in app.extensions,
        has_snapshot="local_snapshot" in app.extensions,
        csrf_token=csrf_token, role_labels=ROLE_LABELS, kind_labels=KIND_LABELS, severity_labels=SEVERITY_LABELS,
        unread_notification_count=unread_notification_count, account_sections=ACCOUNT_SECTIONS,
    )
    app.jinja_env.filters["datetime_ru"] = lambda value: value.strftime("%d.%m.%Y %H:%M UTC") if value else "—"

    @app.after_request
    def protect_page(response):
        response.headers["Cache-Control"] = "private, max-age=300" if request.endpoint == "static" and response.status_code == 200 else "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
            "form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'"
        )
        return response

    @app.errorhandler(SQLAlchemyError)
    def database_unavailable(error):
        # Do not re-query the failing session to render navigation or include SQL parameters.
        db.session.remove()
        app.logger.error("Database request failed (%s)", type(error).__name__)
        return render_template("db_error.html"), 503

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(413)
    @app.errorhandler(429)
    def friendly_error(error):
        messages = {
            400: error.description, 403: "У этого профиля нет доступа к странице.",
            404: "Страница или запись не найдена.", 413: "Данные слишком большие. Для изображения допустимо до 6 МБ.",
            429: "Слишком много попыток. Повторите через 15 минут.",
        }
        return render_template("error.html", message=messages[error.code], code=error.code), error.code

    return app
