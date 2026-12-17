"""Create a standalone, synthetic SQLite example. Never reads .env or user data."""
from argparse import ArgumentParser
from datetime import datetime, timedelta
from pathlib import Path
from sqlite3 import connect
from contextlib import closing

from sqlalchemy import create_engine
from cybersafe.local_ml import demo_cases
from cybersafe.models import User, Ticket, TicketMessage, QuizRun, CheckRecord, Report, db


def build(day=None):
    engine = create_engine("sqlite://")
    try:
        db.metadata.create_all(engine)
        day = day or datetime(2026, 12, 1, 10)
        with engine.begin() as cx:
            cx.exec_driver_sql("PRAGMA foreign_keys=ON")
            for uid, (role, name) in enumerate([("user","Алия"), ("admin","Арман"), ("superadmin","Дана")], 1):
                cx.execute(User.__table__.insert().values(
                    id=uid, name=name, username=f"demo{uid}", email=f"demo{uid}@example.org",
                    role=role, password_hash="disabled", created_at=day, email_verified_at=day))
            for i, case in enumerate(demo_cases(), 1):
                result = case["result"]
                cx.execute(CheckRecord.__table__.insert().values(
                    user_id=1, kind="email", display=case["title"], score=result["score"],
                    severity=case["choice"]["level"], findings=result["findings"], local_ai=case["model"],
                    favorite=i == 2, archived_at=day+timedelta(days=5) if i == 1 else None,
                    created_at=day + timedelta(days=i)))
            cx.execute(QuizRun.__table__.insert().values(user_id=1, correct=4, total=5, created_at=day))
            cx.execute(Ticket.__table__.insert().values(id=1,user_id=1,subject="Как открыть архив?",
                        status="answered",created_at=day,updated_at=day+timedelta(minutes=5)))
            for author, body in [(1,"Как открыть архив?"),(2,"Откройте «История → Архив».")]:
                cx.execute(TicketMessage.__table__.insert().values(ticket_id=1,author_id=author,body=body,
                           created_at=day+timedelta(minutes=(author-1)*5)))
            cx.execute(Report.__table__.insert().values(user_id=1, assigned_to_id=2, domain="example.org",
                       url="https://example.org",details="Учебный пример",created_at=day,updated_at=day))
        with engine.connect() as cx:
            return cx.connection.driver_connection.serialize()
    finally:
        engine.dispose()


def demo_app(directory, device_secret):
    """Build an isolated local application with three fictional device profiles."""
    from secrets import token_hex
    from cybersafe import create_app
    from cybersafe.auth import DEVICE_HEADER, load_user, start_session
    from cybersafe.models import utcnow
    from cybersafe.demo_mail import ORIGIN

    database = Path(directory, "demo.db")
    with database.open("xb") as file:
        file.write(build(utcnow() - timedelta(days=5)))
    app = create_app({
        "DEMO": True, "DEMO_CODES": bool(ORIGIN), "SECRET_KEY": token_hex(32), "TRUSTED_HOSTS": ["127.0.0.1"],
        "SQLALCHEMY_DATABASE_URI": "sqlite:///" + database.as_posix(),
        "AI_API_KEY": "", "BREVO_API_KEY": "", "SMTP_USER": "", "SMTP_PASSWORD": "", "SMTP_HOST": "", "SMTP_FROM": "",
        "SESSION_COOKIE_SECURE": False,
    }, instance_dir=directory)
    for uid in (3, 2, 1):
        with app.test_request_context("/", base_url="http://127.0.0.1", headers={DEVICE_HEADER:device_secret}):
            load_user()
            start_session(db.session.get(User, uid), "")
    return app


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("output", type=Path, nargs="?", default=Path("CyberSafeAI-Demo.db"))
    args = parser.parse_args()
    data = build()
    with closing(connect(":memory:")) as db_check:
        db_check.deserialize(data)
        assert db_check.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert db_check.execute("PRAGMA foreign_key_check").fetchone() is None
    with args.output.open("xb") as target:
        target.write(data)
    print("Готово", args.output.resolve())
