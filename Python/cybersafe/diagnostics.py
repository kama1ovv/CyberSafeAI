"""Superadmin service checks. Opening the page never calls external providers."""
from time import perf_counter

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, url_for
from sqlalchemy import select

from . import ai, local_ml, mail
from .auth import register_attempt, roles_required
from .models import AiProjectUsage, db, utcnow
from .snapshot import SnapshotError

health = Blueprint("health", __name__)


def _probe(action, snapshot):
    if action == "snapshot":
        if not snapshot:
            raise SnapshotError("Для этой базы нет отдельной локальной копии.")
        tables = snapshot.verify()
        return f"Проверено таблиц — {tables}. Связи целы, файлы .db и .sqlite3 совпадают."
    if action not in {"smtp", "ai"}:
        abort(400, description="Выберите проверку из списка.")
    if current_app.config.get("DEMO"):
        abort(403)
    if action == "smtp":
        if not mail.mail_ready():
            raise mail.MailError("Сначала настройте SMTP.")
        register_attempt("probe_smtp", str(g.user.id))
        db.session.remove()
        if current_app.config["BREVO_API_KEY"]:
            mail.probe_brevo()
            return "Brevo API подтвердил соединение. Письмо не отправлялось."
        with mail.smtp_connection() as connection:
            code, _ = connection.noop()
        if code != 250:
            raise mail.MailError("Почтовый сервер не подтвердил готовность.")
        return "SMTP подтвердил соединение. Письмо не отправлялось."
    if not ai.available(g.user):
        raise ai.AiError("Сначала настройте общий ключ и включите ИИ в профиле.")
    ai.request_advice(g.user, "Учебное письмо", "средний", ["В письме торопят с ответом."])
    return "Внешний ИИ ответил на учебный запрос."


@health.route("/admin/diagnostics", methods=["GET", "POST"])
@roles_required("superadmin")
def index():
    snapshot = current_app.extensions.get("local_snapshot")
    if request.method == "POST":
        try:
            flash(_probe(request.form.get("action"), snapshot), "success")
        except (mail.MailError, ai.AiError, SnapshotError) as exc:
            flash(str(exc), "error")
        return redirect(url_for("health.index"), code=303)

    config = current_app.config
    now = utcnow()
    start = perf_counter()
    used = db.session.scalar(select(AiProjectUsage.count).where(AiProjectUsage.day == now.date())) or 0
    elapsed = (perf_counter() - start) * 1000
    scores = [case["model"]["score"] for case in local_ml.demo_cases()]
    return render_template(
        "diagnostics.html", now=now, db_ms=round(elapsed, 1),
        database="PostgreSQL" if db.engine.dialect.name == "postgresql" else "SQLite",
        updated=snapshot.updated_at() if snapshot else None, copy_error=bool(snapshot and snapshot.last_error),
        scores=scores, ordered=scores[0] < scores[1] < scores[2],
        smtp_ready=mail.mail_ready() and not config.get("DEMO"),
        provider=ai.PROVIDERS[config["AI_PROVIDER"]][0], used=used,
        online=ai.available(g.user) and not config.get("DEMO"),
    )
