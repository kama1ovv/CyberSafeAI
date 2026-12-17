import hmac
import time
from io import BytesIO

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, session, url_for, send_file

from .auth import new_password, password_matches, register_attempt, roles_required
from .browser_export import browser_database, full_database
from .models import db
from .snapshot import SnapshotError, access_tag

snapshots = Blueprint("snapshots", __name__)
PAGE_ACCESS = "snapshot_access"

LABELS = {
    "user": "Аккаунты", "profile_options": "Настройки", "check_record": "Проверки",
    "ticket": "Обращения", "ticket_message": "Переписка", "incident": "Инциденты",
    "incident_note": "Заметки к инцидентам", "report": "Жалобы", "notification": "Уведомления",
    "checklist_item": "План защиты", "quiz_run": "Тесты", "audit_log": "Журнал действий",
    "login_session": "Сеансы", "device_profile": "Устройства", "login_attempt": "Попытки входа",
    "email_code": "Подтверждение почты", "address_challenge": "Проверка адресов",
    "ai_usage": "Запросы ИИ", "ai_project_usage": "Лимит ИИ проекта",
}
TABLES = {name: (LABELS.get(name, name), tuple(table.columns.keys()))
          for name, table in db.metadata.tables.items()}


@snapshots.get("/admin/data/schema")
@roles_required("superadmin")
def schema():
    selected = request.args.get("table", "user")
    if selected not in TABLES:
        abort(404)
    links = []
    for table in db.metadata.sorted_tables:
        for fk in sorted(table.foreign_keys, key=lambda f: f.parent.name):
            parent = fk.column.table.name
            if selected in (table.name, parent):
                links.append((table.name, fk.parent.name, parent, fk.column.name,
                              parent if selected == table.name else table.name))
    return render_template("schema.html", tables=TABLES, selected=selected, links=links,
                           columns=db.metadata.tables[selected].columns)


def _unlocked(password):
    grant = session.get(PAGE_ACCESS, {})
    return bool(password and grant.get("until", 0) > time.time() and hmac.compare_digest(
        grant.get("tag", ""), access_tag(current_app.secret_key, password)
    ))


def _view():
    return redirect(url_for("snapshots.local"))


@snapshots.route("/admin/data/local", methods=["GET", "POST"])
@roles_required("superadmin")
def local():
    snapshot = current_app.extensions.get("local_snapshot")
    if snapshot is None:
        return render_template("admin_snapshot.html", enabled=False)

    password, problem = None, snapshot.last_error
    try:
        password = snapshot.password()
        if request.method == "POST":
            action = request.form.get("action")
            if action == "lock":
                session.pop(PAGE_ACCESS, None)
            elif action == "set_password":
                register_attempt("snapshot_password", str(g.user.id))
                current_password = request.form.get("current_password", "")
                if not password_matches(g.user.password_hash, current_password):
                    raise ValueError("Проверьте пароль аккаунта.")
                chosen = new_password(request.form)
                if chosen == current_password:
                    raise ValueError("Введите отдельный пароль для копии.")
                snapshot.set_password(chosen)
                session.pop(PAGE_ACCESS, None)
                flash("Пароль сохранён, копия создана. Введите пароль копии, чтобы открыть её.", "success")
            elif action == "unlock":
                register_attempt("snapshot_unlock", str(g.user.id))
                supplied = request.form.get("snapshot_password", "")
                if not password or len(supplied) > 128 or not hmac.compare_digest(supplied.encode(), password.encode()):
                    raise ValueError("Неверный пароль локальной копии.")
                snapshot.read("user", ("id",), supplied, 1, page_size=1)
                session[PAGE_ACCESS] = {"tag": access_tag(current_app.secret_key, supplied),
                                        "until": int(time.time()) + 600}
            elif action in {"export", "browser", "full"}:
                if not _unlocked(password):
                    abort(403)
                if action == "full":
                    if request.form.get("confirm") != "personal":
                        abort(400, description="Подтвердите сохранение данных без шифрования.")
                    register_attempt("snapshot_unlock", str(g.user.id))
                    supplied = request.form.get("snapshot_password", "")
                    if not hmac.compare_digest(supplied.encode(), password.encode()):
                        raise ValueError("Неверный пароль копии.")
                    return send_file(BytesIO(full_database(snapshot, password)), as_attachment=True,
                                     mimetype="application/vnd.sqlite3", download_name="CyberSafeAI-Full.db",
                                     conditional=False, etag=False)
                if action == "browser":
                    data = browser_database(snapshot, password)
                    return send_file(BytesIO(data), mimetype="application/vnd.sqlite3", as_attachment=True,
                                     download_name="CyberSafeAI-Browser.db", conditional=False, etag=False)
                with snapshot.lock:
                    if not snapshot.browser_path.exists():
                        raise SnapshotError("Обновите копию из Neon перед скачиванием.")
                    return send_file(snapshot.browser_path, as_attachment=True,
                                     download_name="CyberSafeAI-Encrypted.db", conditional=False, etag=False)
            elif action == "refresh":
                snapshot.refresh(require_password=True)
                flash("Локальная копия обновлена.", "success")
            else:
                abort(400)
            return _view()
    except (SnapshotError, ValueError) as exc:
        problem = str(exc)
        if request.method == "POST":
            flash(problem, "error")
            return _view()

    unlocked = _unlocked(password)
    selected = request.args.get("table", "user")
    page = request.args.get("page", 1, type=int)
    if selected not in TABLES or not 1 <= page <= 100_000:
        abort(404)
    label, columns = TABLES[selected]
    next_page, rows = False, ()
    if unlocked:
        try:
            rows, next_page = snapshot.read(selected, columns, password, page)
        except SnapshotError as exc:
            problem = str(exc)
    return render_template(
        "admin_snapshot.html", enabled=True, path=snapshot.path, browser_path=snapshot.browser_path,
        updated=snapshot.updated_at(),
        problem=problem, configured=bool(password), unlocked=unlocked, tables=TABLES,
        selected=selected, label=label, columns=columns, rows=rows, page=page, next_page=next_page,
    )
