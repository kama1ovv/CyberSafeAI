import csv
from io import BytesIO, StringIO
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from types import SimpleNamespace

from flask import Blueprint, Response, abort, current_app, flash, g, jsonify, redirect, render_template, request, session, url_for
from sqlalchemy import case, delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import load_only
from werkzeug.security import generate_password_hash

from . import KIND_LABELS, SEVERITY_LABELS, addresses, ai, checks, dashboard, decision, exports, learning, ocr, personal
from .auth import (DEVICE_RETENTIONS, add_audit, clear_reset_codes, desktop_start, device_profile,
                   login_required, new_password, normalize_email, normalize_username, notify, password_matches, register_attempt,
                   revoke_sessions, set_device_retention, validate_name)
from .mail import MailError, consume_code, issue_code, codes_ready
from .local_ml import classify_email
from .models import EmailCode, CheckRecord, ChecklistItem, LoginSession, Notification, QuizRun, User, db, utcnow
from .preferences import ACCOUNT_SECTIONS, ARCHIVE_LEVELS, DENSITIES, TEXT_SIZES, THEMES, start_pages

bp = Blueprint("main", __name__)

ACCOUNT_ACTIONS = {
    "profile": "profile",
    "avatar": "profile",
    "remove_avatar": "profile",
    "scanner": "scanner",
    "notifications": "notifications",
    "interface": "application",
    "send_confirmation": "profile",
    "change_email": "profile",
    "apply_email": "profile",
    "confirm_email": "profile",
    "layout": "appearance",
    "preferences": "application",
    "password": "security",
    "device": "security",
    "ai": "integrations",
    "test_ai": "integrations",
}


def unread_notification_count():
    return g.get("unread_notification_count", 0)


def _paginate(statement, per_page):
    page = request.args.get("page", 1, type=int)
    if not 1 <= page <= 100_000:
        abort(404)
    if db.engine.dialect.name != "postgresql":
        return db.paginate(statement, page=page, per_page=per_page)
    return _window_page(statement, page, per_page)


def _window_page(statement, page, per_page):
    # Count the filtered rows in the same trip as the page itself.
    rows = db.session.execute(statement.add_columns(func.count().over())
                              .limit(per_page).offset((page - 1) * per_page)).all()
    if page > 1 and not rows:
        abort(404)
    total = rows[0][1] if rows else 0
    pages = (total + per_page - 1) // per_page
    return SimpleNamespace(items=[row[0] for row in rows], page=page, pages=pages, total=total,
                           has_prev=page > 1, has_next=page < pages, prev_num=page - 1, next_num=page + 1)


def _learning_progress():
    last_id = select(QuizRun.id).where(QuizRun.user_id==g.user.id, QuizRun.topic=="general").order_by(
        QuizRun.created_at.desc(), QuizRun.id.desc()).limit(1).scalar_subquery()
    rows = db.session.execute(select(ChecklistItem.item_id, QuizRun).select_from(User)
        .outerjoin(ChecklistItem, ChecklistItem.user_id==User.id)
        .outerjoin(QuizRun, QuizRun.id==last_id).where(User.id==g.user.id)).all()
    done = {r[0] for r in rows} & {item["id"] for item in learning.CHECKLIST}
    latest = rows[0][1] if rows else None
    completed_points, quiz_points = learning.rating_points(
        len(done), latest.correct if latest else 0, latest.total if latest else 0)
    return {"checklist": learning.CHECKLIST, "done": done, "latest": latest,
            "completed_points": completed_points, "quiz_points": quiz_points,
            "rating": completed_points + quiz_points}


TOUR_EXAMPLE = "Срочно! Подтвердите доставку. Введите пароль и код из СМС на http://example.org/package"


@bp.get("/start")
def start():
    return desktop_start()


@bp.get("/")
@login_required
def home():
    return dashboard.overview()


@bp.get("/analytics")
@login_required
def analytics():
    return dashboard.overview(analytics=True)


@bp.get("/analytics/demo")
@login_required
def demo():
    from .local_ml import demo_cases, evaluation
    return render_template("demo.html", cases=demo_cases(), quality=evaluation())


@bp.route("/compare", methods=["GET","POST"])
@login_required
def compare():
    results, errors = [], []
    if request.method == "POST":
        items = [v.strip() for v in request.form.get("links","").splitlines() if v.strip()]
        if not 2 <= len(items) <= 10:
            errors.append("Укажите от 2 до 10 адресов.")
        else:
            for index, value in enumerate(items, 1):
                try:
                    results.append(dict(index=index, **checks.run_check("link", value)))
                except ValueError as exc:
                    errors.append(f"Адрес {index} · {exc}")
            if errors:
                results.clear()
            results.sort(key=lambda row: row["score"])
    return render_template("compare.html", results=results, errors=errors), 400 if errors else 200


@bp.get("/analytics/report")
@login_required
def report():
    return dashboard.report(_learning_progress())


@bp.route("/analytics/share", methods=["GET", "POST"])
@login_required
def share_summary():
    data = dashboard.summary()
    progress = _learning_progress()
    report = dashboard.report_text(progress, data)
    return exports.deliver(report, "Личный отчёт", "cybersafe-summary",
                           url_for("main.analytics", filter=data["kind"], period=data["period"]),
                           series=data["days"], monthly=data["period"]=="year",
                           email=dict(template="email_summary.html", data=data, progress=progress))


@bp.route("/history/<int(max=2147483647):id>/share", methods=["GET", "POST"])
@login_required
def share_check(id):
    record = _owned_check(id)
    if record.kind == "password":
        abort(404)
    ranking = decision.rank_actions(record.kind, record.severity, record.local_ai)
    return exports.deliver(exports.result_text(record, ranking), "Результат проверки", f"cybersafe-{record.id}",
                           url_for("main.check_detail", id=id),
                           email=dict(template="email_result.html", record=record, ranking=ranking))


@bp.get("/extension")
@login_required
def extension():
    if request.args.get("download") == "1":
        data = BytesIO()
        with ZipFile(data, "w", ZIP_DEFLATED) as archive:
            folder = Path(current_app.root_path) / "extension"
            for name in ("manifest.json", "popup.html", "popup.js", "popup.css"):
                archive.write(folder / name, name)
        return Response(data.getvalue(), mimetype="application/zip",
                        headers={"Content-Disposition": "attachment; filename=CyberSafeAI-browser.zip"})
    return render_template("extension.html")


def _practice_record(archived=False):
    """Render the same list using one transient example without reading or writing user history."""
    now = utcnow()
    sample = dict(kind="email", display="Доставка приостановлена", severity="high",
                  created_at=now, archived_at=now if archived else None, practice=True)
    step = "archive" if archived else "history"
    return render_template(step + ".html", tour_step=step, query="", favorites=False,
                           page=SimpleNamespace(items=[sample], total=1, pages=1))


@bp.get("/quarantine")  # Keep existing links and saved start pages working.
@bp.get("/archive")
@login_required
def archive():
    if request.args.get("tour") == "archive":
        return _practice_record(archived=True)
    statement, query, favorites = _history_query(archived=True)
    return render_template("archive.html", page=_paginate(statement, 20), query=query, favorites=favorites)


@bp.route("/check", methods=["GET", "POST"])
@login_required
def check():
    tour_step = request.args.get("tour")
    if tour_step == "choose" and request.method == "GET":
        return render_template("check.html", kind=None, tour_step="choose")
    guided = tour_step == "mail"
    if guided and request.method == "GET":
        return render_template("check.html", kind="email", example=TOUR_EXAMPLE, private=True, tour_step="mail")
    kind = request.form.get("kind") if request.method == "POST" else request.args.get("kind", g.options.scanner)
    if guided:
        kind = "email"
    if kind not in KIND_LABELS:
        abort(400, description="Выберите вид проверки.")
    if request.method == "POST":
        prediction = request.form.get("prediction")
        if guided and prediction not in SEVERITY_LABELS:
            abort(400, description="Выберите уровень риска для учебного письма.")
        private = guided or request.form.get("private", "1" if g.options.private_checks else "0") == "1"
        try:
            if guided:
                # The exercise always uses the built-in text and never creates a history entry.
                value = TOUR_EXAMPLE
            elif kind in {"qr", "screenshot"}:
                image = request.files.get("image")
                if kind == "qr":
                    value = checks.decode_qr(image.read(checks.MAX_IMAGE_BYTES + 1) if image else b"")
                elif image:
                    value = ocr.read_screenshot(image.read(checks.MAX_IMAGE_BYTES + 1))
                else:
                    value = request.form.get("value", "")
            else:
                value = request.form.get("value", "")
            result = checks.run_check(kind, value)
        except ValueError as exc:
            flash(str(exc), "error")
            return render_template("check.html", kind=kind if kind in KIND_LABELS else "link", private=private), 400
        model = classify_email(result) if kind in {"email", "sms", "screenshot"} else None
        if kind == "password" or private:
            return render_template("check_result.html", record=None, result=result, private_kind=kind,
                                   decision=None if kind == "password" else decision.rank_actions(kind, result["severity"], model),
                                   local_ai=model, ai_available=False,
                                   tour_step="result" if guided else None, prediction=prediction if guided else None)
        # The list, alerts, archiving and detailed view should all use the same risk.
        risk = decision.rank_actions(kind, result["severity"], model)["level"] if model else result["severity"]
        record = CheckRecord(user_id=g.user.id, kind=kind, severity=risk,
                             display=result["display"], findings=result["findings"], score=result.get("score"),
                             local_ai=model)
        if personal.auto_archive(record.severity):
            record.archived_at = utcnow()
        db.session.add(record)
        db.session.flush()
        if record.severity == "high" and g.options.risk_alerts:
            location = "Архив" if record.archived_at else "История"
            notify(g.user.id, "Высокий риск", f"Проверка №{record.id} · {KIND_LABELS[kind]}. Раздел «{location}».")
        record_id = record.id
        db.session.commit()
        return redirect(url_for("main.check_detail", id=record_id))
    if "example" in request.args:
        from .fraud.examples import VALIDATION
        index = request.args.get("example", type=int)
        if kind != "email" or index is None or not 1 <= index <= len(VALIDATION):
            abort(404)
        return render_template("check.html", kind=kind, example=VALIDATION[index - 1][1], private=True)
    source = request.args.get("source")
    return render_template("check.html", kind=kind, source=source if source in {"Telegram", "WhatsApp"} else "")


def _history_query(archived=False):
    query = request.args.get("q", "").replace("\x00", "").strip()[:120]
    favorites = request.args.get("favorite") == "1"
    # History, archive and CSV do not need the full findings or long model responses.
    statement = select(CheckRecord).options(load_only(
        CheckRecord.id, CheckRecord.created_at, CheckRecord.archived_at, CheckRecord.kind,
        CheckRecord.severity, CheckRecord.score, CheckRecord.display, CheckRecord.note,
        CheckRecord.favorite, CheckRecord.disposition,
    )).where(CheckRecord.user_id == g.user.id)
    if archived:
        statement = statement.where(CheckRecord.archived_at.is_not(None))
    elif not favorites:
        statement = statement.where(CheckRecord.archived_at.is_(None))
    if favorites:
        statement = statement.where(CheckRecord.favorite.is_(True))
    if query:
        fold = func.casefold if db.engine.dialect.name == "sqlite" else func.lower
        statement = statement.where(or_(
            fold(CheckRecord.display).contains(query.casefold(), autoescape=True),
            fold(CheckRecord.note).contains(query.casefold(), autoescape=True),
            CheckRecord.kind.in_([kind for kind, name in KIND_LABELS.items() if query.casefold() in name.casefold()]),
        ))
    severity = request.args.get("risk", "")
    kind = request.args.get("kind", "")
    sort = request.args.get("sort", "new")
    if (severity and severity not in SEVERITY_LABELS) or (kind and kind not in KIND_LABELS):
        abort(400, description="Выберите доступный тип и уровень риска.")
    if kind:
        statement = statement.where(CheckRecord.kind == kind)
    if severity:
        statement = statement.where(CheckRecord.severity == severity)
    date = CheckRecord.archived_at if archived else CheckRecord.created_at
    risk = case((CheckRecord.severity == "high", 2), (CheckRecord.severity == "medium", 1), else_=0)
    orders = {"new": (date.desc(),), "old": (date.asc(),),
              "risk": (risk.desc(), date.desc()), "name": (CheckRecord.display.asc(), date.desc())}
    if sort not in orders:
        abort(400, description="Выберите порядок сортировки из списка.")
    tie_break = CheckRecord.id.asc() if sort == "old" else CheckRecord.id.desc()
    return statement.order_by(*orders[sort], tie_break), query, favorites


@bp.get("/history")
@login_required
def history():
    if request.args.get("tour") == "history":
        return _practice_record()
    statement, query, favorites = _history_query()
    return render_template("history.html", page=_paginate(statement, per_page=20),
                           query=query, favorites=favorites)


def _csv_cell(value):
    text = str(value)
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")) else text


@bp.get("/history/export")
@login_required
def history_export():
    statement, _, _ = _history_query(archived=request.args.get("archive") == "1")
    buffer = StringIO(newline="")
    writer = csv.writer(buffer, delimiter=";")
    writer.writerow(("Дата UTC", "Проверка", "Объект", "Риск", "Баллы", "Избранное", "Заметка"))
    for record in db.session.scalars(statement.execution_options(yield_per=200)):
        writer.writerow((record.created_at.isoformat(timespec="minutes"), KIND_LABELS[record.kind],
                         _csv_cell(record.display), SEVERITY_LABELS[record.severity],
                         record.score if record.score is not None else "", "Да" if record.favorite else "",
                         _csv_cell(record.note)))
    return Response("\ufeff" + buffer.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=cybersafe-history.csv"})


def _owned_check(id):
    return db.first_or_404(select(CheckRecord).where(CheckRecord.id == id, CheckRecord.user_id == g.user.id))


@bp.get("/history/<int(max=2147483647):id>")
@login_required
def check_detail(id):
    record = _owned_check(id)
    return render_template("check_result.html", record=record, result=None,
                           decision=None if record.kind == "password" else decision.rank_actions(record.kind, record.severity, record.local_ai),
                           ai_available=record.kind != "password" and ai.available(g.user))


@bp.post("/history/<int(max=2147483647):id>")
@login_required
def check_action(id):
    record = _owned_check(id)
    action = request.form.get("action")
    if action == "delete":
        db.session.delete(record)
        db.session.commit()
        flash("Запись удалена.", "success")
        return redirect(url_for("main.history"))
    if action in {"archive", "quarantine", "restore", "safe", "pending"}:
        if action in {"archive", "quarantine"}:
            record.archived_at = record.archived_at or utcnow()
            message = "Проверка перемещена в архив."
        elif action == "restore":
            record.archived_at = None
            message = "Проверка возвращена в историю."
        else:
            record.disposition = action
            message = "Вы отметили проверку как безопасную. Исходная оценка сохранена." if action == "safe" else "Метка снята."
        db.session.commit()
        flash(message, "success")
        origin = request.form.get("origin")
        if origin in {"archive", "history"}:
            return redirect(url_for("main." + origin, q=request.form.get("q", "")[:120] or None,
                                    favorite="1" if request.form.get("favorite") == "1" else None,
                                    **{key: request.form.get(key) or None for key in ("risk","kind","sort")}))
        if origin == "home":
            kind = request.form.get("filter", "all")
            return redirect(url_for("main.home", filter=kind if kind in dashboard.FILTERS else "all"))
        return redirect(url_for("main.check_detail", id=id))
    if action == "favorite":
        db.session.execute(update(CheckRecord).where(
            CheckRecord.id == id, CheckRecord.user_id == g.user.id
        ).values(favorite=~CheckRecord.favorite))
        flash("Избранное обновлено.", "success")
    elif action == "note":
        note = request.form.get("note", "").strip()
        if len(note) > 500 or "\x00" in note:
            abort(400, description="Заметка должна содержать до 500 символов.")
        record.note = note
        flash("Заметка сохранена." if note else "Заметка удалена.", "success")
    elif action == "ai" and record.kind != "password":
        if record.ai_advice:
            return redirect(url_for("main.check_detail", id=id))
        try:
            indicators = list(record.findings)
            if record.local_ai:
                indicators.extend("Локальная модель — " + driver for driver in record.local_ai.get("drivers", []))
            advice = ai.request_advice(g.user, KIND_LABELS[record.kind], SEVERITY_LABELS[record.severity],
                                       indicators)
        except ai.AiError as exc:
            flash(str(exc), "error")
        else:
            db.session.execute(update(CheckRecord).where(
                CheckRecord.id == id, CheckRecord.user_id == g.user.id
            ).values(ai_advice=advice))
    else:
        abort(400, description="Это действие недоступно для записи.")
    db.session.commit()
    return redirect(url_for("main.check_detail", id=id))


@bp.route("/learning", endpoint="learning", methods=["GET", "POST"])
@login_required
def learning_view():
    if request.args.get("tour") == "plan":
        if request.method != "GET":
            abort(405)
        return render_template("learning.html", section="plan", tour_step="plan",
                               checklist=learning.CHECKLIST, done=set(), rating=0, completed_points=0, quiz_points=0)
    section = request.args.get("section", "lessons")
    topic = request.args.get("topic", "general")
    if topic not in learning.TOPICS or section not in ("lessons", "plan", "tests", "progress"):
        abort(404)
    runs = []
    if section in {"tests", "progress"} or topic == "retry":
        runs = db.session.scalars(select(QuizRun).where(QuizRun.user_id == g.user.id)
            .order_by(QuizRun.created_at.desc(), QuizRun.id.desc()).limit(20 if section == "progress" else 1)).all()
    mistakes = set(runs[0].mistakes or []) if runs else set()
    questions = [q for q in learning.QUIZ if topic=="general" or q["topic"]==topic
                 or (topic=="retry" and q["id"] in mistakes)]
    graded = []
    status = 200
    if request.method == "POST":
        action = request.form.get("action")
        if action == "checklist":
            chosen = {item["id"] for item in learning.CHECKLIST} & set(request.form.getlist("items"))
            db.session.execute(select(User.id).where(User.id == g.user.id).with_for_update())
            db.session.execute(delete(ChecklistItem).where(ChecklistItem.user_id == g.user.id))
            db.session.add_all(ChecklistItem(user_id=g.user.id, item_id=item_id) for item_id in chosen)
            db.session.commit()
            flash("План защиты сохранён.", "success")
            return redirect(url_for("main.learning", section="plan"))
        if action != "quiz" or not questions:
            abort(400, description="Выберите доступный тест.")
    result_id = request.args.get("attempt", type=int)
    submitted = request.method == "POST"
    if submitted or (section == "tests" and result_id is not None):
        section = "tests"
        if submitted:
            answers = {q["id"]: request.form.get(q["id"]) for q in questions}
        else:
            # Keep just the latest selection in the signed session, never in a URL.
            previous = session.get("quiz_result", {})
            if (not runs or runs[0].id != result_id or runs[0].topic != topic
                    or previous.get("id") != result_id or previous.get("user") != g.user.id):
                return redirect(url_for("main.learning", section="progress"))
            answers = previous["answers"]
            questions = [q for q in learning.QUIZ if q["id"] in answers]
        for item in questions:
            answer = answers.get(item["id"])
            choices = item["choices"]
            if answer not in {str(i) for i in range(len(choices))}:
                flash("Ответьте на все вопросы.", "error")
                graded.clear()
                status = 400
                break
            correct = item["correct"]
            graded.append(dict(item, selected=choices[int(answer)], answer=choices[correct], correct=int(answer)==correct))
        if submitted and graded:
            mistakes = [q["id"] for q in graded if not q["correct"]]
            run = QuizRun(user_id=g.user.id, correct=len(graded)-len(mistakes), total=len(graded),
                          topic=topic, mistakes=mistakes)
            db.session.add(run)
            db.session.flush()
            run_id, uid = run.id, g.user.id
            db.session.commit()
            session["quiz_result"] = {"id": run_id, "user": uid, "answers": answers}
            return redirect(url_for("main.learning", section="tests", topic=topic, attempt=run_id,
                                    _anchor="quiz-result"), code=303)
    return render_template("learning.html", section=section, lessons=learning.LESSONS, topics=learning.TOPICS,
                           topic=topic, quiz=questions, graded=graded, runs=runs, mistakes=mistakes,
                           **_learning_progress()), status


@bp.route("/notifications", methods=["GET", "POST"])
@login_required
def notifications():
    scope = Notification.user_id == g.user.id
    if request.method == "POST":
        id = request.form.get("id", type=int)
        if request.form.get("action") == "all":
            db.session.execute(update(Notification).where(scope, Notification.is_read.is_(False)).values(is_read=True))
        elif id and 1 <= id <= 2147483647:
            entry = db.first_or_404(select(Notification).where(scope, Notification.id == id))
            entry.is_read = True
        else:
            abort(400, description="Выберите уведомление.")
        db.session.commit()
        return redirect(url_for("main.notifications"))
    statement = select(Notification).where(scope).order_by(Notification.created_at.desc(), Notification.id.desc())
    return render_template("notifications.html", page=_paginate(statement, per_page=20))


@bp.route("/account", methods=["GET", "POST"])
@login_required
def account():
    user = g.user
    if request.method == "POST":
        action = request.form.get("action")
        section = ACCOUNT_ACTIONS.get(action)
        if section is None:
            abort(400, description="Выберите действие.")
        try:
            if action == "profile":
                name = validate_name(request.form.get("name", ""))
                username = normalize_username(request.form.get("username", ""))
                user.name, user.username = name, username
            elif action in {"avatar", "remove_avatar", "scanner", "notifications", "interface"}:
                personal.change_options(action, request.form, request.files, KIND_LABELS)
            elif action == "layout":
                text_size = request.form.get("text_size")
                density = request.form.get("density")
                if text_size not in TEXT_SIZES or density not in DENSITIES:
                    raise ValueError("Выберите размер текста и плотность интерфейса.")
                user.text_size, user.density = text_size, density
            elif action == "preferences":
                start_page = request.form.get("start_page")
                if start_page not in start_pages(user.role):
                    raise ValueError("Выберите стартовый экран из списка.")
                user.start_page = start_page
                if "startup_only" not in request.form:
                    user.show_notification_badge = request.form.get("show_notification_badge") == "1"
            elif action == "device":
                set_device_retention(request.form.get("retention"))
            elif action == "send_confirmation" and not user.email_verified_at:
                register_attempt("verify_email", str(user.id))
                issue_code(user, "verify")
                flash("Код отправлен на вашу почту.", "success")
                return redirect(url_for("main.account", _anchor="email-confirmation"))
            elif action == "confirm_email" and not user.email_verified_at:
                if not consume_code(user.id, "verify", request.form.get("code", "").strip()):
                    db.session.commit()
                    raise ValueError("Код неверен, истёк или уже использован.")
                user.email_verified_at = utcnow()
                add_audit("email_verified")
                db.session.commit()
                flash("Почта подтверждена.", "success")
                return redirect(url_for("main.account", _anchor="email-confirmation"))
            elif action in {"change_email", "apply_email"}:
                register_attempt("change_email", str(user.id))
                user = db.session.scalar(select(User).where(User.id == user.id).with_for_update()
                                         .execution_options(populate_existing=True))
                if action == "change_email":
                    if not password_matches(user.password_hash, request.form.get("current_password", "")):
                        raise ValueError("Проверьте текущий пароль.")
                    recipient = normalize_email(request.form.get("email", ""))
                    addresses.send("change", recipient)
                    flash("Введите код, отправленный на новый адрес.", "success")
                    return redirect(url_for("main.account", _anchor="change-email"))
                recipient = addresses.verify("change", request.form.get("code", "").strip())
                user.email = recipient
                user.email_verified_at = utcnow()
                db.session.execute(delete(EmailCode).where(EmailCode.user_id == user.id))
                revoke_sessions(user.id, except_id=g.login_session.id)
                add_audit("email_changed")
                db.session.commit()
                session.pop("address_change", None)
                flash("Почта изменена. Остальные сеансы завершены.", "success")
                return redirect(url_for("main.account"))
            elif action == "password":
                register_attempt("profile_password", str(user.id))
                user = db.session.scalar(select(User).where(User.id == user.id).with_for_update()
                                         .execution_options(populate_existing=True))
                if not password_matches(user.password_hash, request.form.get("current_password", "")):
                    raise ValueError("Текущий пароль введён неверно.")
                password = new_password(request.form)
                user.password_hash = generate_password_hash(password)
                clear_reset_codes(user.id)
                revoke_sessions(user.id, except_id=g.login_session.id)
                add_audit("password_changed")
            elif action == "ai":
                user.ai_enabled = request.form.get("enabled") == "1"
            elif action == "test_ai":
                sample = checks.run_check("link", "http://example.org")
                advice = ai.request_advice(user, "Тестовая ссылка", SEVERITY_LABELS[sample["severity"]],
                                           sample["findings"])
                return _render_account(section, advice)
            else:
                abort(400, description="Выберите действие.")
            db.session.commit()
            flash("Изменения сохранены.", "success")
        except IntegrityError:
            db.session.rollback()
            flash("Эта почта уже занята." if action == "apply_email" else "Этот логин уже занят.", "error")
        except (ValueError, ai.AiError, MailError) as exc:
            db.session.rollback()
            flash(str(exc), "error")
        anchor = "email-confirmation" if action in {"send_confirmation", "confirm_email"} else None
        return redirect(url_for("main.account", section=section, _anchor=anchor))
    section = request.args.get("section", "profile")
    if section not in ACCOUNT_SECTIONS:
        abort(404)
    return _render_account(section)


@bp.get("/account/avatar/<version>")
@login_required
def avatar(version):
    if not g.options.avatar_version or g.options.avatar_version != version or not g.options.avatar:
        abort(404)
    return Response(g.options.avatar, mimetype="image/jpeg")


@bp.post("/account/theme")
@login_required
def account_theme():
    theme = request.form.get("theme")
    if theme not in THEMES:
        abort(400, description="Выберите тему из списка.")
    g.user.theme = theme
    db.session.commit()
    if request.accept_mimetypes.best == "application/json":
        return jsonify(theme=theme)
    return redirect(url_for("main.account", section="appearance"))


def _render_account(section, advice=None):
    config = current_app.config
    recipient, cooldown = addresses.pending("change") if section == "profile" else ("", 0)
    verify = db.session.get(EmailCode, (g.user.id, "verify")) if section == "profile" and not g.user.email_verified_at else None
    return render_template("account.html", recipient=recipient, cooldown=cooldown,
                           verify_cooldown=addresses.remaining(verify.issued_at if verify else None), section=section, sections=ACCOUNT_SECTIONS,
                           profile_stats=personal.stats() if section == "profile" else None,
                           ai_used=personal.ai_requests_today() if section == "integrations" else 0,
                           archive_levels=ARCHIVE_LEVELS,
                           themes=THEMES, text_sizes=TEXT_SIZES, densities=DENSITIES, start_pages=start_pages(g.user.role),
                           advice=advice, shared=bool(config["AI_API_KEY"]), model=config["AI_MODEL"],
                           device=device_profile(g.user.id) if section == "security" else None,
                           retentions=DEVICE_RETENTIONS,
                           provider=ai.PROVIDERS[config["AI_PROVIDER"]][0], ai_limit=config["AI_DAILY_LIMIT"],
                           can_test=ai.available(g.user), mail_ready=codes_ready())


@bp.route("/sessions", methods=["GET", "POST"])
@login_required
def sessions():
    scope = LoginSession.user_id == g.user.id
    if request.method == "POST":
        id = request.form.get("id", type=int)
        action = request.form.get("action")
        if action == "others":
            revoke_sessions(g.user.id, except_id=g.login_session.id)
        elif action == "revoke" and id and 1 <= id <= 2147483647:
            entry = db.first_or_404(select(LoginSession).where(scope, LoginSession.id == id))
            entry.revoked_at = entry.revoked_at or utcnow()
            if id == g.login_session.id:
                db.session.commit()
                session.clear()
                return redirect(url_for("auth.login"))
        else:
            abort(400, description="Выберите сеанс.")
        db.session.commit()
        flash("Сеансы завершены.", "success")
        return redirect(url_for("main.sessions"))
    statement = select(LoginSession).where(scope).order_by(LoginSession.created_at.desc(), LoginSession.id.desc())
    return render_template("sessions.html", page=_paginate(statement, per_page=25), now=utcnow())
