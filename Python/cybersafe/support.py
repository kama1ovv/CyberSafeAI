from datetime import timedelta

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, url_for
from sqlalchemy import case, func, update

from .ai import PROVIDERS
from .auth import password_matches, register_attempt, add_audit, login_required, notify, revoke_sessions, roles_required
from .checks import public_link
from .models import (
    AiProjectUsage, AuditLog, ChecklistItem, CheckRecord, Incident, LoginSession, Notification, QuizRun, Report,
    Ticket, TicketMessage, User, db, utcnow,
)
from .schema import report_domain


desk = Blueprint("desk", __name__)

TICKET_STATUSES = {"bot": "С ИИ", "open": "Открыто", "answered": "Есть ответ поддержки", "closed": "Закрыто"}
REPORT_STATUSES = {"new": "На рассмотрении", "reviewed": "Рассмотрена", "dismissed": "Отклонена"}
REPORT_PRIORITIES = {"urgent": "Срочный", "normal": "Обычный", "low": "Низкий"}
STAFF_ROLES = ("admin", "superadmin")


def _is_staff():
    return g.user.role in STAFF_ROLES


def _text(field):
    value = request.form.get(field, "").strip()
    if "\x00" in value:
        abort(400)
    return value


def _owners(items):
    ids = {item.user_id for item in items}
    if not ids:
        return {}
    users = db.session.scalars(db.select(User).where(User.id.in_(ids)))
    return {user.id: user for user in users}


def _page(statement, per_page=25):
    page_number = request.args.get("page", 1, type=int)
    if not 1 <= page_number <= 1_000_000:
        abort(404)
    return db.paginate(statement, page=page_number, per_page=per_page, error_out=False)


def _concurrent_change(endpoint, **params):
    db.session.rollback()
    flash("Данные уже изменились. Проверьте новый статус и повторите действие при необходимости.", "error")
    return redirect(url_for(endpoint, **params))


@desk.route("/support", methods=["GET", "POST"])
@login_required
def tickets():
    subject = body = ""
    check_id = request.args.get("check", type=int)
    if check_id and 0 < check_id <= 2147483647:
        check = db.first_or_404(db.select(CheckRecord).where(CheckRecord.id == check_id, CheckRecord.user_id == g.user.id))
        subject = f"Подозрительное сообщение · проверка №{check.id}"
        body = " ".join(check.findings)[:1200]
    if request.method == "POST":
        subject = _text("subject")
        body = _text("body")
        if not 1 <= len(subject) <= 150 or not 1 <= len(body) <= 5000:
            flash("Укажите тему до 150 символов и сообщение до 5000 символов.", "error")
        else:
            ticket = Ticket(user_id=g.user.id, subject=subject, status="open")
            db.session.add(ticket)
            db.session.flush()
            db.session.add(TicketMessage(ticket_id=ticket.id, author_id=g.user.id, body=body))
            ticket_id = ticket.id
            db.session.commit()
            flash("Обращение отправлено в поддержку.", "success")
            return redirect(url_for("desk.ticket", ticket_id=ticket_id))

    status = request.args.get("status", "")
    statement = db.select(Ticket)
    if _is_staff() and status == "open":
        statement = statement.order_by(Ticket.updated_at, Ticket.id)
    else:
        statement = statement.order_by(Ticket.updated_at.desc(), Ticket.id.desc())
    if not _is_staff():
        statement = statement.where(Ticket.user_id == g.user.id)
    else:
        statement = statement.where((Ticket.status != "bot") | (Ticket.user_id == g.user.id))
    if status in TICKET_STATUSES:
        statement = statement.where(Ticket.status == status)
    page = _page(statement)
    return render_template(
        "support_tickets.html", page=page, owners=_owners(page.items) if _is_staff() else {},
        staff=_is_staff(), statuses=TICKET_STATUSES, status=status, subject=subject, body=body,
    )


@desk.route("/support/<int(max=2147483647):ticket_id>", methods=["GET", "POST"])
@login_required
def ticket(ticket_id):
    statement = db.select(Ticket).where(Ticket.id == ticket_id)
    if not _is_staff():
        statement = statement.where(Ticket.user_id == g.user.id)
    item = db.session.scalar(statement)
    if item is None:
        abort(404)

    if item.status == "bot":
        if item.user_id != g.user.id:
            abort(404)
        return redirect(url_for("chat.index"))
    if request.method == "POST":
        action = _text("action")
        owner = item.user_id == g.user.id
        if action == "reply" and item.status != "closed":
            body = _text("body")
            if not 1 <= len(body) <= 5000:
                flash("Введите сообщение до 5000 символов.", "error")
                return redirect(url_for("desk.ticket", ticket_id=ticket_id))
            db.session.add(TicketMessage(ticket_id=item.id, author_id=g.user.id, body=body))
            next_status = "open" if owner else "answered"
            if not owner:
                notify(item.user_id, "Ответ поддержки", f"Поддержка ответила в обращении №{item.id}.")
        elif action == "close" and item.status != "closed":
            next_status = "closed"
            if not owner:
                notify(item.user_id, "Обращение закрыто", f"Поддержка закрыла обращение №{item.id}.")
            add_audit("ticket.close", f"Обращение №{item.id}")
        elif action == "reopen" and item.status == "closed":
            next_status = "open"
            if not owner:
                notify(item.user_id, "Обращение открыто", f"Поддержка открыла обращение №{item.id} повторно.")
            add_audit("ticket.reopen", f"Обращение №{item.id}")
        else:
            flash("Действие недоступно для текущего статуса.", "error")
            return redirect(url_for("desk.ticket", ticket_id=ticket_id))

        state = Ticket.status == "closed" if action == "reopen" else Ticket.status != "closed"
        changed = db.session.execute(
            update(Ticket).where(Ticket.id == ticket_id, state).values(status=next_status, updated_at=utcnow())
        ).rowcount
        if not changed:
            return _concurrent_change("desk.ticket", ticket_id=ticket_id)
        db.session.commit()
        flash("Обращение обновлено.", "success")
        return redirect(url_for("desk.ticket", ticket_id=ticket_id))

    if request.args.get("since"):
        return {"changed": request.args["since"] != item.updated_at.isoformat()}
    messages = db.session.execute(
        db.select(TicketMessage, User.name)
        .join(User, User.id == TicketMessage.author_id)
        .where(TicketMessage.ticket_id == item.id)
        .order_by(TicketMessage.created_at, TicketMessage.id)
    ).all()
    return render_template("support_ticket.html", ticket=item, messages=messages, statuses=TICKET_STATUSES)


@desk.route("/reports", methods=["GET", "POST"])
@login_required
def reports():
    submitted_url = details = ""
    check_id = request.args.get("check", type=int)
    if check_id and 0 < check_id <= 2147483647:
        check = db.first_or_404(db.select(CheckRecord).where(CheckRecord.id == check_id, CheckRecord.user_id == g.user.id))
        if check.kind == "link":
            submitted_url = "https://" + check.display
        details = f"Проверка №{check.id}. " + " ".join(check.findings)[:800]
    if request.method == "POST":
        submitted_url = _text("url")
        details = _text("details")
        try:
            if len(submitted_url) > 2048 or len(details) > 2000:
                raise ValueError("Укажите ссылку до 2048 символов и комментарий до 2000 символов.")
            url = public_link(submitted_url)
            if len(url) > 2048:
                raise ValueError("Адрес ссылки после обработки превышает 2048 символов.")
        except ValueError as exc:
            flash(str(exc), "error")
        else:
            db.session.add(Report(user_id=g.user.id, url=url, domain=report_domain(url), details=details, status="new"))
            db.session.commit()
            flash("Жалоба передана на рассмотрение.", "success")
            return redirect(url_for("desk.reports"))

    status = request.args.get("status", "")
    staff = _is_staff()
    statement = db.select(Report)
    selected = request.args.get("report", type=int) if staff else None
    if selected is not None:
        if not 1 <= selected <= 2147483647:
            abort(404)
        statement = statement.where(Report.id == selected)
    priority = assignee = domain = ""
    team = {}
    if staff:
        priority = request.args.get("priority", "")
        assignee = request.args.get("assignee", "")
        domain = request.args.get("domain", "").strip().casefold()
        if "\x00" in domain or len(domain) > 254:
            abort(400, description="Введите корректный домен.")
        if domain:
            statement = statement.where(Report.domain == domain)
        if priority in REPORT_PRIORITIES:
            statement = statement.where(Report.priority == priority)
        if assignee in {"mine", "unassigned"}:
            assigned_id = g.user.id if assignee == "mine" else None
            statement = statement.where(Report.assigned_to_id == assigned_id)
        team = {user.id: user.name for user in db.session.scalars(db.select(User).where(
            User.role.in_(STAFF_ROLES), User.active.is_(True),
        ).order_by(User.name, User.id))}
        statement = statement.order_by(Report.status != "new", case(
            (Report.priority == "urgent", 0), (Report.priority == "normal", 1), else_=2,
        ))
    else:
        statement = statement.where(Report.user_id == g.user.id)
    if status in REPORT_STATUSES:
        statement = statement.where(Report.status == status)
    page = _page(statement.order_by(Report.updated_at.desc(), Report.id.desc()))
    return render_template(
        "support_reports.html", page=page, owners=_owners(page.items) if _is_staff() else {},
        selected=selected, staff=staff, statuses=REPORT_STATUSES, status=status, submitted_url=submitted_url, details=details,
        priorities=REPORT_PRIORITIES, priority=priority, domain=domain, assignee=assignee, team=team,
    )


@desk.post("/reports/<int(max=2147483647):report_id>/status")
@roles_required(*STAFF_ROLES)
def report_status(report_id):
    item = db.session.get(Report, report_id)
    if item is None:
        abort(404)

    status = _text("status")
    if status not in REPORT_STATUSES:
        abort(400)
    priority = request.form.get("priority", item.priority)
    if priority not in REPORT_PRIORITIES:
        abort(400, description="Выберите приоритет из списка.")
    assigned = item.assigned_to_id
    if "assigned_to" in request.form:
        value = request.form.get("assigned_to", "")
        assigned = request.form.get("assigned_to", type=int) if value else None
        if value and (assigned is None or not 1 <= assigned <= 2147483647 or not db.session.scalar(
            db.select(User.id).where(User.id == assigned, User.role.in_(STAFF_ROLES), User.active.is_(True))
        )):
            abort(400, description="Выберите действующего сотрудника поддержки.")
    if (status, priority, assigned) != (item.status, item.priority, item.assigned_to_id):
        previous_status = item.status
        changed = db.session.execute(
            update(Report).where(Report.id == report_id, Report.status == item.status,
                                 Report.priority == item.priority, Report.assigned_to_id == item.assigned_to_id)
            .values(status=status, priority=priority, assigned_to_id=assigned, updated_at=utcnow())
        ).rowcount
        if not changed:
            return _concurrent_change("desk.reports")
        if status != previous_status:
            new_label = REPORT_STATUSES[status]
            notify(item.user_id, "Статус жалобы изменён", f"Жалоба №{item.id} — {new_label.lower()}.")
        assignee_label = f"№{assigned}" if assigned else "Без исполнителя"
        add_audit("report.update", f"Жалоба №{item.id} · {REPORT_STATUSES[status]} · {REPORT_PRIORITIES[priority]} · {assignee_label}")
        db.session.commit()
        flash("Жалоба обновлена.", "success")
    return redirect(url_for("desk.reports", **_filters("status", "priority", "assignee", "domain", "report", "page")))


def _filters(*keys):
    return {k: request.args[k] for k in keys if request.args.get(k)}


@desk.get("/admin")
@roles_required(*STAFF_ROLES)
def dashboard():
    # Aggregate counts together. Drafts with the bot never appear in staff queues.
    def count(model, *conditions):
        return db.select(func.count()).select_from(model).where(*conditions).scalar_subquery()

    opened = Ticket.status == "open"
    pending = Report.status == "new"
    totals = db.session.execute(db.select(
        count(Ticket, opened).label("tickets"),
        count(Report, pending).label("reports"),
        count(Report, pending, Report.priority == "urgent").label("urgent"),
        count(Report, pending, Report.assigned_to_id == g.user.id).label("mine"),
        count(User, User.active.is_(True)).label("active"),
        count(CheckRecord).label("checks"),
        count(CheckRecord, CheckRecord.severity == "high").label("high"),
        count(CheckRecord, CheckRecord.severity == "medium").label("medium"),
    )).one()
    waiting = db.session.execute(db.select(Ticket.id, Ticket.subject, Ticket.updated_at, User.name)
        .join(User, Ticket.user_id == User.id).where(opened)
        .order_by(Ticket.updated_at, Ticket.id).limit(4)).all()
    reports = db.session.execute(db.select(Report.id, Report.domain, Report.priority, Report.created_at)
        .where(pending).order_by(case((Report.priority == "urgent", 0), (Report.priority == "normal", 1), else_=2),
                                 Report.created_at, Report.id).limit(4)).all()
    return render_template("admin_dashboard.html", totals=totals, waiting=waiting, reports=reports,
                           priorities=REPORT_PRIORITIES)


@desk.get("/admin/domains")
@roles_required(*STAFF_ROLES)
def domains():
    count = func.count(Report.id)
    latest = func.max(Report.created_at)
    statement = db.select(Report.domain, count.label("total"), latest.label("latest")).where(
        Report.domain.is_not(None),
    ).group_by(Report.domain).having(count > 1).order_by(count.desc(), latest.desc(), Report.domain)
    page = request.args.get("page", 1, type=int)
    if not 1 <= page <= 100_000:
        abort(404)
    rows = db.session.execute(statement.limit(31).offset((page - 1) * 30)).all()
    return render_template("admin_domains.html", rows=rows[:30], page=page, has_next=len(rows) > 30)


@desk.get("/admin/ai")
@roles_required("superadmin")
def ai_quota():
    config = current_app.config
    today = utcnow().date()
    first = today - timedelta(days=13)
    usage = dict(db.session.execute(db.select(AiProjectUsage.day, AiProjectUsage.count).where(
        AiProjectUsage.day >= first, AiProjectUsage.day <= today,
    )).all())
    days = [(today - timedelta(days=offset), usage.get(today - timedelta(days=offset), 0)) for offset in range(14)]
    return render_template("admin_ai.html", days=days, project_limit=config["AI_PROJECT_DAILY_LIMIT"],
                           user_limit=config["AI_DAILY_LIMIT"], provider=PROVIDERS[config["AI_PROVIDER"]][0],
                           configured=bool(config["AI_API_KEY"]))


@desk.get("/admin/data")
@roles_required("superadmin")
def data_overview():
    from .snapshot_views import TABLES
    tables = [(label, db.metadata.tables[name]) for name, (label, _) in TABLES.items()]
    statement = db.select(*(db.select(func.count()).select_from(model).scalar_subquery() for _, model in tables))
    totals = db.session.execute(statement).one()
    backend = {"sqlite": "SQLite", "postgresql": "PostgreSQL"}[db.engine.dialect.name]
    return render_template("admin_data.html", backend=backend, counts=zip((label for label, _ in tables), totals))


@desk.get("/admin/users")
@roles_required(*STAFF_ROLES)
def users():
    query = request.args.get("q", "").strip()[:150]
    if "\x00" in query:
        abort(400, description="Поисковый запрос содержит недопустимый символ.")
    role = request.args.get("role", "")
    state = request.args.get("state", "")
    states = {"active": User.active.is_(True), "blocked": User.active.is_(False),
              "unverified": User.email_verified_at.is_(None)}
    if role not in ("", "user", "admin", "superadmin") or (state and state not in states):
        abort(400, description="Проверьте фильтры аккаунтов.")
    statement = db.select(User).order_by(User.created_at.desc(), User.id.desc())
    if role:
        statement = statement.where(User.role == role)
    if state:
        statement = statement.where(states[state])
    if query:
        if db.engine.dialect.name == "sqlite":
            name_match = func.casefold(User.name).contains(query.casefold(), autoescape=True)
        else:
            name_match = func.lower(User.name).contains(query.lower(), autoescape=True)
        email_match = User.email.contains(query.lower(), autoescape=True)
        statement = statement.where(name_match | email_match | User.username.contains(query.lower(), autoescape=True))
    page = _page(statement)
    return render_template("admin_users.html", page=page, query=query, role=role, state=state,
                           can_manage=g.user.role == "superadmin")


@desk.post("/admin/users/<int(max=2147483647):user_id>")
@roles_required("superadmin")
def update_user(user_id):
    user = db.session.get(User, user_id)
    if user is None:
        abort(404)
    if user.id == g.user.id:
        abort(403)

    action = _text("action")
    statement = update(User).where(User.id == user_id, User.role == user.role)
    if action == "role":
        role = _text("role")
        if role not in ("user", "admin", "superadmin"):
            abort(400)
        if user.role == role:
            return redirect(url_for("desk.users", **_filters("q", "state", "role", "page")))
        privileged = "superadmin" in (role, user.role)
        if privileged:
            register_attempt("manage_superadmin", str(g.user.id))
            # Serialise competing promotions/demotions, including mutual demotion.
            admins = db.session.scalars(db.select(User).where(
                User.role == "superadmin", User.active.is_(True)
            ).order_by(User.id).with_for_update().execution_options(populate_existing=True)).all()
            if g.user not in admins:
                abort(403)
            if not password_matches(g.user.password_hash, request.form.get("current_password", "")):
                flash("Введите свой текущий пароль для смены прав суперадминистратора.", "error")
                return redirect(url_for("desk.users", **_filters("q", "state", "role", "page")))
            if role == "superadmin":
                statement = statement.where(User.active.is_(True), User.email_verified_at.is_not(None))
            if user.role == "superadmin" and len(admins) < 2:
                abort(403)
            statement = statement.where(db.select(User.id).where(
                User.id == g.user.id, User.role == "superadmin", User.active.is_(True)).exists())
        changed = db.session.execute(statement.values(role=role)).rowcount
        if not changed:
            return _concurrent_change("desk.users")
        if privileged:
            revoke_sessions(user_id)
        label = {"user": "пользователь", "admin": "сотрудник поддержки", "superadmin": "суперадминистратор"}[role]
        add_audit("user.role", f"Аккаунт №{user.id}, роль — {label}")
        notify(user.id, "Роль обновлена", f"Новая роль — {label}.")
    elif action in ("disable", "enable"):
        if user.role == "superadmin":
            abort(403)
        active = action == "enable"
        if user.active == active:
            return redirect(url_for("desk.users", **_filters("q", "state", "role", "page")))
        changed = db.session.execute(statement.where(User.active == user.active).values(active=active)).rowcount
        if not changed:
            return _concurrent_change("desk.users")
        if not active:
            revoke_sessions(user.id)
        add_audit(f"user.{action}", f"Аккаунт №{user.id}")
    else:
        abort(400)

    db.session.commit()
    flash("Аккаунт обновлён.", "success")
    return redirect(url_for("desk.users", **_filters("q", "state", "role", "page")))


@desk.get("/admin/audit")
@roles_required("superadmin")
def audit():
    statement = db.select(AuditLog).order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
    page = _page(statement, per_page=40)
    ids = {item.actor_id for item in page.items if item.actor_id is not None}
    actors = db.session.scalars(db.select(User).where(User.id.in_(ids))) if ids else ()
    return render_template("admin_audit.html", page=page, actors={user.id: user for user in actors})
