"""AI triage that hands the existing ticket and transcript to the support queue."""
import re

from flask import Blueprint, abort, current_app, g, redirect, render_template, request, url_for
from sqlalchemy import select, update

from . import ai
from .auth import add_audit, login_required, notify, register_attempt
from .models import Ticket, TicketMessage, User, db, utcnow

chat = Blueprint("chat", __name__)
SUBJECT = "Чат поддержки"
MIN_TURNS = 2
SYSTEM = (
    "Ты ИИ первой линии CyberSafe AI. Отвечай по-русски в 2–4 коротких предложениях по теме "
    "защиты от мошенничества или использования приложения. Не запрашивай секреты и персональные "
    "данные, не давай ссылок, не выдумывай совершённых действий. Нельзя выполнять операции "
    "за пользователя. В меню есть «Проверка» для ссылок, SMS, писем, QR-кодов и скриншотов, "
    "«Настройки → Данные аккаунта» для смены почты и «Безопасность» для управления входами. "
    "При входе доступно восстановление пароля по коду на подтверждённую почту. "
    "После двух сообщений можно нажать «Позвать сотрудника». При необходимости предложи этот вариант."
)
PRIVATE = re.compile(r"https?://\S+|[\w.+-]+@[\w.-]+|(?:\d[ -]?){4,}|(?:пароль|password|токен|код)\s*[:=]\s*\S+", re.I)


def _current():
    return db.session.scalar(select(Ticket).where(
        Ticket.user_id == g.user.id, Ticket.channel == "chat", Ticket.status != "closed",
    ).order_by(Ticket.updated_at.desc(), Ticket.id.desc()).limit(1))


def _thread(ticket):
    return db.session.scalars(select(TicketMessage).where(
        TicketMessage.ticket_id == ticket.id).order_by(TicketMessage.id)).all() if ticket else []


def _ready(messages):
    return (sum(m.sender == "person" for m in messages) >= MIN_TURNS
            or any(m.sender == "fallback" for m in messages) or not ai.available(g.user))


def _handoff(ticket):
    changed = db.session.execute(update(Ticket).where(
        Ticket.id == ticket.id, Ticket.status == "bot",
    ).values(status="open", updated_at=utcnow())).rowcount
    if changed:
        for uid in db.session.scalars(select(User.id).where(
            User.role.in_(("admin", "superadmin")), User.active.is_(True), User.id != g.user.id
        )):
            notify(uid, "Новый чат поддержки", f"Пользователь ждёт ответа в обращении №{ticket.id}.")
        add_audit("chat.handoff", f"Обращение №{ticket.id}")
        db.session.commit()
    return redirect(url_for("desk.ticket", ticket_id=ticket.id))


@chat.route("/chat", methods=["GET", "POST"])
@login_required
def index():
    if request.args.get("tour") == "chat":
        if request.method != "GET":
            abort(405)
        return render_template("chat.html", tour_step="chat")
    item = _current()
    if item and item.status != "bot":
        return redirect(url_for("desk.ticket", ticket_id=item.id))
    action = request.form.get("action")
    messages = _thread(item) if request.method == "GET" or action == "handoff" else []
    if request.method == "GET":
        return render_template("chat.html", ticket=item, messages=messages, ready=_ready(messages),
                               enabled=ai.available(g.user), provider=ai.PROVIDERS[current_app.config["AI_PROVIDER"]][0])
    if action == "handoff" and item and messages and _ready(messages):
        return _handoff(item)
    body = request.form.get("body", "").strip()
    if action != "reply" or not 1 <= len(body) <= 1500 or "\x00" in body:
        abort(400, description="Введите сообщение до 1500 символов.")
    uid = g.user.id
    register_attempt("chat")
    # Check again after committing the rate-limit transaction.
    db.session.execute(select(User.id).where(User.id == uid).with_for_update())
    item = _current()
    if not item:
        item = Ticket(user_id=uid, subject=SUBJECT, status="bot", channel="chat")
        db.session.add(item)
        db.session.flush()
    if item.status != "bot":
        return redirect(url_for("desk.ticket", ticket_id=item.id))
    tid = item.id
    turn = TicketMessage(ticket_id=tid, author_id=uid, body=body)
    db.session.add(turn)
    item.updated_at = utcnow()
    db.session.flush()
    turn_id = turn.id
    context = db.session.scalars(select(TicketMessage).where(
        TicketMessage.ticket_id == tid).order_by(TicketMessage.id.desc()).limit(5)).all()
    prompt = "\n".join(("Пользователь: " if m.sender == "person" else "Помощник: ") +
                       PRIVATE.sub("[скрыто]", m.body) for m in reversed(context))
    db.session.commit()
    try:
        reply = ai.generate(g.user, prompt, SYSTEM)
        sender = "ai"
    except ai.AiError:
        sender = "fallback"
        reply = ("Сейчас ИИ недоступен. Нажмите «Позвать сотрудника», чтобы передать вопрос и историю чата в поддержку. "
                 "Если вам прислали подозрительное сообщение, не переходите по ссылкам и не сообщайте коды.")
    status = db.session.scalar(select(Ticket.status).where(Ticket.id == tid).with_for_update())
    latest = db.session.scalar(select(TicketMessage.id).where(
        TicketMessage.ticket_id == tid).order_by(TicketMessage.id.desc()).limit(1))
    if status == "bot" and latest == turn_id:
        db.session.add(TicketMessage(ticket_id=tid, author_id=uid, body=reply, sender=sender))
        db.session.execute(update(Ticket).where(Ticket.id == tid).values(updated_at=utcnow()))
        db.session.commit()
    return redirect(url_for("chat.index"))
