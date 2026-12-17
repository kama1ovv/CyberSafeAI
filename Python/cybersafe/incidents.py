from flask import Blueprint, Response, abort, flash, g, redirect, render_template, request, url_for

from .auth import login_required
from .models import Incident, IncidentNote, db

bp = Blueprint("incidents", __name__)

SCENARIOS = {
    "link": (
        "Открыл подозрительную ссылку",
        (
            "Закройте страницу и прекратите переписку. Не запускайте файлы, загруженные с этой страницы.",
            "Если скачали или запустили файл, выполните проверку встроенным антивирусом. Для рабочего устройства обратитесь в свою ИТ-службу.",
            "Проверьте, вводили ли данные и подтверждали ли платежи. Если да, откройте подходящий план ниже.",
        ),
    ),
    "credentials": (
        "Ввёл пароль или сообщил код",
        (
            "Откройте официальный сайт или приложение сервиса и смените пароль с доверенного устройства.",
            "Завершите незнакомые сеансы, проверьте номер и адрес для восстановления, затем включите двухфакторную защиту.",
            "Если этот пароль использовался повторно, поменяйте его и в других аккаунтах. Если код был банковским, сразу свяжитесь с банком.",
        ),
    ),
    "payment": (
        "Перевёл деньги или ввёл данные карты",
        (
            "Сразу свяжитесь с банком по официальному номеру. Сообщите о мошенничестве и уточните, как остановить операции и заблокировать карту.",
            "Сохраните переписку, время, сумму и подтверждение операции. Не удаляйте оригиналы перед обращением.",
            "Обратитесь в полицию. В Казахстане можно позвонить по номеру 102. Уточняйте статус обращения у банка и полиции.",
        ),
    ),
}


@bp.route("/incidents", methods=["GET", "POST"])
@login_required
def index():
    scenario = request.values.get("scenario", "link")
    if scenario not in SCENARIOS:
        abort(400, description="Выберите сценарий из списка.")
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        if not 1 <= len(title) <= 150 or not title.isprintable():
            abort(400, description="Введите название инцидента длиной до 150 символов.")
        incident = Incident(title=title, scenario=scenario, user_id=g.user.id)
        db.session.add(incident)
        db.session.flush()
        incident_id = incident.id
        db.session.commit()
        return redirect(url_for("incidents.detail", incident_id=incident_id))

    statement = db.select(Incident).where(Incident.user_id == g.user.id).order_by(
        Incident.created_at.desc(), Incident.id.desc(),
    )
    page = db.paginate(statement, per_page=15, max_per_page=15)
    return render_template("incidents.html", page=page, scenarios=SCENARIOS, scenario=scenario)


def _owned_incident(incident_id):
    return db.first_or_404(db.select(Incident).where(Incident.id == incident_id, Incident.user_id == g.user.id))


def _timeline(incident_id):
    return db.select(IncidentNote).where(IncidentNote.incident_id == incident_id).order_by(
        IncidentNote.created_at, IncidentNote.id,
    )


@bp.route("/incidents/<int(max=2147483647):incident_id>", methods=["GET", "POST"])
@login_required
def detail(incident_id):
    incident = _owned_incident(incident_id)
    if request.method == "POST":
        action = request.form.get("action")
        if action == "note":
            body = request.form.get("body", "").strip()
            if not 1 <= len(body) <= 4000 or "\x00" in body:
                abort(400, description="Введите заметку длиной до 4000 символов.")
            db.session.add(IncidentNote(incident_id=incident_id, body=body))
        elif action in {"close", "reopen"}:
            incident.closed = action == "close"
        elif action == "delete":
            db.session.delete(incident)
            db.session.commit()
            flash("Инцидент удалён.", "success")
            return redirect(url_for("incidents.index", scenario=incident.scenario))
        else:
            abort(400, description="Выберите действие.")
        db.session.commit()
        return redirect(url_for("incidents.detail", incident_id=incident_id))

    page = db.paginate(_timeline(incident_id), per_page=20, max_per_page=20)
    return render_template("incident_detail.html", incident=incident, page=page, scenario=SCENARIOS[incident.scenario])


@bp.get("/incidents/<int(max=2147483647):incident_id>/export")
@login_required
def export(incident_id):
    incident = _owned_incident(incident_id)
    lines = [f"Инцидент №{incident_id}: {incident.title}", SCENARIOS[incident.scenario][0],
             f"Создан: {incident.created_at:%d.%m.%Y %H:%M} UTC",
             "Статус: " + ("Закрыт" if incident.closed else "Открыт"), ""]
    for note in db.session.scalars(_timeline(incident_id)):
        lines.extend((f"{note.created_at:%d.%m.%Y %H:%M} UTC", note.body, ""))
    return Response("\n".join(lines), mimetype="text/plain", headers={
        "Content-Disposition": f'attachment; filename="incident-{incident_id}.txt"',
    })
