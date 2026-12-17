"""Personal dashboard. Aggregate in SQL and fetch only the visible cards."""
from datetime import date, timedelta

from flask import Response, abort, g, render_template, request
from sqlalchemy import func, literal, select, union_all

from . import learning
from .models import CheckRecord as Check, ChecklistItem, QuizRun, db, utcnow

FILTERS = {"all": "Все", "link": "Ссылки", "sms": "SMS", "screenshot": "Мессенджеры", "email": "Почта"}
WEEKDAYS = ("Пн", "Вт", "Ср", "Чт", "Пт", "Сб", "Вс")


PERIODS = {"week": "7 дней", "month": "30 дней", "year": "12 месяцев"}


def _curve(values, maximum):
    step = 288 / (len(values) - 1)
    points = [(round(10 + step*i, 2), round(118 - 104*n / maximum, 2)) for i, n in enumerate(values)]
    path = "M10 " + str(points[0][1])
    for (x, y), (xx, yy) in zip(points, points[1:]):
        path += f" C{x+step/2:.2f} {y} {xx-step/2:.2f} {yy} {xx} {yy}"
    return dict(points=points, path=path)


def summary(*, with_rating=False):
    kind = request.args.get("filter", "all")
    if kind not in FILTERS:
        abort(404)
    scope = [Check.user_id == g.user.id]
    if kind != "all":
        scope.append(Check.kind == kind)
    period = request.args.get("period", "week")
    if period not in PERIODS:
        abort(404)
    generated_at = utcnow()
    today = generated_at.date()
    if period == "year":
        first = today.year * 12 + today.month - 12
        days = [date(i//12, i%12+1, 1) for i in range(first, first+12)]
        bucket = func.to_char(Check.created_at, 'YYYY-MM-01') if db.engine.dialect.name == 'postgresql' else func.strftime('%Y-%m-01', Check.created_at)
        labels = [d.strftime("%m") for d in days]
    else:
        days = [today - timedelta(days=n) for n in reversed(range(7 if period=="week" else 30))]
        bucket = func.date(Check.created_at)
        labels = [WEEKDAYS[d.weekday()] if period=="week" else d.strftime("%d") for d in days]
    if request.endpoint != "main.home":
        scope.extend((Check.created_at >= days[0], Check.created_at < today + timedelta(days=1)))
    risk = Check.severity.in_(("medium", "high"))
    archived = Check.archived_at.is_not(None)
    alert = risk & ~archived & (Check.disposition == "pending")
    count = func.count(Check.id)
    # Combine lifetime/period counters and date buckets in one round trip.
    totals_query = select(
        count.label("total"), count.filter(Check.kind=="link").label("links"),
        count.filter(archived).label("archived"), count.filter(alert).label("active"),
        count.filter(Check.severity=="high").label("high"),
    ).where(*scope).cte("totals")
    buckets = select(bucket.label("day"), count.label("checks"), count.filter(risk).label("flagged")).where(
        *scope, Check.created_at >= days[0]).group_by(bucket).cte("buckets")
    source = totals_query.outerjoin(buckets, literal(True))
    stats_query = select(totals_query, buckets)
    if with_rating:
        # Fetch only the counters, without loading the quiz or individual tasks.
        completed = select(func.count(ChecklistItem.item_id.distinct())).where(
            ChecklistItem.user_id == g.user.id,
            ChecklistItem.item_id.in_([item["id"] for item in learning.CHECKLIST]),
        ).scalar_subquery()
        latest = select(QuizRun.correct, QuizRun.total.label("quiz_size")).where(
            QuizRun.user_id == g.user.id, QuizRun.topic == "general",
        ).order_by(QuizRun.created_at.desc(), QuizRun.id.desc()).limit(1).subquery()
        source = source.outerjoin(latest, literal(True))
        stats_query = stats_query.add_columns(completed.label("completed"), latest)
    stats = db.session.execute(stats_query.select_from(source)).all()
    totals = stats[0]
    series = {str(r.day): (r.checks, r.flagged) for r in stats if r.day is not None}
    rows = [(d, label, *series.get(str(d), (0, 0))) for d,label in zip(days,labels)]
    maximum = max(2, *(r[2] for r in rows))
    return dict(period=period, periods=PERIODS, generated_at=generated_at, today=today, filters=FILTERS, kind=kind, scope=scope, totals=totals, alert=alert,
                archived=archived, days=rows, maximum=maximum,
                checks=_curve([row[2] for row in rows], maximum),
                risks=_curve([row[3] for row in rows], maximum))


def overview(analytics=False):
    data = summary(with_rating=True)
    totals = data["totals"]
    rating = sum(learning.rating_points(totals.completed, totals.correct, totals.quiz_size))
    if not analytics:
        cards = select(Check.id, Check.display, Check.kind, Check.severity, Check.created_at, Check.archived_at).where(
            *data["scope"]).order_by(Check.created_at.desc(), Check.id.desc())
        # One round trip to Neon, with independent limits for each widget.
        subsets = {"alerts": cards.where(data["alert"]).limit(3),
                   "stack": cards.where(data["archived"]).order_by(None).order_by(
                       Check.archived_at.desc(), Check.id.desc()).limit(3),
                   "recent": cards.where(~data["archived"]).limit(4)}
        combined = union_all(*(select(literal(key).label("widget"), query.subquery())
                               for key, query in subsets.items())).subquery()
        data.update({key: [] for key in subsets})
        for row in db.session.execute(select(combined).order_by(
                func.coalesce(combined.c.archived_at, combined.c.created_at).desc(), combined.c.id.desc())):
            data[row.widget].append(row)
    tour = "analytics" if analytics and request.args.get("tour") == "analytics" else None
    return render_template("home.html", **data, analytics=analytics, rating=rating, tour_step=tour)


def report_text(progress, data=None):
    data = data or summary()
    t = data["totals"]
    lines = ["CyberSafe AI · Личный отчёт", data["generated_at"].strftime("%d.%m.%Y %H:%M UTC"),
             "Выборка — " + FILTERS[data["kind"]] + " · " + PERIODS[data["period"]], f'Рейтинг защиты — {progress["rating"]}/100',
             f"Всего проверок — {t.total}", f"Высокий риск — {t.high}",
             f"В архиве — {t.archived}", "", "Дата UTC · проверки · средний и высокий риск"]
    lines.extend(f"{str(d)[:7] if data['period']=='year' else d} · {total} · {risk}" for d, _, total, risk in data["days"])
    lines.extend(["", "Осталось в плане защиты"])
    lines.extend(item["title"] for item in progress["checklist"]
                 if item["id"] not in progress["done"])
    return "\n".join(lines)


def report(progress):
    return Response("\ufeff" + report_text(progress), mimetype="text/plain",
                    headers={"Content-Disposition": "attachment; filename=cybersafe-report.txt"})
