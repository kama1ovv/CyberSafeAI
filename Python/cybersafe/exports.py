"""Previews, local downloads and opt-in mail delivery of personal results."""
from html import escape

from flask import Response, abort, flash, g, redirect, render_template, request

from . import KIND_LABELS, SEVERITY_LABELS, decision, mail
from .auth import normalize_email, register_attempt


def result_text(record, ranking=None):
    ranking = ranking or decision.rank_actions(record.kind, record.severity, record.local_ai)
    lines = ["CyberSafe AI · Результат проверки", record.created_at.strftime("%d.%m.%Y %H:%M UTC"),
             KIND_LABELS[record.kind], "Итоговый риск — " + SEVERITY_LABELS[ranking["level"]].lower(),
             "Риск по правилам — " + SEVERITY_LABELS[ranking["rule_level"]].lower()]
    if record.score is not None:
        lines.append(f"Баллы по правилам — {record.score} из 10")
    if record.local_ai:
        lines += ["", "Локальный ИИ", f"{record.local_ai['score']} из 100 · {record.local_ai['label']}",
                  *record.local_ai.get("drivers", []), record.local_ai["explanation"]]
    lines.extend(["", "Признаки", *record.findings])
    lines.extend(["", "Рекомендация при исходных весах", ranking["options"][0]["label"],
                  ranking["options"][0]["reason"], "", "Метод взвешенной суммы"])
    lines += [f"{item['label']} — {item['weight']}%" for item in ranking["criteria"]]
    lines += [f"{item['score']:.2f} из 5 · {item['label']}" for item in ranking["options"]]
    return "\n".join(lines)


def deliver(text, title, stem, back, *, email, series=None, monthly=False):
    if request.method == "GET" and "format" in request.args:
        fmt = request.args["format"]
        if fmt == "pdf":
            from .formats import pdf
            content, mime = pdf(text, title), "application/pdf"
        elif fmt == "xlsx":
            from .formats import spreadsheet
            content = spreadsheet(text, series, monthly)
            mime = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        elif fmt == "txt":
            content, mime = "\ufeff" + text, "text/plain"
        elif fmt == "html":
            content = ('<!doctype html><html lang="ru"><meta charset="utf-8"><title>' + escape(title)
                       + '</title><style>body{max-width:760px;margin:50px auto;padding:20px;font:16px/1.6 system-ui}'
                         'pre{white-space:pre-wrap;font:inherit}</style><pre>' + escape(text) + '</pre></html>')
            mime = "text/html"
        else:
            abort(400, description="Выберите PDF, Excel, TXT или HTML.")
        return Response(content, mimetype=mime, headers={"Content-Disposition": f"attachment; filename={stem}.{fmt}"})

    if request.method == "POST":
        try:
            recipient = normalize_email(request.form.get("email", ""))
            if not g.user.email_verified_at or recipient != normalize_email(g.user.email):
                raise ValueError("Укажите подтверждённую почту своего профиля.")
            if not mail.mail_ready():
                raise mail.MailError("Почтовый сервис не настроен.")
            register_attempt("send_result", str(g.user.id))
            mail.send_message(recipient, "CyberSafe AI — " + title, text, **email)
        except (ValueError, mail.MailError) as exc:
            flash(str(exc), "error")
        else:
            flash("Почтовый сервис принял письмо. Проверьте входящие и папку «Спам».", "success")
        return redirect(request.full_path.rstrip("?"), code=303)
    return render_template("export.html", title=title, preview=text, back=back,
                           mail_ready=mail.mail_ready(), selection=request.args.get("filter"))
