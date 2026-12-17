import re
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import timedelta
from io import BytesIO, StringIO
from pathlib import Path
from unittest.mock import patch

import httpx
import zxingcpp
from PIL import Image

from cybersafe import create_app
from cybersafe.cli import _check_services
from cybersafe.learning import CHECKLIST, QUIZ
from cybersafe.models import (AddressChallenge, Ticket, TicketMessage, AiProjectUsage, AiUsage, CheckRecord, DeviceProfile, EmailCode, IncidentNote,
                              LoginSession, Notification, Report, User, db, utcnow)
from cybersafe.snapshot import Snapshot


class CyberSafeFlows(unittest.TestCase):
    password = "Frost!River7-Lantern"

    def setUp(self):
        storage = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.dict("os.environ", {"CYBERSAFE_INSTANCE_DIR": storage}))
        self.config = {
            "TESTING": True,
            "SECRET_KEY": "a-test-secret-only-consumed-by-testing",
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{Path(storage, 'test.sqlite3').as_posix()}",
            "AI_API_KEY": "",
            "SMTP_HOST": "",
            "SMTP_FROM": "",
        }
        self.app = create_app(self.config)
        self.addCleanup(self.dispose_app, self.app)
        self.client = self.app.test_client()

    @staticmethod
    def dispose_app(app):
        with app.app_context():
            db.engine.dispose()

    def post(self, client, path, fields, *, form=None, follow=False):
        html = client.get(form or path).get_data(as_text=True)
        csrf = re.search(r'name="csrf_token" value="([^"]+)"', html)
        self.assertIsNotNone(csrf, path)
        return client.post(path, data={"csrf_token": csrf[1], **fields}, follow_redirects=follow)

    def register(self, client, email):
        self.app.config.update(SMTP_HOST="smtp.example.org", SMTP_FROM="sender@example.org")
        with patch("cybersafe.addresses._send_code") as send:
            self.post(client, "/register", {"action": "send", "email": email})
            code = send.call_args.args[2]
        result = self.post(client, "/register", {
            "name": "Проверка", "username": email.split("@")[0], "code": code,
            "password": self.password, "confirm_password": self.password,
        })
        self.assertEqual(result.status_code, 302)
        self.assertTrue(result.headers["Location"].endswith("/login"))

    def login(self, client, email, password=None):
        result = self.post(client, "/login", {"identity": email, "password": password or self.password})
        self.assertEqual(result.status_code, 302)

    def create_check(self, kind, value):
        return self.post(self.client, "/check", {"kind": kind, "value": value}, follow=True)

    def test_tour_only_on_first_successful_login_per_account(self):
        self.register(self.client, "learner@example.org")
        self.assertNotIn("data-auto", self.client.get("/login").text)
        failed = self.post(self.client, "/login", {"identity": "learner", "password": "wrong"})
        self.assertIn("Не удалось войти", failed.text)
        self.assertNotIn("data-auto", failed.text)
        other_device = self.app.test_client()
        self.login(other_device, "learner")
        self.assertIn("data-auto", other_device.get("/").text)
        self.assertNotIn("data-auto", other_device.get("/").text)
        self.login(self.client, "learner")
        self.assertNotIn("data-auto", self.client.get("/").text)
        self.post(self.client, "/logout", {}, form="/")
        self.register(self.client, "second@example.org")
        self.login(self.client, "second")
        self.assertIn("data-auto", self.client.get("/").text)

    def test_guided_check_is_real_private_and_replayable(self):
        from cybersafe.main import TOUR_EXAMPLE
        self.register(self.client, "learner@example.org")
        self.login(self.client, "learner")
        self.client.get("/")
        self.assertIn("/?tour=start", self.client.get("/learning").text)
        self.assertIn("data-begin", self.client.get("/?tour=start").text)
        self.assertIn('data-guide="1"', self.client.get("/?tour=guide").text)
        self.assertIn('data-guide="2"', self.client.get("/check?tour=choose").text)
        path = "/check?tour=mail"
        mail = self.client.get(path).text
        self.assertIn('data-guide="3"', mail)
        self.assertIn(TOUR_EXAMPLE, mail)
        self.assertEqual(self.post(self.client, path, {"prediction": "invalid"}).status_code, 400)
        with patch("cybersafe.ai.request_advice") as gemini:
            for level in ("high", "low"):
                result = self.post(self.client, path, {"prediction": level, "private": "0",
                                                      "kind": "link", "value": "https://other.example/"})
                self.assertEqual(result.status_code, 200)
                self.assertIn('data-guide="4"', result.text)
                self.assertIn('data-result-level="high"', result.text)
                self.assertIn("Точно!" if level == "high" else "Сравните оценки", result.text)
                self.assertIn('data-guide="5"', result.text)
                self.assertIn("data-complete", result.text)
            gemini.assert_not_called()
        with self.app.app_context():
            self.assertFalse(db.session.scalar(db.select(CheckRecord)))
            self.assertFalse(db.session.scalar(db.select(Notification)))
        self.assertNotIn("data-guide=", self.client.get("/check?kind=email").text)

    def test_extended_practice_never_edits_account(self):
        from cybersafe.models import ChecklistItem
        self.register(self.client, "steps@example.org")
        self.login(self.client, "steps")
        self.create_check("link", "https://personal.example.org")
        with self.app.app_context():
            uid = db.session.scalar(db.select(User.id))
            db.session.add(ChecklistItem(user_id=uid, item_id=CHECKLIST[0]["id"]))
            db.session.commit()
        with patch("cybersafe.ai.request_advice") as advice:
            for number, page in enumerate(("history", "archive", "analytics", "learning", "chat"), 6):
                stage = "plan" if page == "learning" else page
                url = f"/{page}?tour={stage}"
                result = self.client.get(url)
                self.assertEqual(result.status_code, 200)
                self.assertIn(f'data-guide="{number}"', result.text)
                self.assertIn("из 10", result.text)
                self.assertNotIn("personal.example.org", result.text)
                if page in ("learning", "chat"):
                    self.assertEqual(self.post(self.client, url, {"action":"checklist"}).status_code, 405)
                if page == "chat":
                    self.assertNotIn("data-chat-form", result.text)
                    self.assertIn("data-trial-send", result.text)
            advice.assert_not_called()
        with self.app.app_context():
            self.assertIsNone(db.session.scalar(db.select(Ticket)))
            self.assertEqual(list(db.session.scalars(db.select(ChecklistItem.item_id))), [CHECKLIST[0]["id"]])
            records = db.session.scalars(db.select(CheckRecord)).all()
            self.assertEqual(len(records), 1)
            self.assertIsNone(records[0].archived_at)

    def test_brevo_api_and_errors(self):
        import httpx
        from cybersafe.mail import send_message, MailError
        self.app.config.update(BREVO_API_KEY="example", SMTP_FROM="CyberSafe <sender@example.org>")
        with self.app.app_context(), patch("cybersafe.mail.httpx.request") as call:
            send_message("test@example.org", "Тест", "Текст")
            self.assertEqual(call.call_args.args, ("POST", "https://api.brevo.com/v3/smtp/email"))
            payload = call.call_args.kwargs["json"]
            self.assertEqual(payload["to"][0]["email"], "test@example.org")
            self.assertIn("Текст", payload["textContent"])
            self.assertNotIn("cid:", payload["htmlContent"])
            self.assertNotIn("api-key", str(payload))
            call.side_effect = httpx.ConnectTimeout("test")
            with self.assertRaises(MailError):
                send_message("test@example.org", "Тест", "Текст")

    def test_training_and_retry(self):
        self.register(self.client,"learner@example.org")
        self.login(self.client,"learner")
        self.assertIn("Урок 01", self.client.get("/learning").text)
        self.assertEqual(self.client.get("/admin/data/schema").status_code,403)
        answers = {q["id"]:str(q["correct"]) for q in QUIZ if q["topic"]=="links"}
        answers["domain"]="0"
        path="/learning?section=tests&topic="
        response=self.post(self.client,path+"links",dict(answers,action="quiz"), follow=True)
        self.assertIn("Повторить ошибки · 1",response.text)
        self.assertIn("Работа над ошибками",self.post(self.client,path+"retry",{"action":"quiz","domain":"1"},follow=True).text)
        self.assertIn("0 из 100",self.client.get("/learning?section=progress").text)
        with self.app.app_context():
            self.assertFalse(db.session.scalar(db.select(CheckRecord)))

    def test_analytics_formats(self):
        from openpyxl import load_workbook
        self.register(self.client,"viewer@example.org")
        self.login(self.client,"viewer")
        self.create_check("link","https://example.org")
        for period,count in [("week",7),("month",30),("year",12)]:
            self.assertEqual(self.client.get("/analytics?period="+period).status_code,200)
            data=self.client.get("/analytics/share?period="+period+"&format=xlsx").data
            sheet=load_workbook(BytesIO(data))["Динамика"]
            self.assertEqual(sheet.max_row,count+1)
            self.assertEqual(sheet.cell(count+1,2).value,1)
        self.assertTrue(self.client.get("/analytics/share?format=pdf").data.startswith(b"%PDF-"))
        self.assertEqual(self.client.get("/analytics?period=wrong").status_code,404)

    def test_private_comparison_and_model(self):
        from cybersafe.local_ml import evaluation
        self.register(self.client,"reader@example.org")
        self.login(self.client,"reader")
        results=self.post(self.client,"/compare",{"links":"http://example.org/?secret=42\nhttps://example.org"})
        self.assertIn("№2 · example.org",results.text)
        self.assertNotIn("secret=42",results.text)
        self.assertEqual(self.post(self.client,"/compare",{"links":"bad"}).status_code,400)
        with self.app.app_context():
            self.assertFalse(db.session.scalar(db.select(CheckRecord)))
        check=evaluation()
        self.assertEqual(sum(check[x] for x in ("tp","tn","fp","fn")),100)
        self.assertGreater(check["original"]["accuracy"], 75)
        self.assertGreaterEqual(check["holdout"]["accuracy"], 80)

    def test_mail_brand_and_codes(self):
        from email import policy
        from email.parser import BytesParser
        from cybersafe import mail

        self.app.config.update(SMTP_HOST="test.invalid", SMTP_FROM="sender@example.org")
        with self.app.app_context(), patch("cybersafe.mail.smtp_connection") as smtp:
            send = smtp.return_value.__enter__.return_value.send_message
            for purpose in ("register", "change", "verify", "reset"):
                mail._send_code("test@example.org", purpose, "012345")
                raw = send.call_args.args[0].as_bytes(policy=policy.SMTP)
                message = BytesParser(policy=policy.default).parsebytes(raw)
                plain = message.get_body(("plain",)).get_content()
                html = message.get_body(("html",)).get_content()
                self.assertIn("012345", plain)
                self.assertEqual(html.count("012345"), 1)
                self.assertIn("10 минут", html)
                self.assertIn("prefers-color-scheme:dark", html)
                self.assertNotIn("012345", message["Subject"])
                self.assertNotIn("http", html)
                images = [img for img in message.walk() if img.get_content_type()=="image/png"]
                self.assertEqual(len(images), 2)
                for part, ink in zip(images, [(0,0,0,255), (255,255,255,255)]):
                    self.assertEqual(part.get_content_disposition(), "inline")
                    self.assertIn(f'cid:{part["Content-ID"][1:-1]}', html)
                    with Image.open(BytesIO(part.get_payload(decode=True))) as image:
                        colors = {c for _, c in image.convert("RGBA").getcolors(20000)}
                        self.assertIn(ink, colors)
                        self.assertIn((2,226,116,255), colors)
                        self.assertEqual(image.getpixel((0,0))[-1],0)

            with patch("cybersafe.branding.email_logo", side_effect=OSError), self.assertLogs(self.app.logger):
                mail._send_code("test@example.org", "register", "012345")
                html = send.call_args.args[0].get_body(("html",)).get_content()
                self.assertNotIn("cid:", html)
                self.assertIn("012345", html)
                self.assertIn("CyberSafe AI", html)

    def test_mail_report_layouts(self):
        self.register(self.client, "member@example.org")
        self.login(self.client, "member")
        self.create_check("email","Срочно введите пароль на http://example.org")
        with patch("cybersafe.mail.smtp_connection") as smtp:
            send = smtp.return_value.__enter__.return_value.send_message
            for path, heading in (("/analytics/share?period=year","Динамика проверок"),
                                  ("/history/1/share","Локальный ИИ")):
                response = self.post(self.client,path,{"email":"member@example.org"})
                self.assertEqual(response.status_code,303)
                message = send.call_args.args[0]
                html = message.get_body(("html",)).get_content()
                self.assertIn(heading,html)
                self.assertNotIn("http://example.org",html)
                self.assertEqual(html.count("cid:"),2)
                self.assertTrue(message.get_body(("plain",)).get_content().startswith("CyberSafe AI"))
            self.assertEqual(send.call_count,2)

    def test_service_check_sends_only_when_requested(self):
        self.app.config.update(
            SMTP_HOST="smtp-relay.brevo.com", SMTP_PORT=587, SMTP_SECURITY="starttls",
            SMTP_USER="test@smtp-brevo.com", SMTP_PASSWORD="test-only-smtp-key",
            SMTP_FROM="CyberSafe AI <sender@example.org>",
        )
        with self.app.app_context(), redirect_stdout(StringIO()), patch("cybersafe.mail.smtplib.SMTP") as smtp:
            connection = smtp.return_value
            _check_services(send_test=False)
            connection.starttls.assert_called_once()
            connection.login.assert_called_once_with("test@smtp-brevo.com", "test-only-smtp-key")
            connection.send_message.assert_not_called()
            _check_services(send_test=True)
            connection.send_message.assert_called_once()
            message = connection.send_message.call_args.args[0]
            self.assertEqual(message["To"], "sender@example.org")
            self.assertNotIn("test-only-smtp-key", str(message))

    def test_checks_decisions_and_private_history(self):
        self.register(self.client, "member@example.org")
        self.login(self.client, "member@example.org")
        self.assertEqual(self.client.get("/history").status_code, 200)
        self.assertEqual(self.client.post("/check", data={"kind": "link"}).status_code, 400)
        samples = (
            ("План встречи: завтра в 10:00", "20 из 100"),
            ("Срочно: обновление нужно до вечера.", "15 из 100"),
            ("Срочно! Пароль и код подтверждения. Проверьте http://example.org", "65 из 100"),
        )
        for body, expected in samples:
            html = self.create_check("email", body).get_data(as_text=True)
            self.assertIn(expected, html)
            self.assertIn("Что сделать дальше", html)
            self.assertNotIn(body, html)
        html = self.create_check("password", "abc-test-secret-input").get_data(as_text=True)
        self.assertNotIn("abc-test-secret-input", html)
        link = self.post(self.client, "/check", {"kind": "link", "value": "http://example.org/?key=secret"})
        url = link.headers["Location"]
        self.post(self.client, url, {"action": "note", "note": "Тестовая Заметка"})
        self.post(self.client, url, {"action": "favorite"})
        filtered = self.client.get("/history?q=заметка&favorite=1").get_data(as_text=True)
        self.assertIn("example.org", filtered)
        exported = self.client.get("/history/export?q=заметка").get_data(as_text=True)
        self.assertIn("Тестовая Заметка", exported)
        self.assertNotIn("key=secret", exported)
        image = zxingcpp.create_barcode("https://example.org", zxingcpp.BarcodeFormat.QRCode)
        png = BytesIO()
        bitmap = zxingcpp.write_barcode_to_image(image, scale=3)
        height, width = bitmap.shape
        Image.frombytes("L", (width, height), memoryview(bitmap).tobytes()).save(png, format="PNG")
        png.seek(0)
        qr = self.post(self.client, "/check", {"kind": "qr", "image": (png, "code.png")}, follow=True)
        self.assertIn("example.org", qr.get_data(as_text=True))
        other = self.app.test_client()
        self.register(other, "other@example.org")
        self.login(other, "other@example.org")
        self.assertEqual(other.get(url).status_code, 404)
        self.assertEqual(other.get("/admin").status_code, 403)
        self.post(self.client, url, {"action": "delete"})
        self.assertEqual(self.client.get(url).status_code, 404)
        with self.app.app_context():
            rows = db.session.scalars(db.select(CheckRecord)).all()
            self.assertEqual([row.kind for row in rows], ["email", "email", "email", "qr"])
            self.assertTrue(all(row.local_ai for row in rows if row.kind == "email"))

    def test_examples_are_local_and_private_by_default(self):
        from cybersafe.fraud.examples import VALIDATION
        self.register(self.client, "samples@example.org")
        self.login(self.client, "samples")
        with patch("cybersafe.ai.generate") as provider:
            page = self.client.get("/analytics/demo")
            self.assertEqual(page.status_code, 200)
            self.assertEqual(page.text.count("data-case="), len(VALIDATION))
            for index in (1, 20, 40, len(VALIDATION)):
                form = self.client.get(f"/check?kind=email&example={index}")
                self.assertIn(VALIDATION[index-1][1], form.text)
                self.assertIn('name="private" value="1" checked',form.text)
            for invalid in ("-1", "101", "0", "x"):
                self.assertEqual(self.client.get("/check?kind=email&example="+invalid).status_code, 404)
            for kind in ("email", "sms", "screenshot"):
                result = self.post(self.client, "/check", {"kind":kind,"value":VALIDATION[-1][1],"private":"1"})
                self.assertIn("Оценка локальной модели", result.text)
                self.assertNotIn("Запросить объяснение", result.text)
            provider.assert_not_called()
        with self.app.app_context():
            self.assertIsNone(db.session.scalar(db.select(CheckRecord)))

    def test_model_risk_reaches_history_without_original_message(self):
        self.register(self.client, "signal@example.org")
        self.login(self.client, "signal")
        self.app.config.update(AI_API_KEY="fake")
        body = "Приватная фраза. Пришли фото паспорта, мне нужен скан документа."
        with patch("cybersafe.ai.request_advice", return_value="Проверьте источник.") as api:
            for kind in ("email", "sms", "screenshot"):
                response = self.post(self.client,"/check",{"kind":kind,"value":body})
                url = response.location
                html = self.client.get(url).text
                self.assertNotIn("Приватная фраза",html)
                self.assertIn('data-result-level="high"', html)
                self.post(self.client, url, {"action":"ai"})
                self.assertNotIn("Приватная фраза", str(api.call_args))
                self.assertIn("Локальная модель", str(api.call_args))
            self.assertEqual(api.call_count, 3)
        with self.app.app_context():
            rows = db.session.scalars(db.select(CheckRecord)).all()
            self.assertEqual(len(rows), 3)
            for row in rows:
                self.assertEqual(row.severity, "high")
                self.assertEqual(row.local_ai["rule_level"], "low")
                self.assertNotIn("Приватная фраза", str((row.findings,row.local_ai,row.display)))

    def test_progress_persistence_and_retired_recovery_codes(self):
        self.register(self.client, "member@example.org")
        self.login(self.client, "member@example.org")
        self.post(self.client, "/learning", {"action": "checklist", "items": [item["id"] for item in CHECKLIST]})
        answers = {item["id"]: str(item["correct"]) for item in QUIZ}
        result = self.post(self.client, "/learning", {"action": "quiz", **answers})
        self.assertEqual(result.status_code, 303)
        location = result.location
        result = self.client.get(location)
        self.assertIn("quiz-result", self.client.get(location).text)
        with self.app.app_context():
            from cybersafe.models import QuizRun
            self.assertEqual(len(db.session.scalars(db.select(QuizRun)).all()), 1)
        self.assertIn("100 из 100", result.get_data(as_text=True))
        self.assertNotIn("Резервные коды", self.client.get("/account").text)
        self.assertEqual(self.post(self.client, "/account", {"action": "codes"}).status_code, 400)
        recovered = self.app.test_client()
        new = "Maple!Morning9-Stone"
        fields = {"identity": "member@example.org", "code": "abc123" * 4, "password": new,
                  "confirm_password": new, "action": "backup"}
        result = self.post(recovered, "/recover", fields)
        self.assertEqual(result.status_code, 400)
        self.assertNotIn("Резервный код", recovered.get("/recover").text)
        self.assertEqual(self.client.get("/history").status_code, 200)
        reopened_app = create_app(self.config)
        self.addCleanup(self.dispose_app, reopened_app)
        reopened = reopened_app.test_client()
        self.login(reopened, "member@example.org")
        self.assertIn("<strong>100</strong>из 100", reopened.get("/").get_data(as_text=True))

    def test_registration_validation_and_no_self_promotion(self):
        base = {"name": "Проверка", "username": "member", "email": "member@example.org",
                "password": self.password, "confirm_password": self.password}
        for invalid in ({"username": "9alex"}, {"email": "a..b@example.org"}, {"name": "1234"},
                        {"password": "pass"}, {"confirm_password": "Mismatched!"}):
            self.post(self.client, "/register", base | invalid)
        with self.app.app_context():
            self.assertIsNone(db.session.scalar(db.select(User)))
        self.register(self.client, "member@example.org")
        duplicate = self.post(self.client, "/register", base | {"username": "MEMBER", "email": "other@example.org"})
        self.assertIn("Этот логин уже занят", duplicate.get_data(as_text=True))
        self.login(self.client, "MEMBER")
        self.assertNotIn("Получить права", self.client.get("/account").get_data(as_text=True))
        fields = {"action": "claim_role", "role": "superadmin", "current_password": self.password}
        response = self.post(self.client, "/account", fields | {"role_password": "previous-password"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.client.get("/admin").status_code, 403)
        self.assertEqual(self.client.get("/admin/users").status_code, 403)

    def test_isolated_demo(self):
        from demo_database import demo_app
        from cybersafe.auth import DEVICE_HEADER
        import secrets
        device = secrets.token_urlsafe(32)
        folder = self.enterContext(tempfile.TemporaryDirectory())
        app = demo_app(folder, device)
        self.addCleanup(self.dispose_app, app)
        self.assertFalse(app.config["AI_API_KEY"] or app.config["SMTP_HOST"])
        client = app.test_client()
        client.environ_base["HTTP_HOST"] = "127.0.0.1"
        app.config["SERVER_NAME"] = "127.0.0.1"
        client.environ_base["HTTP_" + DEVICE_HEADER.upper().replace("-","_")] = device
        page = client.get("/start", follow_redirects=True)
        self.assertIn("Выбор профиля", page.text)
        self.assertEqual(page.text.count("Открыть профиль"), 3)
        self.post(client, "/login/profiles/1", {}, form="/login")
        self.assertIn("Привет, Алия!", client.get("/").text)
        self.assertIn("Оценки расходятся", client.get("/history/2").text)
        with self.app.app_context():
            self.assertIsNone(db.session.scalar(db.select(User)))

    def test_demo_and_priority(self):
        from cybersafe.local_ml import demo_cases
        from cybersafe.decision import rank_actions
        self.register(self.client, "member@example.org")
        self.login(self.client, "member")
        self.assertIn("Редактировать профиль", self.client.get("/account").text)
        self.assertIn("Три письма глазами ИИ", self.client.get("/analytics/demo").text)
        self.assertIn("Демонстрация ИИ", self.client.get("/analytics").text)
        cases = demo_cases()
        self.assertEqual([c["model"]["score"] for c in cases], [20, 61, 98])
        self.assertEqual([c["choice"]["level"] for c in cases], ["low", "medium", "high"])
        high = rank_actions("email", "high", {"level": "low"})
        self.assertEqual(high["options"][0]["score"], 4.65)
        self.assertEqual(sum(c["weight"] for c in high["criteria"]), 100)
        with self.app.app_context():
            self.assertIsNone(db.session.scalar(db.select(CheckRecord)))
        for private in ("0", "1"):
            html = self.post(self.client, "/check", {"kind":"email", "value":cases[1]["text"],
                             "private": private}, follow=True).text
            self.assertIn("Оценки расходятся", html)
            self.assertIn("Настроить важность критериев", html)
            self.assertEqual("Сохранить или отправить" in html, private=="0")

    def test_result_delivery_and_sorting(self):
        from cybersafe.mail import MailError
        self.register(self.client, "member@example.org")
        self.login(self.client, "member")
        first = self.post(self.client, "/check", {"kind":"link","value":"https://one.example.org"}).location
        self.post(self.client, "/check", {"kind":"link","value":"https://two.example.org"})
        msg = self.post(self.client, "/check", {"kind":"email","value":"Срочно! Пароль и код подтверждения."}).location
        oldest = self.client.get("/history?kind=link&sort=old").text
        self.assertLess(oldest.index("one.example.org"), oldest.index("two.example.org"))
        self.assertNotIn("one.example.org", self.client.get("/history/export?kind=email").text)
        self.assertEqual(self.client.get("/archive?sort=test").status_code, 400)
        self.assertEqual(self.client.get("/history?risk=test").status_code, 400)
        self.assertIn("Предпросмотр", self.client.get("/analytics/share").text)
        self.assertIn("Метод взвешенной суммы", self.client.get(msg+"/share?format=txt").text)
        self.assertIn("text/html", self.client.get(first+"/share?format=html").content_type)
        with patch("cybersafe.mail.send_message") as send:
            path = msg + "/share"
            for invalid in ("", "not-a-mail", "stranger@example.org"):
                self.post(self.client, path, {"email":invalid})
            send.assert_not_called()
            fields = {"email":"member@example.org"}
            self.assertIn("принял письмо", self.post(self.client, path, fields, follow=True).text)
            self.assertEqual(send.call_args.args[0], fields["email"])
            self.assertIn("Локальный ИИ", send.call_args.args[2])
            send.side_effect = MailError("Почта недоступна")
            self.assertIn("Почта недоступна", self.post(self.client, "/analytics/share", fields, follow=True).text)
        other = self.app.test_client()
        self.register(other, "other@example.org")
        self.login(other, "other")
        self.assertEqual(other.get(path).status_code,404)

    def test_database_error_page(self):
        from sqlalchemy.exc import OperationalError
        self.register(self.client, "member@example.org")
        self.login(self.client, "member")
        with patch("cybersafe.main._history_query", side_effect=OperationalError("hidden-query", {}, None)):
            response = self.client.get("/history")
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("hidden-query", response.text)
        self.assertEqual(self.client.get("/history").status_code, 200)

    def test_diagnostics_permissions_and_manual_probes(self):
        path = "/admin/diagnostics"
        self.register(self.client, "diagnose@example.org")
        self.login(self.client, "diagnose")
        self.assertEqual(self.client.get(path).status_code, 403)
        with self.app.app_context():
            db.session.scalar(db.select(User)).role = "admin"
            db.session.commit()
        self.assertNotIn(path, self.client.get("/").text)
        self.assertEqual(self.post(self.client, path, {"action":"smtp"}, form="/").status_code, 403)
        with self.app.app_context():
            db.session.scalar(db.select(User)).role = "superadmin"
            db.session.commit()
        self.app.config.update(AI_API_KEY="private-key-diagnostics", SMTP_PASSWORD="private-mail-diagnostics")
        with patch("cybersafe.mail.smtp_connection") as smtp, patch("cybersafe.ai.request_advice") as ai:
            page = self.client.get(path)
            self.assertIn("Проверить SMTP", page.text)
            self.assertIn("Локальная модель", page.text)
            self.assertNotIn("private-key-diagnostics", page.text)
            self.assertNotIn("private-mail-diagnostics", page.text)
            self.assertEqual(self.client.post(path, data={"action":"smtp"}).status_code, 400)
            self.assertEqual(self.post(self.client, path, {"action":"wrong"}).status_code, 400)
            self.assertIn("нет отдельной", self.post(self.client, path, {"action":"snapshot"}, follow=True).text)
            smtp.assert_not_called()
            ai.assert_not_called()
            server = smtp.return_value.__enter__.return_value
            server.noop.return_value = (250, b"ok")
            self.assertIn("Письмо не отправлялось", self.post(self.client, path, {"action":"smtp"}, follow=True).text)
            server.noop.assert_called_once()
            server.send_message.assert_not_called()
            server.sendmail.assert_not_called()
            ai.assert_not_called()
            self.assertIn("ответил на учебный", self.post(self.client, path, {"action":"ai"}, follow=True).text)
            ai.assert_called_once()
            self.assertNotIn("diagnose@example.org", str(ai.call_args.args[1:]))
            self.app.config.update(DEMO=True)
            self.assertEqual(self.post(self.client, path, {"action":"ai"}).status_code, 403)
            self.assertEqual(self.post(self.client, path, {"action":"smtp"}).status_code, 403)
            ai.assert_called_once()
            smtp.assert_called_once()

    def test_service_failures_have_a_safe_diagnostic(self):
        from cybersafe.mail import MailError
        from cybersafe.ai import AiError
        self.register(self.client, "diagfail@example.org")
        self.login(self.client, "diagfail")
        with self.app.app_context():
            db.session.scalar(db.select(User)).role = "superadmin"
            db.session.commit()
        path = "/admin/diagnostics"
        self.app.config.update(AI_API_KEY="fake")
        with patch("cybersafe.mail.smtp_connection", side_effect=MailError("Ошибка SMTP")), \
                patch("cybersafe.ai.request_advice", side_effect=AiError("Лимит ИИ исчерпан")):
            for action, label in (("smtp", "Ошибка SMTP"), ("ai", "Лимит ИИ исчерпан")):
                response = self.post(self.client, path, {"action":action}, follow=True)
                self.assertEqual(response.status_code, 200)
                self.assertIn(label, response.text)
                self.assertIn('class="flash error"', response.text)

    def test_finder_shortcuts_by_role(self):
        from html import unescape
        self.register(self.client, "shortcuts@example.org")
        self.login(self.client, "shortcuts")
        urls = set()
        for role in ("user", "admin", "superadmin"):
            with self.app.app_context():
                db.session.scalar(db.select(User)).role = role
                db.session.commit()
            html = self.client.get("/").text
            self.assertIn('aria-keyshortcuts="Control+k"', html)
            menu = html.split('id="finder"')[1].split("</dialog>")[0]
            self.assertEqual("/admin/diagnostics" in menu, role == "superadmin")
            self.assertEqual("/admin/users" in menu, role != "user")
            for href in re.findall(r'href="([^"]+)"', menu):
                path = unescape(href).split("#")[0]
                urls.add(path)
                with self.subTest(role=role, path=path):
                    self.assertEqual(self.client.get(path, follow_redirects=True).status_code, 200)
        self.assertGreaterEqual(len(urls), 32)

    def test_motion_and_volume_are_personal(self):
        self.register(self.client, "silent@example.org")
        self.login(self.client, "silent")
        self.assertIn('data-sound="25"', self.client.get("/").text)
        for volume in ("76", "0"):
            page = self.post(self.client, "/account", {"action":"interface", "sound_volume":volume,
                                                        "reduce_motion":"1"}, follow=True)
            self.assertIn(f'data-sound="{volume}"', page.text)
            self.assertIn('data-motion="reduce"', page.text)
        for bad in ("-1","101","oops",""):
            self.assertIn("Выберите громкость", self.post(self.client, "/account",
                          {"action":"interface", "sound_volume":bad}, follow=True).text)
        other = self.app.test_client()
        self.register(other, "normal@example.org")
        self.login(other, "normal")
        self.assertIn('data-sound="25"', other.get("/").text)
        self.assertIn('data-sound="0"', self.client.get("/").text)
        self.assertNotIn('data-motion="reduce"', other.get("/").text)

    def test_snapshot_encryption_and_password_gate(self):
        self.register(self.client, "owner@example.org")
        self.login(self.client, "owner")
        with self.app.app_context():
            vault = type("Vault", (), {
                "get_password": lambda self, service, account: getattr(self, "value", None),
                "set_password": lambda self, service, account, password: setattr(self, "value", password),
            })()
            snapshot = Snapshot(db.engine, db.metadata, self.app.instance_path, vault=vault)
            self.app.extensions["local_snapshot"] = snapshot
            db.session.scalar(db.select(User)).role = "superadmin"
            db.session.commit()
        path = "/admin/data/local"
        password = "Cedar!Lake7-Mirror"
        self.post(self.client, path, {"action": "set_password", "password": password,
                                      "confirm_password": password, "current_password": self.password})
        self.assertTrue(snapshot.path.is_file())
        self.assertEqual(snapshot.browser_path.suffix, ".db")
        self.assertEqual(snapshot.verify(), len(db.metadata.tables))
        with snapshot.browser_path.open("ab") as browser:
            browser.write(b"partial")
        from cybersafe.snapshot import SnapshotError
        with self.assertRaises(SnapshotError):
            snapshot.verify()
        snapshot.refresh(require_password=True)
        self.assertIn("файлы .db и .sqlite3 совпадают", self.post(
            self.client, "/admin/diagnostics", {"action":"snapshot"}, follow=True).text)
        self.assertEqual(snapshot.path.read_bytes(), snapshot.browser_path.read_bytes())
        self.assertEqual(self.post(self.client, path, {"action": "export"}).status_code, 403)
        self.assertNotIn(b"owner@example.org", snapshot.path.read_bytes())
        self.assertEqual(self.post(self.client, path, {"action":"browser"}).status_code, 403)
        self.assertNotIn("owner@example.org", self.client.get(path).get_data(as_text=True))
        self.post(self.client, path, {"action": "unlock", "snapshot_password": "incorrect"})
        self.assertNotIn("owner@example.org", self.client.get(path).get_data(as_text=True))
        self.post(self.client, path, {"action": "unlock", "snapshot_password": password})
        self.assertIn("owner@example.org", self.client.get(path).get_data(as_text=True))
        self.assertEqual(self.client.get(path + "?table=recovery_code").status_code, 404)
        with self.post(self.client, path, {"action": "export"}) as exported:
            self.assertEqual(exported.data, snapshot.browser_path.read_bytes())
            self.assertIn(".db", exported.headers["Content-Disposition"])
        with self.post(self.client, path, {"action": "browser"}) as exported:
            self.assertTrue(exported.data.startswith(b"SQLite format 3\x00"))
            self.assertNotIn(b"owner@example.org", exported.data)
            conn = sqlite3.connect(":memory:")
            try:
                conn.deserialize(exported.data)
                self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone(), ("ok",))
                self.assertFalse(conn.execute("PRAGMA foreign_key_check").fetchall())
                self.assertEqual(conn.execute("SELECT role FROM user").fetchone(), ("superadmin",))
                self.assertNotIn("password_hash", [r[1] for r in conn.execute("PRAGMA table_info(user)")])
            finally:
                conn.close()
        self.assertIn("ticket_message.ticket_id", self.client.get("/admin/data/schema?table=ticket").text)
        self.assertEqual(self.post(self.client, path, {"action":"full"}).status_code, 400)
        with self.post(self.client, path, {"action":"full","confirm":"personal","snapshot_password":password}) as full:
            conn = sqlite3.connect(":memory:")
            try:
                conn.deserialize(full.data)
                self.assertEqual(conn.execute("SELECT email FROM user").fetchone(), ("owner@example.org",))
                self.assertEqual(conn.execute("SELECT count(*) FROM sqlite_master WHERE type='table'").fetchone()[0],len(db.metadata.tables))
                self.assertEqual(conn.execute("pragma integrity_check").fetchone(), ("ok",))
                self.assertFalse(conn.execute("pragma foreign_key_check").fetchall())
            finally:
                conn.close()
        self.assertEqual(snapshot.read("user", ("username",), password, 1)[0], [("owner",)])
        self.post(self.client, path, {"action": "lock"})
        self.assertNotIn("owner@example.org", self.client.get(path).get_data(as_text=True))

    def test_email_confirmation_and_password_reset(self):
        self.app.config.update(SMTP_HOST="smtp.example.org", SMTP_FROM="sender@example.org")
        self.register(self.client, "member@example.org")
        self.login(self.client, "member")
        # Legacy accounts can still confirm their original address in Settings.
        with self.app.app_context():
            db.session.scalar(db.select(User)).email_verified_at = None
            db.session.commit()
        other_session = self.app.test_client()
        self.login(other_session, "member@example.org")
        guest = self.app.test_client()
        with patch("cybersafe.mail.smtplib.SMTP") as smtp:
            send = smtp.return_value.send_message
            self.post(guest, "/recover", {"action": "send", "identity": "member"})
            send.assert_not_called()
            self.post(self.client, "/account", {"action": "send_confirmation"})
            message = send.call_args.args[0]
            plain = message.get_body(preferencelist=("plain",)).get_content()
            code = re.search(r"Ваш код: (\d{6})", plain)[1]
            self.assertEqual(message["To"], "member@example.org")
            self.assertIn("Профиль → Подтверждение почты", plain)
            self.assertIn("10 минут", plain)
            html = message.get_body(preferencelist=("html",)).get_content()
            image = next(part for part in message.walk() if part.get_content_type() == "image/png")
            self.assertEqual(image.get_content_disposition(), "inline")
            self.assertIn(f'cid:{image["Content-ID"][1:-1]}', html)
            self.assertIn(code, html)
            self.post(self.client, "/account", {"action": "send_confirmation"})
            self.assertEqual(send.call_count, 1)
            with self.app.app_context():
                row = db.session.scalar(db.select(EmailCode))
                self.assertEqual(len(row.digest), 64)
                self.assertNotEqual(row.digest, code)
            wrong = "000000" if code != "000000" else "000001"
            self.post(self.client, "/account", {"action": "confirm_email", "code": wrong})
            with self.app.app_context():
                self.assertEqual(db.session.scalar(db.select(EmailCode)).attempts, 1)
            self.post(self.client, "/account", {"action": "confirm_email", "code": code})
            with self.app.app_context():
                self.assertIsNotNone(db.session.scalar(db.select(User)).email_verified_at)
                self.assertIsNone(db.session.scalar(db.select(EmailCode)))
            reset = self.post(guest, "/recover", {"action": "send", "identity": "member"})
            self.assertIn("Код из письма", reset.get_data(as_text=True))
            reset_message = send.call_args.args[0]
            reset_text = reset_message.get_body(preferencelist=("plain",)).get_content()
            reset_code = re.search(r"Ваш код: (\d{6})", reset_text)[1]
            self.assertIn("Ваш пароль останется прежним", reset_text)
            self.assertTrue(any(part.get_content_type() == "image/png" for part in reset_message.walk()))
            self.assertEqual(send.call_count, 2)
        new = "Maple!Morning9-Stone"
        result = self.post(guest, "/recover", {"action": "reset", "identity": "member",
                           "code": reset_code, "password": new, "confirm_password": new})
        self.assertEqual(result.status_code, 302)
        self.assertEqual(other_session.get("/account").status_code, 302)
        reused = self.post(guest, "/recover", {"action": "reset", "identity": "member",
                           "code": reset_code, "password": new, "confirm_password": new})
        self.assertIn("Код неверен, истёк или уже использован", reused.text)
        self.login(guest, "member@example.org", new)

    def test_upgrade_keeps_previous_accounts(self):
        self.register(self.client, "member@example.org")
        self.login(self.client, "member")
        self.create_check("link", "https://kept.example.org")
        self.post(self.client, "/account", {"action":"interface", "reduce_motion":"1"})
        self.dispose_app(self.app)
        path = self.config["SQLALCHEMY_DATABASE_URI"].removeprefix("sqlite:///")
        connection = sqlite3.connect(path)
        try:
            connection.executescript(
                "ALTER TABLE profile_options DROP COLUMN sound_volume;"
                "DROP INDEX ix_unread_by_user; DROP INDEX ix_quiz_latest;"
                "ALTER TABLE check_record DROP COLUMN archived_at;"
                "UPDATE check_record SET disposition='quarantine';"
                'DROP INDEX ix_user_username; DROP TABLE email_code; UPDATE "user" SET theme = \'dark\';'
                'ALTER TABLE "user" DROP COLUMN username; ALTER TABLE "user" DROP COLUMN email_verified_at;'
                'ALTER TABLE "user" DROP COLUMN text_size; ALTER TABLE "user" DROP COLUMN density;'
                'ALTER TABLE "user" DROP COLUMN tour_pending;'
                'ALTER TABLE "user" DROP COLUMN start_page; ALTER TABLE "user" DROP COLUMN show_notification_badge;'
            )
        finally:
            connection.close()
        reopened_app = create_app(self.config)
        self.addCleanup(self.dispose_app, reopened_app)
        reopened = reopened_app.test_client()
        self.login(reopened, "member@example.org")
        self.assertNotIn("data-auto", reopened.get("/").text)
        self.assertIn("kept.example.org", reopened.get("/archive").text)
        self.assertNotIn("kept.example.org", reopened.get("/history").text)
        html = reopened.get("/account").text
        self.assertIn('data-theme="dark"', html)
        self.assertIn('data-sound="25"', html)
        self.assertIn('data-motion="reduce"', html)
        self.assertIn('data-text-size="normal" data-density="normal"', html)
        self.post(reopened, "/account", {"action": "profile", "name": "Новое имя", "username": "old_member"})
        self.login(reopened_app.test_client(), "old_member")

    def test_account_preferences_follow_each_user_on_restart(self):
        other = self.app.test_client()
        self.register(self.client, "member@example.org")
        self.register(other, "second@example.org")
        self.login(self.client, "member")
        profile, appearance = "/account", "/account?section=appearance"
        self.assertIn('data-theme="system"', self.client.get(profile).text)
        self.assertNotIn("Смена пароля", self.client.get(profile).text)
        self.assertIn("Смена пароля", self.client.get("/account?section=security").text)
        self.assertIn("Рекомендации ИИ", self.client.get("/account?section=integrations").text)
        self.assertIn('value="system"', self.client.get(appearance).text)

        with self.app.app_context():
            user = db.session.execute(db.select(User).filter_by(username="member")).scalar_one()
            db.session.add(Notification(user_id=user.id, title="Тест", body="Уведомление"))
            db.session.commit()
        self.assertIn('class="nav-count"', self.client.get(profile).text)

        self.assertEqual(self.client.post("/account/theme", data={"theme": "dark"}).status_code, 400)
        csrf = re.search(r'name="csrf_token" value="([^"]+)"', self.client.get(appearance).text)[1]
        saved = self.client.post("/account/theme", data={"theme": "dark", "csrf_token": csrf},
                                 headers={"Accept": "application/json"})
        self.assertEqual(saved.json, {"theme": "dark"})
        invalid = self.post(self.client, "/account/theme", {"theme": "invalid"}, form=appearance)
        self.assertEqual(invalid.status_code, 400)
        layout = self.post(self.client, profile, {"action": "layout", "text_size": "large", "density": "compact"})
        self.assertIn("section=appearance", layout.headers["Location"])
        options = self.post(self.client, profile, {"action": "preferences", "start_page": "history"})
        self.assertIn("section=application", options.headers["Location"])
        self.assertNotIn('class="nav-count"', self.client.get(profile).text)
        self.assertIn("Тест", self.client.get("/notifications").text)

        reopened_app = create_app(self.config)
        self.addCleanup(self.dispose_app, reopened_app)
        reopened = reopened_app.test_client()
        self.assertEqual(reopened.get("/").status_code, 302)
        login = self.post(reopened, "/login", {"identity": "member", "password": self.password})
        self.assertEqual(login.headers["Location"], "/history")
        html = reopened.get(appearance).text
        self.assertIn('data-theme="dark"', html)
        self.assertIn('data-text-size="large" data-density="compact"', html)
        reopened_other = reopened_app.test_client()
        self.login(reopened_other, "second")
        html = reopened_other.get(appearance).text
        self.assertIn('data-theme="system"', html)
        self.assertIn('data-text-size="normal" data-density="normal"', html)
        direct = reopened_app.test_client()
        direct.get("/notifications")
        login = self.post(direct, "/login", {"identity": "member", "password": self.password})
        self.assertEqual(login.headers["Location"], "/notifications")

    def test_support_staff_and_database_owner_permissions(self):
        support = self.app.test_client()
        owner = self.app.test_client()
        for client, email in ((self.client, "member@example.org"), (support, "help@example.org"),
                              (owner, "owner@example.org")):
            self.register(client, email)
            self.login(client, email)
        with self.app.app_context():
            profiles = {row.email: row for row in db.session.scalars(db.select(User))}
            profiles["owner@example.org"].role = "superadmin"
            support_id = profiles["help@example.org"].id
            owner_id = profiles["owner@example.org"].id
            db.session.commit()
        self.assertEqual(support.get("/admin").status_code, 403)
        self.assertEqual(owner.get("/admin/data").status_code, 200)
        self.post(owner, f"/admin/users/{support_id}", {"action": "role", "role": "admin"}, form="/admin/users")
        self.assertEqual(support.get("/admin").status_code, 200)
        staff_users = support.get("/admin/users").get_data(as_text=True)
        self.assertIn("member@example.org", staff_users)
        self.assertNotIn("Сменить роль", staff_users)
        blocked_change = self.post(support, f"/admin/users/{support_id}",
                                   {"action": "role", "role": "user"}, form="/admin/users")
        self.assertEqual(blocked_change.status_code, 403)
        self.assertEqual(support.get("/admin/data").status_code, 403)
        ticket = self.post(self.client, "/support", {"subject": "Тест обращения", "body": "Пример вопроса"})
        thread = ticket.headers["Location"]
        reply = self.post(support, thread, {"action": "reply", "body": "Ответ сотрудника"}, follow=True)
        self.assertIn("Ответ сотрудника", reply.get_data(as_text=True))
        notice = self.client.get("/notifications").get_data(as_text=True)
        self.assertIn("Ответ поддержки", notice)
        self.post(self.client, "/reports", {"url": "https://example.org/path?token=private", "details": "Пример жалобы"})
        with self.app.app_context():
            report = db.session.scalar(db.select(Report))
            self.assertEqual(report.url, "https://example.org/path")
            report_id = report.id
        self.post(support, f"/reports/{report_id}/status", {"status": "reviewed"}, form="/reports")
        self.assertIn("Рассмотрена", self.client.get("/reports").get_data(as_text=True))
        self.assertEqual(self.post(owner, f"/admin/users/{owner_id}", {"action": "disable"},
                                   form="/admin/users").status_code, 403)
        self.post(owner, f"/admin/users/{support_id}", {"action": "disable"}, form="/admin/users")
        self.assertEqual(support.get("/admin").status_code, 302)

    def desktop_client(self, key="A" * 43):
        client = self.app.test_client()
        client.environ_base["HTTP_X_CYBERSAFE_DEVICE"] = key
        return client

    def test_desktop_first_page_and_password_button(self):
        desktop = self.desktop_client()
        with patch("cybersafe.auth._device_profiles", return_value=[]) as lookup:
            page = desktop.get("/start?initial=1")
            self.assertEqual(page.status_code, 200)
            lookup.assert_called_once()
        self.assertIn('method="post" action="/login"', page.text)
        self.assertIn('id="login-password" type="password"', page.text)
        self.assertIn('type="button" class="password-toggle"', page.text)
        csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.text)[1]
        retry = desktop.post("/login", data={"csrf_token": csrf, "identity": "test", "password": self.password})
        self.assertIn('aria-label="Показать пароль"', retry.text)
        self.assertNotIn(self.password, retry.text)

    def test_window_page_filters_and_empty_result(self):
        from cybersafe.main import _window_page
        from sqlalchemy import select
        from werkzeug.exceptions import NotFound
        with self.app.app_context():
            user = User(name="Test", email="test@example.org", username="test", password_hash="unused")
            db.session.add(user)
            db.session.flush()
            db.session.add_all(Notification(user_id=user.id, title=str(i), body="test", is_read=i < 2)
                               for i in range(25))
            db.session.flush()
            query = select(Notification).where(Notification.is_read.is_(False)).order_by(Notification.id)
            page = _window_page(query, 2, 20)
            self.assertEqual((page.total, page.pages, page.has_next, page.has_prev), (23, 2, False, True))
            self.assertEqual([item.title for item in page.items], ["22", "23", "24"])
            self.assertEqual(_window_page(query.where(Notification.id < 0), 1, 20).total, 0)
            with self.assertRaises(NotFound):
                _window_page(query, 3, 20)

    def test_device_retention_and_logout(self):
        self.register(self.client, "member@example.org")
        desktop = self.desktop_client()
        self.assertNotIn("Запомнить", desktop.get("/login").text)
        response = self.post(desktop, "/login", {"identity": "member", "password": self.password})
        self.assertNotIn("Expires=", response.headers["Set-Cookie"])
        self.assertIn("HttpOnly", response.headers["Set-Cookie"])
        self.post(desktop, "/account", {"action": "preferences", "start_page": "history"})
        security = "/account?section=security"
        self.assertIn('value="7" selected', desktop.get(security).text)
        with self.app.app_context():
            entry = db.session.scalar(db.select(LoginSession))
            self.assertAlmostEqual((entry.expires_at - utcnow()).total_seconds(), 7 * 86400, delta=20)
        self.post(desktop, "/account", {"action": "device", "retention": "30"}, form=security)
        with patch("cybersafe.auth.utcnow", return_value=utcnow() + timedelta(days=8)):
            restarted = self.desktop_client()
            self.assertEqual(restarted.get("/start").headers["Location"], "/history")
        self.assertEqual(desktop.get("/history").status_code, 302)
        with patch("cybersafe.auth.utcnow", return_value=utcnow() + timedelta(days=31)):
            self.assertEqual(self.desktop_client().get("/start").headers["Location"], "/login")
        self.post(restarted, "/account", {"action": "device", "retention": "forever"}, form=security)
        with patch("cybersafe.auth.utcnow", return_value=utcnow() + timedelta(days=700)):
            restarted = self.desktop_client()
            self.assertEqual(restarted.get("/start").headers["Location"], "/history")
        self.post(restarted, "/account", {"action": "device", "retention": "off"}, form=security)
        self.assertEqual(self.desktop_client().get("/start").headers["Location"], "/login")
        self.post(restarted, "/logout", {}, form="/")
        self.assertIn("Войти с паролем", restarted.get("/login").text)

    def test_saved_profile_avatar_is_scoped_to_device(self):
        self.register(self.client, "member@example.org")
        self.register(self.client, "second@example.org")
        desktop = self.desktop_client()
        self.login(desktop, "member")
        photo = BytesIO()
        Image.new("RGB", (90, 120), "teal").save(photo, format="PNG")
        photo.seek(0)
        self.post(desktop, "/account", {"action":"avatar", "photo":(photo,"avatar.png")})
        self.post(desktop, "/switch-profile", {}, form="/")
        self.login(desktop, "second")
        self.post(desktop, "/switch-profile", {}, form="/")
        page = desktop.get("/login").text
        self.assertEqual(page.count('class="avatar saved-avatar"'), 2)
        urls = re.findall(r'src="(/login/profiles/(\d+)/avatar/\w+)"', page)
        self.assertEqual(len(urls), 1)
        path, profile_id = urls[0]
        response = desktop.get(path)
        self.assertEqual(response.mimetype, "image/jpeg")
        self.assertIn("no-store", response.headers["Cache-Control"])
        self.assertEqual(self.desktop_client("B" * 43).get(path).status_code, 404)
        self.assertEqual(self.client.get(path).status_code, 404)
        self.assertEqual(desktop.get(path+"old").status_code, 404)
        self.assertIn(path, desktop.get("/login?profile="+profile_id).text)
        self.assertNotIn(path, desktop.get("/login?add=1").text)
        self.post(desktop, f"/login/profiles/{profile_id}", {}, form="/login")
        self.assertEqual(desktop.get(path).status_code, 404)
        self.post(desktop, "/logout", {}, form="/")
        self.assertIn(path, desktop.get("/login").text)
        self.post(desktop, f"/login/profiles/{profile_id}/remove", {}, form="/login")
        self.assertEqual(desktop.get(path).status_code, 404)

    def test_desktop_profile_picker_and_removal(self):
        self.register(self.client, "member@example.org")
        self.register(self.client, "second@example.org")
        desktop = self.desktop_client()
        self.login(desktop, "member")
        self.post(desktop, "/switch-profile", {}, form="/")
        self.assertIn("Добавить профиль", desktop.get("/login").text)
        self.assertEqual(self.post(desktop, "/login?add=1", {
            "identity": "second", "password": self.password,
        }).status_code, 302)
        with self.app.app_context():
            member_id = db.session.scalar(db.select(User.id).filter_by(username="member"))
            second_id = db.session.scalar(db.select(User.id).filter_by(username="second"))
        self.assertEqual(self.desktop_client().get("/start").headers["Location"], "/login")
        restarted = self.desktop_client()
        chooser = restarted.get("/login").text
        self.assertIn(f'/login/profiles/{member_id}/remove', chooser)
        self.assertIn(f'/login/profiles/{second_id}/remove', chooser)
        another = self.desktop_client("B" * 43)
        self.assertNotIn("Выбор профиля", another.get("/login").text)
        self.assertEqual(self.post(another, f"/login/profiles/{member_id}", {}, form="/login").status_code, 404)
        self.assertEqual(self.post(restarted, f"/login/profiles/{member_id}", {}, form="/login").headers["Location"], "/")
        self.post(restarted, "/logout", {}, form="/")
        result = self.post(restarted, f"/login/profiles/{member_id}", {}, form="/login")
        self.assertEqual(result.headers["Location"], f"/login?profile={member_id}")
        self.assertIn('value="member"', restarted.get(result.headers["Location"]).text)
        self.post(restarted, f"/login/profiles/{member_id}/remove", {}, form="/login")
        self.assertNotIn(f'/login/profiles/{member_id}/remove', restarted.get("/login").text)
        with self.app.app_context():
            self.assertIsNotNone(db.session.get(User, member_id))
            self.assertEqual(db.session.scalars(db.select(DeviceProfile.user_id)).all(), [second_id])
        self.assertEqual(self.desktop_client().get("/start").headers["Location"], "/")

    def test_chat_check_and_private_incident_export(self):
        other = self.app.test_client()
        for client, address in ((self.client, "member@example.org"), (other, "second@example.org")):
            self.register(client, address)
            self.login(client, address)
        transcript = "Срочно переведи 5000 тенге на безопасный счёт, сообщи код подтверждения. Личный маркер."
        url = self.post(self.client, "/check", {"kind": "screenshot", "value": transcript}).headers["Location"]
        text = self.client.get(url).text
        self.assertIn("безопасным счётом", text)
        self.assertNotIn("Личный маркер", text)
        self.assertIn("Инциденты", text)
        with patch("cybersafe.ocr.read_screenshot", return_value=transcript) as read:
            response = self.post(self.client, "/check", {"kind": "screenshot", "image": (BytesIO(b"fake"), "chat.png")})
            self.assertEqual(response.status_code, 302)
            read.assert_called_once_with(b"fake")
        response = self.post(self.client, "/incidents", {"scenario": "payment", "title": "Случай с переводом"})
        path = response.headers["Location"]
        self.assertIn("Хронология", self.client.get(path).text)
        self.post(self.client, path, {"action": "note", "body": "Связался с банком"})
        self.post(self.client, path, {"action": "close"})
        export = self.client.get(path + "/export")
        self.assertEqual(export.mimetype, "text/plain")
        self.assertIn("Связался с банком", export.text)
        self.assertIn("Закрыт", export.text)
        self.assertEqual(other.get(path).status_code, 404)
        self.assertEqual(other.get(path + "/export").status_code, 404)
        self.assertEqual(self.post(other, path, {"action": "delete"}, form="/incidents").status_code, 404)
        self.post(self.client, path, {"action": "delete"})
        with self.app.app_context():
            self.assertIsNone(db.session.scalar(db.select(IncidentNote)))

    def test_report_queue_repeat_domains_and_permissions(self):
        staff = self.app.test_client()
        owner = self.app.test_client()
        for client, username in ((self.client, "member"), (staff, "staff"), (owner, "owner")):
            self.register(client, f"{username}@example.org")
        with self.app.app_context():
            for user in db.session.scalars(db.select(User)):
                user.role = {"staff": "admin", "owner": "superadmin"}.get(user.username, "user")
                user.name = user.username
                if user.username == "staff":
                    staff_id = user.id
            db.session.commit()
        for client, username in ((self.client, "member"), (staff, "staff"), (owner, "owner")):
            self.login(client, username)
        for url in ("https://example.org/one", "http://example.org/two", "https://example.net/three"):
            self.post(self.client, "/reports", {"url": url})
        with self.app.app_context():
            report_id = db.session.scalar(db.select(Report.id).where(Report.url.like("%/one")))
        change = f"/reports/{report_id}/status"
        self.assertEqual(self.post(self.client, change, {"status": "reviewed"}, form="/reports").status_code, 403)
        self.assertEqual(self.post(staff, change, {"status": "new", "priority": "urgent",
                                                   "assigned_to": str(staff_id)}, form="/reports").status_code, 302)
        queue = staff.get("/reports?priority=urgent&assignee=mine").text
        self.assertIn("example.org/one", queue)
        self.assertNotIn("example.org/two", queue)
        summary = staff.get("/admin/domains").text
        self.assertIn("domain=example.org", summary)
        self.assertNotIn("example.net", summary)
        self.assertEqual(self.client.get("/admin/domains").status_code, 403)
        self.assertEqual(staff.get("/admin/ai").status_code, 403)
        self.assertIn("Последние 14 дней", owner.get("/admin/ai").text)

    def test_shared_ai_limits_and_safe_payload(self):
        self.app.config.update(AI_PROVIDER="gemini", AI_API_KEY="shared-test-key-no-network",
                               AI_MODEL="gemini-3.1-flash-lite", AI_DAILY_LIMIT=1, AI_PROJECT_DAILY_LIMIT=1)
        other = self.app.test_client()
        checks = []
        for client, address in ((self.client, "member@example.org"), (other, "second@example.org")):
            self.register(client, address)
            self.login(client, address)
            check = self.post(client, "/check", {"kind": "link", "value": "http://example.org/?key=private"})
            checks.append(check.headers["Location"])
        url = checks[0]
        reply = httpx.Response(200, request=httpx.Request("POST", "https://generativelanguage.googleapis.com"),
                               json={"candidates": [{"content": {"parts": [{"text": "Проверьте источник отдельно."}]}}]})
        with patch("cybersafe.ai.httpx.post", return_value=reply) as submit:
            self.post(self.client, "/account", {"action": "ai", "key": "ignored-personal-key", "enabled": "1"})
            result = self.post(self.client, url, {"action": "ai"}, follow=True)
            self.assertIn("Проверьте источник отдельно.", result.get_data(as_text=True))
            self.assertEqual(submit.call_args.kwargs["headers"]["x-goog-api-key"], "shared-test-key-no-network")
            self.assertNotIn("example.org", str(submit.call_args.kwargs["json"]))
            self.assertNotIn("private", str(submit.call_args.kwargs["json"]))
            result = self.post(self.client, url, {"action": "ai"}, follow=True)
            self.assertIn("Проверьте источник отдельно.", result.text)
            extra_url = self.post(self.client, "/check", {"kind": "link", "value": "http://example.net"}).headers["Location"]
            result = self.post(self.client, extra_url, {"action": "ai"}, follow=True)
            self.assertIn("Ваш дневной лимит", result.text)
            self.assertEqual(submit.call_args.kwargs["json"]["generationConfig"], {
                "maxOutputTokens": 320, "thinkingConfig": {"thinkingLevel": "MINIMAL"},
            })
            result = self.post(other, checks[1], {"action": "ai"}, follow=True)
            self.assertIn("Дневной лимит ИИ проекта", result.text)
            self.assertEqual(submit.call_count, 1)
        with self.app.app_context():
            self.assertIsNone(db.session.scalar(db.select(User).filter_by(username="member")).ai_key)
            self.assertEqual(db.session.scalars(db.select(AiUsage.count)).all(), [1])
            self.assertEqual(db.session.scalar(db.select(AiProjectUsage.count)), 1)
        integrations = self.client.get("/account?section=integrations").text
        self.assertNotIn("shared-test-key-no-network", integrations)
        self.assertNotIn('name="key"', integrations)



    def test_registration_code_and_change_email(self):
        self.app.config.update(SMTP_HOST="smtp.example.org", SMTP_FROM="sender@example.org")
        signup = {"name": "Проверка", "username": "member", "password": self.password,
                  "confirm_password": self.password, "email": "member@example.org"}
        self.post(self.client, "/register", signup)
        with self.app.app_context():
            self.assertIsNone(db.session.scalar(db.select(User)))
        with patch("cybersafe.mail.smtplib.SMTP") as smtp:
            send = smtp.return_value.send_message
            fields = {"action": "send", "email": signup["email"]}
            page = self.post(self.client, "/register", fields, follow=True)
            self.assertRegex(page.text, r'data-cooldown="(90|89)"')
            mail = send.call_args.args[0]
            self.assertIn("регистрации", mail["Subject"])
            code = re.search(r"Ваш код: (\d{6})", mail.get_body(preferencelist=("plain",)).get_content())[1]
            self.post(self.client, "/register", fields)
            self.assertEqual(send.call_count, 1)
            self.post(self.app.test_client(), "/register", dict(signup, code=code))
            self.post(self.client, "/register", dict(signup, code="000000" if code != "000000" else "000001"))
            with self.app.app_context():
                self.assertIsNone(db.session.scalar(db.select(User)))
                self.assertEqual(db.session.scalar(db.select(AddressChallenge)).attempts, 1)
            self.post(self.client, "/register", dict(signup, code=code, email="substitute@example.org"))
            self.login(self.client, "member")
            other = self.app.test_client()
            self.login(other, "member")
            new = "updated@example.org"
            self.post(self.client, "/account", {"action": "change_email", "email": new, "current_password": "wrong"})
            self.assertEqual(send.call_count, 1)
            self.post(self.client, "/account", {"action": "change_email", "email": new, "current_password": self.password})
            self.assertEqual(send.call_count, 2)
            msg = send.call_args.args[0]
            self.assertEqual(msg["To"], new)
            code = re.search(r"Ваш код: (\d{6})", msg.get_body(preferencelist=("plain",)).get_content())[1]
            self.post(other, "/account", {"action": "apply_email", "code": code})
            with self.app.app_context():
                self.assertEqual(db.session.scalar(db.select(User)).email, signup["email"])
            self.post(self.client, "/account", {"action": "apply_email", "code": code})
            self.assertEqual(other.get("/account").status_code, 302)
            self.login(other, new)
            with self.app.app_context():
                self.assertIsNotNone(db.session.scalar(db.select(User)).email_verified_at)
                self.assertIsNone(db.session.scalar(db.select(AddressChallenge)))

    def test_superadmin_grant_and_withdraw(self):
        self.register(self.client, "owner@example.org")
        self.register(self.client, "peer@example.org")
        with self.app.app_context():
            owner, peer = db.session.scalars(db.select(User).order_by(User.id)).all()
            owner.role = "superadmin"
            db.session.commit()
            path = f"/admin/users/{peer.id}"
        self.login(self.client, "owner")
        other = self.app.test_client()
        self.login(other, "peer")
        fields = {"action": "role", "role": "superadmin"}
        self.post(self.client, path, fields, form="/admin/users")
        self.assertEqual(other.get("/admin/data").status_code, 403)
        self.post(self.client, path, dict(fields, current_password=self.password), form="/admin/users")
        self.assertEqual(other.get("/admin/data").status_code, 302)
        self.login(other, "peer")
        self.assertEqual(other.get("/admin/data").status_code, 200)
        self.post(self.client, path, dict(fields, role="admin", current_password=self.password), form="/admin/users")
        self.login(other, "peer")
        self.assertEqual(other.get("/admin/data").status_code, 403)
        self.assertEqual(other.get("/admin").status_code, 200)

    def test_support_chat_escalation_privacy(self):
        self.app.config.update(AI_API_KEY="test-only", AI_PROVIDER="gemini")
        self.register(self.client, "member@example.org")
        self.register(self.client, "staff@example.org")
        with self.app.app_context():
            db.session.scalar(db.select(User).where(User.username == "staff")).role = "admin"
            db.session.commit()
        staff = self.app.test_client()
        self.login(staff, "staff")
        self.login(self.client, "member")
        fields = {"action": "reply", "body": "Как проверить ссылку https://example.com/test?key=123456"}
        with patch("cybersafe.ai.generate", return_value="Проверьте ссылку в приложении.") as generate:
            page = self.post(self.client, "/chat", fields, follow=True)
            self.assertIn("Проверьте ссылку в приложении.", page.text)
            self.assertNotIn("example.com", generate.call_args.args[1])
            self.assertNotIn('value="handoff"', page.text)
            self.assertEqual(self.post(self.client, "/chat", {"action": "handoff"}).status_code, 400)
            with self.app.app_context():
                tid = db.session.scalar(db.select(Ticket.id))
            path = f"/support/{tid}"
            self.assertEqual(staff.get(path).status_code, 404)
            self.assertNotIn(f'href="{path}"', staff.get("/support").text)
            page = self.post(self.client, "/chat", dict(fields, body="Что дальше?"), follow=True)
            self.assertIn('value="handoff"', page.text)
            self.assertEqual(self.post(self.client, "/chat", {"action":"handoff"}).location, path)
            self.assertIn("Что дальше?", staff.get(path).text)
            self.post(staff, path, {"action":"reply","body":"Ответ оператора"})
            self.assertTrue(self.client.get(path + "?since=before").json["changed"])
            self.assertIn("Ответ оператора", self.client.get("/chat", follow_redirects=True).text)
            self.post(self.client, path, {"action":"reply","body":"Спасибо"})
            self.assertEqual(generate.call_count, 2)
        self.post(self.client, path, {"action":"close"})
        self.app.config["AI_API_KEY"] = ""
        page = self.post(self.client, "/chat", fields, follow=True)
        self.assertIn('value="handoff"', page.text)

    def test_dashboard_archive_and_export(self):
        self.register(self.client, "member@example.org")
        self.login(self.client, "member")
        path = self.post(self.client, "/check", {"kind":"sms","value":"Срочно переведи 5000 тенге на безопасный счёт"}).location
        self.assertIn("Что сделать дальше", self.client.get(path).text)
        self.assertIn("SMS-сообщение", self.client.get("/?filter=sms").text)
        self.assertNotIn("SMS-сообщение", self.client.get("/?filter=email").text)
        self.post(self.client, path, {"action": "note", "note": "Сохранить до понедельника"})
        self.post(self.client, path, {"action": "favorite"})
        self.post(self.client, path, {"action": "archive", "origin": "history"})
        self.assertIn("SMS-сообщение", self.client.get("/archive").text)
        self.assertIn("SMS-сообщение", self.client.get("/quarantine").text)
        self.assertNotIn("SMS-сообщение", self.client.get("/history").text)
        self.assertNotIn("SMS-сообщение", self.client.get("/history/export").text)
        self.assertIn("Сохранить до понедельника", self.client.get("/history/export?archive=1").text)
        self.assertIn("В архиве — 1", self.client.get("/analytics/report").text)
        self.assertNotIn("SMS-сообщение", self.client.get("/archive?q=unknown").text)
        self.post(self.client, path, {"action":"safe"})
        self.assertIn("SMS-сообщение", self.client.get("/archive?q=понедельника&favorite=1").text)
        self.post(self.client, path, {"action": "restore", "origin": "archive"})
        self.assertNotIn("SMS-сообщение", self.client.get("/archive").text)
        restored = self.client.get("/history?favorite=1").text
        self.assertIn("SMS-сообщение", restored)
        self.assertIn("Ваша отметка · безопасно", restored)
        self.assertIn("Сохранить до понедельника", self.client.get(path).text)
        self.assertEqual(self.client.get("/analytics").status_code, 200)
        self.assertEqual(self.client.get("/extension?download=1").mimetype,"application/zip")


    def test_personal_scanner_options_and_account_isolation(self):
        self.register(self.client, "member@example.org")
        self.register(self.client, "other@example.org")
        self.login(self.client, "member")
        self.post(self.client, "/account", {"action":"scanner", "scanner":"sms", "quarantine":"high",
                                            "private_checks":"1"})
        self.post(self.client, "/account", {"action":"interface", "hide_chat":"1", "hide_identity":"1",
                                           "reduce_motion":"1"})
        self.post(self.client, "/account", {"action":"notifications", "login_alerts":"1",
                                            "risk_alerts":"1", "show_notification_badge":"1"})
        self.assertIn("Текст SMS", self.client.get("/check").text)
        self.assertIn('data-motion="reduce"', self.client.get("/").text)
        self.assertNotIn('class="support-fab"', self.client.get("/").text)
        for section in ("application","notifications","scanner","integrations","profile","security","appearance"):
            self.assertEqual(self.client.get("/account?section="+section).status_code,200)
        other=self.app.test_client()
        self.login(other, "other")
        self.assertIn("Адрес сайта", other.get("/check").text)
        invalid = self.post(other, "/check", {"kind": "link", "value": "", "private": "1"})
        self.assertEqual(invalid.status_code, 400)
        self.assertIn('name="private" value="1" checked', invalid.text)
        self.assertIn('class="support-fab"',other.get("/").text)
        payload={"kind":"sms","value":"Срочно переведи 5000 тенге на безопасный счёт, сообщи пароль и код подтверждения"}
        result=self.post(self.client,"/check",payload)
        self.assertIn("Без сохранения в историю",result.text)
        self.assertIn("Что сделать дальше",result.text)
        self.assertNotIn("5000",result.text)
        self.assertIn("Без сохранения в историю",self.post(self.client,"/check",{"kind":"link","value":"https://example.org"}).text)
        with self.app.app_context():
            self.assertIsNone(db.session.scalar(db.select(CheckRecord)))
            self.assertIsNone(db.session.scalar(db.select(Notification)))
        self.post(self.client,"/check",dict(payload,private="0"))
        self.assertIn("SMS-сообщение",self.client.get("/quarantine").text)
        self.assertIn("Высокий риск",self.client.get("/notifications").text)
        self.assertNotIn("SMS-сообщение",other.get("/quarantine").text)
        restarted=self.app.test_client()
        self.login(restarted,"member")
        self.assertIn("Вход в аккаунт",restarted.get("/notifications").text)
        self.post(restarted,"/account",{"action":"scanner","scanner":"invalid","quarantine":"invalid"})
        self.assertIn("Текст SMS",restarted.get("/check").text)

    def test_avatar_upload_is_private(self):
        self.register(self.client, "member@example.org")
        self.login(self.client, "member")
        image = BytesIO()
        Image.new("RGB",(70,120),"white").save(image,format="PNG")
        image.seek(0)
        page = self.post(self.client, "/account", {"action":"avatar", "photo":(image,"avatar.png")},follow=True)
        path = re.search(r'src="(/account/avatar/\w+)"',page.text)[1]
        response = self.client.get(path)
        self.assertEqual(response.mimetype, "image/jpeg")
        with Image.open(BytesIO(response.data)) as pic:
            self.assertEqual(pic.size,(192,192))
        other=self.app.test_client()
        self.register(other,"second@example.org")
        self.login(other,"second")
        self.assertEqual(other.get(path).status_code,404)
        self.post(self.client,"/account",{"action":"avatar","photo":(BytesIO(b"not image"),"bad.png")})
        self.assertEqual(self.client.get(path).status_code,200)
        self.post(self.client,"/account",{"action":"remove_avatar"})
        self.assertEqual(self.client.get(path).status_code,404)

    def test_staff_workspaces_and_filters(self):
        self.register(self.client,"member@example.org")
        self.register(self.client,"staff@example.org")
        self.register(self.client,"owner@example.org")
        with self.app.app_context():
            member,staff,owner = db.session.scalars(db.select(User).order_by(User.id)).all()
            staff.role,owner.role="admin","superadmin"
            db.session.add_all([Ticket(subject="Срочный вопрос",user_id=member.id,status="open"),
                                Ticket(subject="Личная беседа",user_id=member.id,status="bot"),
                                Report(user_id=member.id,url="https://urgent.example.org",details="тест",
                                       domain="urgent.example.org",priority="urgent",assigned_to_id=staff.id)])
            db.session.commit()
        self.login(self.client,"member")
        home = self.client.get("/").text
        self.assertIn('class="more-nav"',home)
        self.assertNotIn('href="/admin"',home)
        self.assertNotIn("Telegram",home)
        team = self.app.test_client()
        self.login(team,"staff")
        self.assertNotIn("Сводка администратора", self.client.get("/account?section=application").text)
        self.assertIn("Сводка администратора", team.get("/account?section=application").text)
        self.post(team, "/account", {"action": "preferences", "start_page": "dashboard", "startup_only": "1"})
        self.assertEqual(team.get("/start").location, "/admin")
        self.post(self.client, "/account", {"action": "preferences", "start_page": "dashboard", "startup_only": "1"})
        self.assertEqual(self.client.get("/start").location, "/")
        desk=team.get("/admin").text
        self.assertIn("Срочный вопрос",desk)
        self.assertNotIn("Личная беседа",desk)
        self.assertIn("urgent.example.org",desk)
        self.assertNotIn('href="/admin/data"',desk)
        self.assertEqual(team.get("/admin/audit").status_code,403)
        self.assertIn("urgent.example.org",team.get("/reports?report=1").text)
        self.assertIn("staff@example.org",team.get("/admin/users?role=admin&state=active").text)
        self.assertNotIn("member@example.org",team.get("/admin/users?role=admin&state=active").text)
        self.assertEqual(team.get("/admin/users?state=invalid").status_code,400)
        boss = self.app.test_client()
        self.login(boss,"owner")
        self.assertIn('href="/admin/data"',boss.get("/admin").text)
        for endpoint in ("/admin/users","/admin/ai","/admin/audit","/admin/data","/admin/domains","/support","/reports"):
            self.assertEqual(boss.get(endpoint).status_code,200)

if __name__ == "__main__":
    unittest.main()
