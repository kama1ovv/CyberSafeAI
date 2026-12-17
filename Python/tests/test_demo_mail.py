import re
import tempfile
import unittest
from unittest.mock import patch

import httpx

from cybersafe import demo_mail
from cybersafe.models import db, User
from cybersafe.mail import mail_ready
from demo_database import demo_app


class DemoVerification(unittest.TestCase):
    def test_personal_registration_and_recovery(self):
        self.check_registration(personal=True)

    def test_registration_and_recovery(self):
        self.check_registration(personal=False)

    def check_registration(self, personal):
        records = {}
        base = "https://demo.invalid"

        def service(url, *, json, **kwargs):
            self.assertTrue(set(json) <= {"purpose","id","email","code"})
            self.assertEqual(json["email"], "demo-test@example.com")
            self.assertEqual(len(json["id"]), 64)
            self.assertIn(json["purpose"], ("register", "reset"))
            if url == base + "/send":
                self.assertNotIn("code", json)
                records[json["purpose"]] = json["id"]
                ok = True
            else:
                self.assertEqual(url, base + "/verify")
                ok = json["id"] == records.get(json["purpose"]) and json["code"] == "031204"
            return httpx.Response(200,json={"ok":ok},request=httpx.Request("POST",url))

        with tempfile.TemporaryDirectory() as folder, patch.object(demo_mail,"ORIGIN",base), \
                patch.object(demo_mail.httpx,"post",side_effect=service):
            app = demo_mail.personal_app(folder) if personal else demo_app(folder, "z"*43)
            self.assertNotIn("local_snapshot", app.extensions)
            self.assertNotIn("connections", app.extensions)
            app.config.update(TESTING=True,SERVER_NAME="127.0.0.1")
            client = app.test_client()
            client.environ_base["HTTP_X_CYBERSAFE_DEVICE"]="z"*43
            def post(url, **values):
                token = re.search(r'name="csrf_token" value="([^"]+)"',client.get(url).text)[1]
                return client.post(url,data={"csrf_token":token, **values})
            try:
                self.assertIn("Регистрация", client.get("/start?initial=1").text)
                address="demo-test@example.com"
                self.assertEqual(post("/register",action="send",email=address).status_code,302)
                self.assertIn("register", records)
                pw="Demo-Random17!Fresh"
                args=dict(name="Тест",username="sample",password=pw,confirm_password=pw)
                self.assertIn("Проверьте код",post("/register",code="111222",**args).text)
                self.assertEqual(post("/register",code="031204",**args).status_code,302)
                with app.app_context():
                    self.assertFalse(mail_ready())
                    user = db.session.scalar(db.select(User).where(User.email==address))
                    self.assertIsNotNone(user.email_verified_at)
                if personal:
                    with app.app_context():
                        db.engine.dispose()
                    app = demo_mail.personal_app(folder)
                    app.config.update(TESTING=True, SERVER_NAME="127.0.0.1")
                    client = app.test_client()
                post("/recover",action="send",identity=address)
                self.assertIn("reset", records)
                self.assertNotEqual(records["register"],records["reset"])
                reset=dict(action="reset",identity=address,code="031204",password=pw+"!",confirm_password=pw+"!")
                self.assertEqual(post("/recover",**reset).status_code,302)
                self.assertIn("Код неверен",post("/recover",**reset).text)
                self.assertEqual(post("/login?add=1",identity=address,password=pw+"!").status_code,302)
                self.assertEqual(client.get("/history").status_code,200)
            finally:
                with app.app_context():db.engine.dispose()
