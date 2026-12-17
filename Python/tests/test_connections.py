"""Local end-to-end test for invitations, independent Windows clients and stop."""
import re
import ssl
from secrets import token_urlsafe
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import httpx

from cybersafe.auth import DEVICE_HEADER
from cybersafe.models import CheckRecord, db
from cybersafe.sharing import Connections, INVITE_HEADER
from cybersafe.windows import parse_connection
from demo_database import demo_app


class ConnectionTests(unittest.TestCase):
    def test_connection_format(self):
        from cybersafe.sharing import private_address
        self.assertTrue(private_address("100.64.0.20"))
        self.assertFalse(private_address("100.128.0.10"))
        url, token, cert = parse_connection("https://demo.trycloudflare.com/#" + "a" * 48)
        self.assertEqual(url.toString(), "https://demo.trycloudflare.com/")
        self.assertEqual(token, "a" * 48)
        self.assertIsNone(cert)
        for bad in ("http://demo.example.org", "https://demo.example.org/#bad",
                    "https://demo.trycloudflare.com.ex.org/#" + "a"*48,
                    "https://127.0.0.1/#" + "a"*48 + "." + "b"*64):
            with self.assertRaises(ValueError):
                parse_connection(bad)

    def test_invite_and_revocation(self):
        folder = self.enterContext(TemporaryDirectory())
        device = token_urlsafe(32)
        app = demo_app(folder, device)
        def dispose():
            with app.app_context():
                db.session.remove()
                db.engine.dispose()
        self.addCleanup(dispose)
        app.config["SERVER_NAME"] = "127.0.0.1"
        manager = Connections(app)
        self.addCleanup(manager.close)
        app.extensions["connections"] = manager
        owner = app.test_client()
        owner.environ_base["HTTP_" + DEVICE_HEADER.upper().replace("-", "_")] = device

        def csrf(page):
            return re.search(r'name="csrf_token" value="([^"]+)"', page.text)[1]

        initial = owner.get("/start", follow_redirects=True)
        owner.post("/login/profiles/3", data={"csrf_token":csrf(initial)}, follow_redirects=True)
        with patch("cybersafe.sharing.interfaces", return_value=["127.0.0.1"]):
            page = owner.get("/admin/connections")
            self.assertIn("Создать приглашение", page.text)
            opened = owner.post("/admin/connections", data={"mode":"lan", "address":"127.0.0.1",
                                                            "csrf_token":csrf(page)}, follow_redirects=True)
            entry = manager.endpoint
            self.assertIn(entry.invite, opened.text)
        with patch("cybersafe.sharing.private_address", return_value=True):
            url, token, cert = parse_connection(entry.invite)
            bad = entry.invite[:-1]+("0" if entry.invite[-1]!="0" else "1")
            with self.assertRaises(ValueError):
                parse_connection(bad)
        context = ssl.create_default_context(cadata=bytes(cert.toPem()).decode())
        with httpx.Client(base_url=url.toString(), verify=context, trust_env=False, timeout=6,
                          follow_redirects=True) as client:
            self.assertEqual(client.get("/start").status_code, 403)
            client.headers[INVITE_HEADER] = token
            client.headers[DEVICE_HEADER] = token_urlsafe(32)
            page = client.get("/start")
            self.assertNotIn("Выбор профиля", page.text)
            from werkzeug.security import generate_password_hash
            from cybersafe.models import User
            password = token_urlsafe(24)
            with app.app_context():
                account = db.session.get(User, 1)
                username = account.username
                account.password_hash = generate_password_hash(password)
                db.session.commit()
            page = client.post("/login", data={"csrf_token":csrf(page), "identity":username, "password":password})
            self.assertIn("Алия", page.text)
            self.assertEqual(client.get("/admin/connections").status_code, 403)
            self.assertEqual(client.get("/admin/data/local").status_code, 403)
            page = client.get("/check?kind=link")
            checked = client.post("/check", data={"csrf_token":csrf(page), "kind":"link",
                                                   "value":"https://cross-device.example.org", "private":"0"})
            self.assertEqual(checked.status_code, 200)
            with app.app_context():
                self.assertIsNotNone(db.session.scalar(db.select(CheckRecord).where(
                    CheckRecord.display.contains("cross-device.example.org"))))
        # The original device sees the result written by the second client.
        original = app.test_client()
        original.environ_base.update(owner.environ_base)
        initial = original.get("/start", follow_redirects=True)
        original.post("/login/profiles/1", data={"csrf_token":csrf(initial)}, follow_redirects=True)
        self.assertIn("cross-device.example.org", original.get("/history").text)
        owner.post("/admin/connections", data={"mode":"stop", "csrf_token":csrf(opened)})
        self.assertFalse(entry.active)
        self.assertFalse(entry.thread.is_alive())
        self.assertIsNone(manager.endpoint)
