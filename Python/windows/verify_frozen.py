"""Run an isolated desktop health check against an ephemeral demo database."""
import json
import os
import tempfile
from pathlib import Path


def verify():
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication
    from cybersafe.desktop import run_desktop
    out = Path(os.environ["LOCALAPPDATA"]) / "CyberSafeAI" / "self-test.json"
    out.parent.mkdir(exist_ok=True, parents=True)
    checks = {}

    def record(name, test):
        try:
            checks[name] = bool(test())
        except Exception as error:
            checks[name] = type(error).__name__

    def ready(window, ok):
        checks["page"] = ok
        def finish(html):
            checks["registration"] = 'href="/register"' in html
            checks["profiles"] = html.count("Открыть профиль") == 3
            window.web.loadFinished.connect(check_login)
            window.navigate("/login?add=1")

        def check_login(loaded):
            window.web.loadFinished.disconnect(check_login)
            checks["login"] = loaded
            window.page.runJavaScript("""
                (() => {
                    const field = document.querySelector('#login-password');
                    const button = document.querySelector('.password-toggle');
                    if (!field || !button || button.hidden || field.type !== 'password') return false;
                    field.value = 'example';
                    field.setSelectionRange(2, 4);
                    button.click();
                    const visible = field.type === 'text' && field.selectionStart === 2 &&
                        field.selectionEnd === 4 && button.title === 'Скрыть пароль';
                    button.click();
                    return visible && field.type === 'password' && field.value === 'example'
                        && button.title === 'Показать пароль' && button.offsetWidth > 0;
                })()
            """, 0, finish_login)

        def finish_login(outcome):
            checks["password_toggle"] = bool(outcome)
            QApplication.instance().quit()

        window.page.toHtml(finish)
        QTimer.singleShot(12000, QApplication.instance().quit)

    try:
        with tempfile.TemporaryDirectory(prefix="CyberSafeAI-test-") as folder:
            checks["Qt"] = run_desktop(demo_dir=folder, on_ready=ready) == 0
        from cybersafe.demo_mail import personal_app
        from cybersafe.models import db
        with tempfile.TemporaryDirectory(prefix="CyberSafeAI-personal-test-") as folder:
            app = personal_app(folder)
            with app.app_context():
                app.config["SERVER_NAME"] = "127.0.0.1"
                checks["personal"] = "только на этом устройстве" in app.test_client().get("/register").text
                db.engine.dispose()
        from importlib import import_module
        for module in ("psycopg", "sqlcipher3", "keyring.backends.Windows", "zxingcpp",
                       "openpyxl", "reportlab.pdfgen.canvas", "httpx", "cheroot.wsgi"):
            record(module, lambda: import_module(module))
        from cybersafe.sharing import _tls
        record("LAN-TLS", lambda: len(_tls("127.0.0.1")[1]) == 64)
        from cybersafe.ocr import _engine
        record("OCR", _engine)
        from cybersafe.local_ml import classify_email
        from cybersafe.checks import run_check
        from cybersafe.main import TOUR_EXAMPLE
        record("scanner", lambda: classify_email(run_check("email", TOUR_EXAMPLE))["level"] == "high")
    except Exception as error:
        checks["error"] = type(error).__name__
    out.write_text(json.dumps(checks, indent=2), encoding="utf-8")
    return 0 if checks.get("password_toggle") and checks.get("profiles") and all(v is True for v in checks.values()) else 1
