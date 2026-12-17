"""Optional timing checks with a disposable demo database. No live services."""
import re
from secrets import token_urlsafe
from statistics import median, quantiles
from tempfile import TemporaryDirectory
from time import perf_counter

from cybersafe.auth import DEVICE_HEADER
from cybersafe.checks import run_check
from cybersafe.fraud.examples import VALIDATION
from cybersafe.local_ml import classify_email, evaluation
from cybersafe.models import CheckRecord, db
from demo_database import demo_app


def measure(label, action, count):
    samples = []
    for i in range(count):
        start = perf_counter()
        action(i)
        samples.append((perf_counter() - start) * 1000)
    p95 = quantiles(samples, n=20, method="inclusive")[18]
    print(f"{label:<32} n={count:4}   median={median(samples):8.3f} ms   p95={p95:8.3f} ms")


def run():
    start = perf_counter()
    classify_email(run_check("email", "Тестовое сообщение"))
    print(f"Первый анализ с обучением · {(perf_counter()-start)*1000:.1f} мс")
    measure("Локальная модель и правила", lambda i: classify_email(
        run_check("email", VALIDATION[i % len(VALIDATION)][1])), 1000)
    measure("Сообщение, 20 000 знаков", lambda i: classify_email(
        run_check("sms", "Тест " * 4000)), 25)
    evaluation()
    measure("Повторное чтение оценок", lambda i: evaluation(), 100)
    with TemporaryDirectory(prefix="cybersafe-performance-") as folder:
        device = token_urlsafe(32)
        app = demo_app(folder, device)
        app.config["SERVER_NAME"] = "127.0.0.1"
        try:
            with app.app_context():
                db.session.execute(CheckRecord.__table__.insert(), [
                    dict(user_id=1, kind="email", display=f"Тест {i}", severity="medium",
                         findings=["Пример"], ai_advice="А" * 2000)
                    for i in range(2000)
                ])
                db.session.commit()
            client = app.test_client()
            client.environ_base["HTTP_" + DEVICE_HEADER.upper().replace("-", "_")] = device
            page = client.get("/start", follow_redirects=True)
            csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
            response = client.post("/login/profiles/1", data={"csrf_token": csrf[1]}, follow_redirects=True)
            if "Привет, Алия!" not in response.text:
                raise RuntimeError("Не удалось открыть учебный профиль.")
            print("Локальная SQLite · 2 000 дополнительных проверок · без отрисовки окна")
            for path in ("/", "/history", "/history?q=Тест", "/analytics/demo", "/learning",
                         "/?tour=start", "/check?tour=mail"):
                def render(_, url=path):
                    result = client.get(url)
                    if result.status_code != 200:
                        raise RuntimeError(f"HTTP {result.status_code} · {url}")
                render(0)
                measure(path, render, 25)
            csrf = re.search(r'name="csrf_token" value="([^"]+)"', client.get("/check?tour=mail").text)
            def exercise(_):
                result = client.post("/check?tour=mail", data={"csrf_token": csrf[1], "prediction": "high"})
                if result.status_code != 200 or 'data-guide="4"' not in result.text:
                    raise RuntimeError("Ошибка учебной проверки.")
            exercise(0)
            measure("Проверка учебного письма", exercise, 25)
        finally:
            with app.app_context():
                db.session.remove()
                db.engine.dispose()


if __name__ == "__main__":
    run()
