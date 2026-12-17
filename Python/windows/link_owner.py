"""Connect this Windows account to the owner's existing CyberSafe AI configuration."""
import os
from pathlib import Path

root = Path(__file__).resolve().parents[1]
if not (root / ".env").is_file() or not (root / "app.py").is_file():
    raise SystemExit("Отсутствуют .env или app.py.")
settings = Path(os.environ["LOCALAPPDATA"]) / "CyberSafeAI"
settings.mkdir(parents=True, exist_ok=True)
# Store a local pointer only. Keys and database files stay in the original project.
(settings / "owner.txt").write_text(str(root), encoding="utf-8")
print("Основной компьютер привязан к рабочей папке.")
