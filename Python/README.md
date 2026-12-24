# Запуск CyberSafe AI из Python

[Все варианты запуска](../README.md) · [Как подключить второй ПК](windows/START.txt)

Проверенная среда — Windows x64, CPython 3.12 x64 и PowerShell. Команды ниже выполняются из этой папки, рядом с `app.py`. Для установки библиотек нужен интернет.

## 1. Запуск приложения

Откройте эту папку в VS Code через **Файл → Открыть папку**. Создайте окружение в терминале.

Если Windows не находит команду `py`, проверьте `python --version`. Для Python 3.12 замените первую команду на `python -m venv .venv`. Если интерпретатор не добавлен в PATH, используйте полный путь к нему, например `& "C:\Python312\python.exe" -m venv .venv`.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Для следующего запуска достаточно последней команды. В VS Code с расширением Python Debugger можно выбрать **CyberSafe AI · Личный профиль** и нажать F5. Для показа без интернета выполните `.\.venv\Scripts\python.exe app.py demo` и выберите один из трёх учебных профилей.

## Личный профиль на этом ПК

При обычном запуске сразу откроется вход или сохранённый профиль. Для создания аккаунта выберите «Регистрация», запросите код по почте и создайте профиль. При следующем запуске используйте ту же команду. Личная база находится в `%LOCALAPPDATA%\CyberSafeAI\personal\profiles.sqlite3`. Она общая для трёх способов запуска на одном ПК и не синхронизируется с Neon.

Письма для личных и временных профилей отправляет [сервис кодов](../demo-mail). Внешние ключи не требуются. Настройки SMTP ниже предназначены для отдельной базы владельца.

## 2. Сервер владельца и первый администратор

Для работы с собственным сервером закройте деморежим. Для одного ПК достаточно SQLite. Программа создаст `instance/cybersafe.sqlite3` автоматически.

Если хотите начать сразу с PostgreSQL, **до создания администратора** скопируйте шаблон и укажите строку подключения в `DATABASE_URL`. Переключение базы не переносит существующие записи.

```powershell
if (!(Test-Path .env)) { Copy-Item .env.example .env }
```

Проверьте выбранную базу. В команде создания суперадминистратора замените учебный адрес своим. Пароль вводится в терминале дважды. Используйте 12–128 символов, заглавные и строчные буквы, цифру и специальный символ.

```powershell
.\.venv\Scripts\python.exe app.py db-info
.\.venv\Scripts\python.exe app.py create-admin --email owner@example.org
.\.venv\Scripts\python.exe app.py owner
```

Войдите по указанной почте и паролю. Для входа в общую базу используйте `app.py owner`. Настройте почту владельца для регистрации и восстановления пароля в этой базе. При запуске без аргументов открываются личные профили устройства.

## 3. Дополнительные сервисы

[Шаблон .env](.env.example) содержит только примеры. Создайте локальный `.env` командой из раздела 2. Уберите `#` только у нужных параметров и перезапустите приложение.

| Возможность | Что настроить на основном ПК |
| --- | --- |
| PostgreSQL, включая Neon | `DATABASE_URL` со строкой подключения, полученной у поставщика базы |
| Письма через Brevo API | `CYBERSAFE_BREVO_API_KEY` и `CYBERSAFE_SMTP_FROM` с подтверждённым адресом отправителя |
| Почта по SMTP | Параметры `CYBERSAFE_SMTP_HOST`, `PORT`, `SECURITY`, `USER`, `PASSWORD` и `FROM` с общим префиксом `CYBERSAFE_SMTP_` |
| Дополнительный ИИ | `CYBERSAFE_AI_PROVIDER`, `CYBERSAFE_AI_API_KEY` и при необходимости `CYBERSAFE_AI_MODEL`. Для локальной модели ключ не нужен. |

Диагностика подключения доступна командой `.\.venv\Scripts\python.exe app.py check-services`. Для локального окна оставьте `CYBERSAFE_HTTPS` и `CYBERSAFE_SERVER_URL` закомментированными. Не загружайте в Git рабочий `.env`, записи пользователей, резервные копии или приглашения.

## 4. Тесты и сборка

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests
.\.venv\Scripts\python.exe -m tests.benchmark
```

Чтобы посмотреть структуру SQLite в DB Browser for SQLite, создайте отдельный пример с вымышленными данными командой `.\.venv\Scripts\python.exe demo_database.py`. Откройте созданный `CyberSafeAI-Demo.db`. Команда не перезаписывает существующий файл.

Для сборки Windows из окружения Python 3.12 выполните `.\windows\build.ps1`. Сценарий устанавливает инструменты сборки во временный каталог, собирает EXE, выполняет самопроверку и создаёт MSI в новой соседней папке.

## Карта кода

| Что искать | Файлы |
| --- | --- |
| Точка входа, окно, сервер | [app.py](app.py), [desktop.py](cybersafe/desktop.py), [__init__.py](cybersafe/__init__.py) |
| Профили, сессии и почта | [auth.py](cybersafe/auth.py), [addresses.py](cybersafe/addresses.py), [mail.py](cybersafe/mail.py), [demo_mail.py](cybersafe/demo_mail.py) |
| Таблицы, обновления и копии | [models.py](cybersafe/models.py), [schema.py](cybersafe/schema.py), [snapshot.py](cybersafe/snapshot.py) |
| Сканер и принятие решений | [checks.py](cybersafe/checks.py), [decision.py](cybersafe/decision.py), [ocr.py](cybersafe/ocr.py) |
| Модель и примеры | [local_ml.py](cybersafe/local_ml.py), [fraud](cybersafe/fraud), [ai.py](cybersafe/ai.py) |
| Интерфейс и обучение | [templates](cybersafe/templates), [static](cybersafe/static), [learning.py](cybersafe/learning.py) |
| История, аналитика и поддержка | [main.py](cybersafe/main.py), [dashboard.py](cybersafe/dashboard.py), [support.py](cybersafe/support.py), [chat.py](cybersafe/chat.py) |
| Управление подключениями | [sharing.py](cybersafe/sharing.py), [windows.py](cybersafe/windows.py) |
