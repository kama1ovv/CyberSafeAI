"""Keep a local, encrypted copy of committed cloud data."""

import hashlib
import hmac
import os
import shutil
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import Event, Thread

import keyring
from filelock import FileLock
from keyring.errors import KeyringError
from sqlalchemy import create_engine, event
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool
from sqlcipher3 import dbapi2 as cipher
from flask import current_app, has_app_context


class SnapshotError(Exception):
    pass


def _open_cipher(path, password, *, readonly=False):
    target = path.as_uri() + "?mode=ro" if readonly else path
    connection = cipher.connect(str(target), uri=readonly, timeout=5)
    try:
        connection.set_key(password)
        if readonly:
            connection.execute("PRAGMA query_only = ON")
        return connection
    except Exception:
        connection.close()
        raise


class Snapshot:
    def __init__(self, engine, metadata, instance_path, vault=keyring):
        self.engine = engine
        self.metadata = metadata
        self.path = Path(instance_path).resolve() / "neon-snapshot.sqlite3"
        self.browser_path = self.path.with_suffix(".db")
        installation = hashlib.sha256(os.fsencode(self.path)).hexdigest()[:24]
        self.service = f"CyberSafeAI.SQLite.{installation}"
        self.vault = vault
        self.lock = FileLock(str(self.path) + ".lock", timeout=10)
        self.last_error = None
        self._pending = Event()
        self._closed = Event()
        self._worker = None

    def password(self):
        try:
            return self.vault.get_password(self.service, "snapshot")
        except KeyringError as exc:
            raise SnapshotError("Хранилище ключей операционной системы недоступно.") from exc

    def updated_at(self):
        try:
            return datetime.fromtimestamp(self.path.stat().st_mtime, timezone.utc)
        except FileNotFoundError:
            return None

    def _copy(self, path, password):
        target = create_engine(
            "sqlite://", module=cipher, poolclass=NullPool,
            creator=lambda: _open_cipher(path, password),
        )
        try:
            with self.engine.connect() as source:
                if source.dialect.name == "postgresql":
                    source = source.execution_options(
                        isolation_level="REPEATABLE READ", postgresql_readonly=True,
                    )
                with source.begin(), target.begin() as destination:
                    self.metadata.create_all(destination)
                    for table in self.metadata.sorted_tables:
                        result = source.execute(table.select())
                        with closing(result):
                            rows = result.mappings()
                            for batch in rows.partitions(500):
                                destination.execute(table.insert(), [dict(row) for row in batch])
        finally:
            target.dispose()

    def _publish(self, password):
        with NamedTemporaryFile(prefix=".snapshot-", suffix=".sqlite3", dir=self.path.parent,
                                delete=False) as handle:
            temporary = Path(handle.name)
        try:
            self._copy(temporary, password)
            # Stage identical encrypted files from one consistent Neon transaction.
            with NamedTemporaryFile(prefix=".browser-", suffix=".db", dir=self.path.parent,
                                    delete=False) as handle:
                browser = Path(handle.name)
            try:
                shutil.copyfile(temporary, browser)
                os.replace(browser, self.browser_path)
                try:
                    os.replace(temporary, self.path)
                except OSError:
                    # Keep both copies readable with the previous password if a viewer holds the main file.
                    if self.path.is_file():
                        shutil.copyfile(self.path, browser)
                        os.replace(browser, self.browser_path)
                    else:
                        self.browser_path.unlink(missing_ok=True)
                    raise
            finally:
                browser.unlink(missing_ok=True)
        finally:
            temporary.unlink(missing_ok=True)

    def refresh(self, *, require_password=False):
        try:
            with self.lock:
                password = self.password()
                if password:
                    self._publish(password)
                elif require_password:
                    raise SnapshotError("Сначала задайте пароль локальной копии.")
        except (OSError, cipher.Error, SQLAlchemyError) as exc:
            raise SnapshotError(
                "Не удалось обновить копию. Проверьте доступ к Neon и закройте файл в DB Browser."
            ) from exc
        self.last_error = None

    def set_password(self, password):
        try:
            with self.lock:
                previous = self.password()
                self.vault.set_password(self.service, "snapshot", password)
                try:
                    self._publish(password)
                except (OSError, cipher.Error, SQLAlchemyError):
                    if previous is None:
                        self.vault.delete_password(self.service, "snapshot")
                    else:
                        self.vault.set_password(self.service, "snapshot", previous)
                    raise
        except KeyringError as exc:
            raise SnapshotError("Не удалось сохранить пароль в хранилище ключей системы.") from exc
        except (OSError, cipher.Error, SQLAlchemyError) as exc:
            raise SnapshotError(
                "Не удалось создать копию. Проверьте подключение к Neon и закройте файл в DB Browser."
            ) from exc
        self.last_error = None

    def read(self, table, columns, password, page, page_size=40):
        if not self.path.is_file():
            raise SnapshotError("Копия ещё не создана. Обновите её в настройках.")
        # Avoid materialising binary photos in the HTML table. Exports keep the originals.
        identifiers = ", ".join('length("avatar")' if table == "profile_options" and column == "avatar"
                                else f'"{column}"' for column in columns)
        # Table and column names come exclusively from the viewer's fixed catalog.
        query = f'SELECT {identifiers} FROM "{table}" ORDER BY rowid DESC LIMIT ? OFFSET ?'
        try:
            with self.lock, closing(_open_cipher(self.path, password, readonly=True)) as connection:
                rows = connection.execute(query, (page_size + 1, (page - 1) * page_size)).fetchall()
        except (OSError, cipher.Error) as exc:
            raise SnapshotError("Не удалось открыть копию. Проверьте пароль или обновите копию.") from exc
        return rows[:page_size], len(rows) > page_size

    def verify(self):
        """Check both published files without exporting or displaying any user data."""
        try:
            with self.lock:
                password = self.password()
                if not password or not self.path.is_file() or not self.browser_path.is_file():
                    raise SnapshotError("Создайте обе локальные копии в разделе «Данные проекта».")
                with closing(_open_cipher(self.path, password, readonly=True)) as connection:
                    if (connection.execute("PRAGMA quick_check").fetchall() != [("ok",)]
                            or connection.execute("PRAGMA foreign_key_check").fetchone() is not None):
                        raise SnapshotError("Нарушена целостность локальной копии. Обновите её из базы.")
                    for table in self.metadata.sorted_tables:
                        columns = connection.execute(f'PRAGMA table_info("{table.name}")')
                        if not set(table.columns.keys()).issubset(row[1] for row in columns):
                            raise SnapshotError("Структура локальной копии устарела. Обновите её из базы.")
                with self.path.open("rb") as source, self.browser_path.open("rb") as browser:
                    while chunk := source.read(1024 * 1024):
                        if chunk != browser.read(len(chunk)):
                            raise SnapshotError("Файлы локальной копии различаются. Обновите их из базы.")
                    if browser.read(1):
                        raise SnapshotError("Файлы локальной копии различаются. Обновите их из базы.")
                return len(self.metadata.tables)
        except (OSError, cipher.Error) as exc:
            raise SnapshotError("Не удалось прочитать копии. Закройте DB Browser и обновите файлы.") from exc

    def start(self):
        if self._worker is not None:
            return
        self._worker = Thread(target=self._run, name="cybersafe-snapshot", daemon=True)
        self._pending.set()
        self._worker.start()

    def queue(self):
        if self._worker is not None:
            self._pending.set()

    def stop(self):
        self._closed.set()
        self._pending.set()
        if self._worker is not None:
            self._worker.join(timeout=2)

    def _run(self):
        while not self._closed.is_set():
            self._pending.wait()
            if self._closed.wait(2):
                return
            self._pending.clear()
            try:
                self.refresh()
            except SnapshotError as exc:
                self.last_error = str(exc)
                if self._closed.wait(30):
                    return
                self._pending.set()


def access_tag(secret, password):
    key = secret.encode() if isinstance(secret, str) else secret
    return hmac.digest(key, b"local-snapshot\0" + password.encode(), "sha256").hex()


@event.listens_for(Session, "after_commit")
def _queue_snapshot(_session):
    if has_app_context():
        snapshot = current_app.extensions.get("local_snapshot")
        if snapshot:
            snapshot.queue()
