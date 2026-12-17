"""Build an independent SQLite database from an allowlist, never decrypt pages in place."""
import sqlite3
from contextlib import closing

from .snapshot import SnapshotError, _open_cipher, cipher


# Each tuple holds the target schema and the corresponding safe projection.
# Free text, login details, original addresses, links and exact times stay encrypted.
VIEWS = {
    "user": ("id INTEGER PRIMARY KEY, name TEXT, role TEXT, active INTEGER",
             "id, 'Профиль ' || id, role, active"),
    "check_record": ("id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES user(id), kind TEXT, severity TEXT, "
                     "score INTEGER, favorite INTEGER, archived INTEGER, disposition TEXT",
                     "id, user_id, kind, severity, score, favorite, archived_at IS NOT NULL, disposition"),
    "ticket": ("id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES user(id), channel TEXT, status TEXT",
               "id, user_id, channel, status"),
    "ticket_message": ("id INTEGER PRIMARY KEY, ticket_id INTEGER REFERENCES ticket(id), "
                       "author_id INTEGER REFERENCES user(id), sender TEXT",
                       "id, ticket_id, author_id, sender"),
    "report": ("id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES user(id), status TEXT, priority TEXT, "
               "assigned_to_id INTEGER REFERENCES user(id)", "id, user_id, status, priority, assigned_to_id"),
    "quiz_run": ("id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES user(id), correct INTEGER, total INTEGER",
                 "id, user_id, correct, total"),
    "incident": ("id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES user(id), closed INTEGER", "id, user_id, closed"),
    "notification": ("id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES user(id), is_read INTEGER", "id, user_id, is_read"),
    "checklist_item": ("user_id INTEGER REFERENCES user(id), item_id TEXT, PRIMARY KEY(user_id,item_id)",
                       "user_id, item_id"),
    "audit_log": ("id INTEGER PRIMARY KEY, actor_id INTEGER REFERENCES user(id), action TEXT", "id, actor_id, action"),
}


def browser_database(snapshot, password):
    if not snapshot.path.is_file():
        raise SnapshotError("Обновите копию из Neon и повторите выгрузку.")
    try:
        with snapshot.lock, closing(_open_cipher(snapshot.path, password, readonly=True)) as src, \
                closing(sqlite3.connect(":memory:")) as dest:
            dest.execute("PRAGMA foreign_keys=ON")
            with dest:
                for table, (schema, projection) in VIEWS.items():
                    dest.execute(f'CREATE TABLE "{table}" ({schema})')
                    rows = src.execute(f'SELECT {projection} FROM "{table}"')
                    placeholders = ",".join("?" for _ in rows.description)
                    dest.executemany(f'INSERT INTO "{table}" VALUES ({placeholders})', rows)
            if dest.execute("PRAGMA integrity_check").fetchone() != ("ok",) or dest.execute(
                    "PRAGMA foreign_key_check").fetchone():
                raise SnapshotError("Не удалось проверить целостность выгрузки.")
            return dest.serialize()
    except (sqlite3.Error, cipher.Error, OSError, MemoryError) as exc:
        raise SnapshotError("Не удалось создать файл SQLite. Обновите копию из Neon и повторите выгрузку.") from exc


def full_database(snapshot, password):
    """Export every row, key and index in memory after explicit confirmation."""
    if not snapshot.path.is_file():
        raise SnapshotError("Обновите копию из Neon.")
    try:
        with snapshot.lock, closing(_open_cipher(snapshot.path, password, readonly=True)) as src, \
                closing(sqlite3.connect(":memory:")) as dest:
            with dest:
                for table in snapshot.metadata.sorted_tables:
                    name = table.name
                    sql = src.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
                    if not sql:
                        raise SnapshotError("Обновите структуру копии из Neon.")
                    dest.execute(sql[0])
                    rows = src.execute(f'SELECT * FROM "{name}"')
                    if [d[0] for d in rows.description] != [c.name for c in table.columns]:
                        raise SnapshotError("Перед полным экспортом обновите копию из Neon.")
                    params = ",".join("?" for _ in rows.description)
                    dest.executemany(f'INSERT INTO "{name}" VALUES ({params})', rows)
                for sql, in src.execute("SELECT sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL"):
                    dest.execute(sql)
            if dest.execute("PRAGMA integrity_check").fetchone() != ("ok",) or dest.execute(
                    "PRAGMA foreign_key_check").fetchone():
                raise SnapshotError("Проверка целостности файла не пройдена.")
            return dest.serialize()
    except (sqlite3.Error, cipher.Error, OSError, MemoryError) as exc:
        raise SnapshotError("Не удалось создать полную копию SQLite. Обновите копию из Neon.") from exc
