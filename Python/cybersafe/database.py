"""Reduce network round trips on the desktop's PostgreSQL connection."""
from time import monotonic

from flask import request, session
from sqlalchemy import event
from sqlalchemy.exc import DisconnectionError


# Only views that never persist changes. Session restoration and all POSTs
# retain their normal transactions, including rollback on failure.
READ_VIEWS = frozenset({
    "auth.login", "auth.profile_avatar", "main.home", "main.analytics",
    "main.check", "main.history", "main.archive", "main.check_detail",
    "main.avatar", "main.account", "main.learning", "main.notifications",
    "main.sessions", "main.demo", "main.compare", "main.history_export",
})


def configure_postgres(app, db, *, check_idle):
    engine = db.engine

    @app.before_request
    def read_connection():
        if request.method == "GET" and request.endpoint in READ_VIEWS:
            if session.get("login_token") or request.endpoint.startswith("auth."):
                db.session.connection(execution_options={"isolation_level": "AUTOCOMMIT"})

    if not check_idle:
        return

    @event.listens_for(engine, "checkin")
    def mark_returned(connection, record):
        record.info["returned"] = monotonic()

    @event.listens_for(engine, "checkout")
    def check_connection(connection, record, proxy):
        if connection.closed:
            raise DisconnectionError()
        returned = record.info.get("returned")
        if returned is not None and monotonic() - returned > 10:
            try:
                if not engine.dialect.do_ping(connection):
                    raise DisconnectionError()
            except engine.dialect.dbapi.Error as exc:
                raise DisconnectionError() from exc
