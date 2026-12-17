from urllib.parse import urlsplit

from sqlalchemy import inspect


def report_domain(url):
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return None
    return host.casefold().rstrip(".")[:254] or None


def _upgrade_reports(connection, table):
    names = {column["name"] for column in inspect(connection).get_columns("report")}
    for column, definition in (
        ("priority", "VARCHAR(12) NOT NULL DEFAULT 'normal'"),
        ("assigned_to_id", 'INTEGER REFERENCES "user" (id) ON DELETE SET NULL'),
        ("domain", "VARCHAR(254)"),
    ):
        if column not in names:
            connection.exec_driver_sql(f"ALTER TABLE report ADD COLUMN {column} {definition}")
    if "domain" not in names:
        records = connection.execute(table.select().with_only_columns(table.c.id, table.c.url)).all()
        for record_id, url in records:
            connection.execute(table.update().where(table.c.id == record_id).values(domain=report_domain(url)))
    connection.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_report_domain ON report (domain)")


def _schema_ready(connection, metadata):
    """Check the whole PostgreSQL schema in a single trip on normal startup."""
    rows = connection.exec_driver_sql("""
        SELECT c.relname, a.attname
        FROM pg_catalog.pg_class c
        LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
        WHERE c.relnamespace=current_schema()::regnamespace AND c.relkind IN ('r','i')
    """)
    existing = set(rows)
    indexes = {"ix_report_domain", "ix_user_username", "ix_check_user_date", "ix_ticket_queue",
               "ix_unread_by_user", "ix_quiz_latest"}
    return indexes <= {name for name, _ in existing} and all(
        (table.name, col.name) in existing for table in metadata.tables.values() for col in table.columns
    )


def initialize_database(engine, metadata):
    """Create the schema or upgrade an earlier Python version in place."""
    with engine.begin() as connection:
        if engine.dialect.name == "sqlite":
            connection.exec_driver_sql("BEGIN IMMEDIATE")
            date_type = "DATETIME"
        else:
            if _schema_ready(connection, metadata):
                return
            connection.exec_driver_sql("SELECT pg_advisory_xact_lock(1129533774)")
            date_type = "TIMESTAMP"
        metadata.create_all(bind=connection)
        names = {column["name"] for column in inspect(connection).get_columns("user")}
        if "username" not in names:
            connection.exec_driver_sql('ALTER TABLE "user" ADD COLUMN username VARCHAR(32)')
        if "email_verified_at" not in names:
            connection.exec_driver_sql(f'ALTER TABLE "user" ADD COLUMN email_verified_at {date_type}')
        for column, definition in (
            ("text_size", "VARCHAR(10) NOT NULL DEFAULT 'normal'"),
            ("density", "VARCHAR(10) NOT NULL DEFAULT 'normal'"),
            ("start_page", "VARCHAR(12) NOT NULL DEFAULT 'home'"),
            ("tour_pending", "BOOLEAN NOT NULL DEFAULT FALSE"),
            ("show_notification_badge", "BOOLEAN NOT NULL DEFAULT TRUE"),
        ):
            if column not in names:
                connection.exec_driver_sql(f'ALTER TABLE "user" ADD COLUMN {column} {definition}')
        connection.exec_driver_sql('CREATE UNIQUE INDEX IF NOT EXISTS ix_user_username ON "user" (username)')
        session_names = {column["name"] for column in inspect(connection).get_columns("login_session")}
        if "device_hash" not in session_names:
            connection.exec_driver_sql("ALTER TABLE login_session ADD COLUMN device_hash VARCHAR(64)")
        for table, column, default in (("check_record", "disposition", "pending"),
                                       ("ticket_message", "sender", "person"),
                                       ("ticket", "channel", "ticket")):
            if column not in {item["name"] for item in inspect(connection).get_columns(table)}:
                connection.exec_driver_sql(
                    f"ALTER TABLE {table} ADD COLUMN {column} VARCHAR(12) NOT NULL DEFAULT '{default}'"
                )
        if "archived_at" not in {col["name"] for col in inspect(connection).get_columns("check_record")}:
            connection.exec_driver_sql(f"ALTER TABLE check_record ADD COLUMN archived_at {date_type}")
            # Earlier versions only recorded the check date. Preserve those items in the archive.
            connection.exec_driver_sql(
                "UPDATE check_record SET archived_at=created_at, disposition='pending' WHERE disposition='quarantine'"
            )
        connection.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_check_user_date ON check_record (user_id, created_at)")
        connection.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_ticket_queue ON ticket (status, updated_at)")
        _upgrade_reports(connection, metadata.tables["report"])
        if "sound_volume" not in {col["name"] for col in inspect(connection).get_columns("profile_options")}:
            connection.exec_driver_sql("ALTER TABLE profile_options ADD COLUMN sound_volume INTEGER NOT NULL DEFAULT 25")
        connection.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_unread_by_user ON notification (user_id, is_read)")
        quiz = {col["name"] for col in inspect(connection).get_columns("quiz_run")}
        if "topic" not in quiz:
            connection.exec_driver_sql("ALTER TABLE quiz_run ADD COLUMN topic VARCHAR(24) NOT NULL DEFAULT 'general'")
        if "mistakes" not in quiz:
            connection.exec_driver_sql("ALTER TABLE quiz_run ADD COLUMN mistakes JSON")
        connection.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_quiz_latest ON quiz_run (user_id, created_at, id)")
