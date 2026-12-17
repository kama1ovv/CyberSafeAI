from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


db = SQLAlchemy()


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(254), unique=True, nullable=False)
    username = db.Column(db.String(32), unique=True, index=True)
    email_verified_at = db.Column(db.DateTime)
    name = db.Column(db.String(80), nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(12), default="user", nullable=False)
    active = db.Column(db.Boolean, default=True, nullable=False)
    theme = db.Column(db.String(8), default="system", nullable=False)
    text_size = db.Column(db.String(10), server_default="normal", nullable=False)
    density = db.Column(db.String(10), server_default="normal", nullable=False)
    start_page = db.Column(db.String(12), server_default="home", nullable=False)
    tour_pending = db.Column(db.Boolean, server_default=db.false(), nullable=False)
    show_notification_badge = db.Column(db.Boolean, server_default=db.true(), nullable=False)
    ai_key = db.Column(db.Text)  # Compatibility with databases that stored personal API keys.
    ai_enabled = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    __table_args__ = (db.CheckConstraint("role in ('user','admin','superadmin')"),)


class ProfileOptions(db.Model):
    """Optional per-account settings. Keep photo bytes out of regular requests."""
    user_id = db.Column(db.ForeignKey("user.id", ondelete="CASCADE"), primary_key=True)
    avatar = db.deferred(db.Column(db.LargeBinary))
    avatar_version = db.Column(db.String(32))
    scanner = db.Column(db.String(12), nullable=False, server_default="link")
    quarantine = db.Column(db.String(12), nullable=False, server_default="off")
    private_checks = db.Column(db.Boolean, nullable=False, server_default=db.false())
    risk_alerts = db.Column(db.Boolean, nullable=False, server_default=db.false())
    login_alerts = db.Column(db.Boolean, nullable=False, server_default=db.false())
    hide_identity = db.Column(db.Boolean, nullable=False, server_default=db.false())
    hide_chat = db.Column(db.Boolean, nullable=False, server_default=db.false())
    sound_volume = db.Column(db.Integer, nullable=False, server_default="25")
    reduce_motion = db.Column(db.Boolean, nullable=False, server_default=db.false())


class LoginSession(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.ForeignKey("user.id"), nullable=False, index=True)
    token_hash = db.Column(db.String(64), unique=True, nullable=False)
    device_hash = db.Column(db.String(64))
    user_agent = db.Column(db.String(240), nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)
    revoked_at = db.Column(db.DateTime)


class DeviceProfile(db.Model):
    device_hash = db.Column(db.String(64), primary_key=True)
    user_id = db.Column(db.ForeignKey("user.id", ondelete="CASCADE"), primary_key=True)
    login_session_id = db.Column(db.ForeignKey("login_session.id", ondelete="SET NULL"))
    retention = db.Column(db.String(8), default="7", nullable=False)
    last_used_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class LoginAttempt(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    actor_key = db.Column(db.String(64), nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)


class EmailCode(db.Model):
    user_id = db.Column(db.ForeignKey("user.id"), primary_key=True)
    purpose = db.Column(db.String(12), primary_key=True)
    digest = db.Column(db.String(64), nullable=False)
    issued_at = db.Column(db.DateTime, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)
    attempts = db.Column(db.Integer, nullable=False)


class AddressChallenge(db.Model):
    purpose = db.Column(db.String(12), primary_key=True)
    recipient = db.Column(db.String(254), primary_key=True)
    binding = db.Column(db.String(64), nullable=False)
    digest = db.Column(db.String(64), nullable=False)
    issued_at = db.Column(db.DateTime, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)
    attempts = db.Column(db.Integer, nullable=False)


class CheckRecord(db.Model):
    archived_at = db.Column(db.DateTime)
    disposition = db.Column(db.String(12), server_default="pending", nullable=False)
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.ForeignKey("user.id"), nullable=False, index=True)
    kind = db.Column(db.String(12), nullable=False)
    severity = db.Column(db.String(12), nullable=False)
    display = db.Column(db.String(254), nullable=False)
    findings = db.Column(db.JSON, nullable=False)
    score = db.Column(db.Integer)
    favorite = db.Column(db.Boolean, default=False, nullable=False)
    note = db.Column(db.String(500), default="", nullable=False)
    ai_advice = db.Column(db.Text)
    local_ai = db.Column(db.JSON)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class Ticket(db.Model):
    channel = db.Column(db.String(12), server_default="ticket", nullable=False)
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.ForeignKey("user.id"), nullable=False, index=True)
    subject = db.Column(db.String(160), nullable=False)
    status = db.Column(db.String(12), default="open", nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class TicketMessage(db.Model):
    sender = db.Column(db.String(12), server_default="person", nullable=False)
    id = db.Column(db.Integer, primary_key=True)
    ticket_id = db.Column(db.ForeignKey("ticket.id"), nullable=False, index=True)
    author_id = db.Column(db.ForeignKey("user.id"), nullable=False)
    body = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class Report(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.ForeignKey("user.id"), nullable=False, index=True)
    url = db.Column(db.String(2048), nullable=False)
    details = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(12), default="new", nullable=False)
    priority = db.Column(db.String(12), server_default="normal", nullable=False)
    assigned_to_id = db.Column(db.ForeignKey("user.id", ondelete="SET NULL"))
    domain = db.Column(db.String(254), index=True)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class Notification(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.ForeignKey("user.id"), nullable=False, index=True)
    title = db.Column(db.String(140), nullable=False)
    body = db.Column(db.Text, nullable=False)
    is_read = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    actor_id = db.Column(db.ForeignKey("user.id"), index=True)
    action = db.Column(db.String(80), nullable=False)
    detail = db.Column(db.Text, default="", nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class ChecklistItem(db.Model):
    user_id = db.Column(db.ForeignKey("user.id"), primary_key=True)
    item_id = db.Column(db.String(50), primary_key=True)


class QuizRun(db.Model):
    topic = db.Column(db.String(24), nullable=False, server_default="general")
    mistakes = db.Column(db.JSON)
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.ForeignKey("user.id"), nullable=False, index=True)
    correct = db.Column(db.Integer, nullable=False)
    total = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class AiUsage(db.Model):
    user_id = db.Column(db.ForeignKey("user.id"), primary_key=True)
    day = db.Column(db.Date, primary_key=True)
    count = db.Column(db.Integer, nullable=False)


class AiProjectUsage(db.Model):
    day = db.Column(db.Date, primary_key=True)
    count = db.Column(db.Integer, nullable=False)


class Incident(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.ForeignKey("user.id"), nullable=False, index=True)
    scenario = db.Column(db.String(16), nullable=False)
    title = db.Column(db.String(150), nullable=False)
    closed = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class IncidentNote(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    incident_id = db.Column(db.ForeignKey("incident.id", ondelete="CASCADE"), nullable=False, index=True)
    body = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
