import hashlib
import hmac
import re
import secrets
import unicodedata
from datetime import datetime, timedelta
from functools import wraps

from email_validator import EmailNotValidError, validate_email
from flask import Blueprint, Response, abort, flash, g, redirect, render_template, request, session, url_for
from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import undefer
from werkzeug.security import check_password_hash, generate_password_hash

from . import addresses
from .device import DEVICE_HEADER, DEVICE_SECRET_PATTERN
from .mail import MailError, consume_code, issue_code, codes_ready
from .models import AuditLog, DeviceProfile, EmailCode, LoginAttempt, LoginSession, Notification, ProfileOptions, User, db, utcnow
from .preferences import STAFF_PAGES, start_pages

bp = Blueprint("auth", __name__)
# Dummy scrypt verifier for unknown logins. Avoid deriving it at every startup.
DUMMY_HASH = 'scrypt:32768:8:1$4EIsgCsuUdLfT8Zt$96d502b71e88e18db9ec6e7079d13ca36cba51bab2bed8fd90b5d90daf0d3aadff5adbc35a34d77087d76169e860db98a63c75e051d9ef15b2b4f7c2cc1f265e'
SESSION_LIFETIME = timedelta(days=7)
TEMPORARY_SESSION_LIFETIME = timedelta(hours=12)
DEVICE_RETENTIONS = {"7": "7 дней", "30": "30 дней", "forever": "Без срока", "off": "Не запоминать вход"}
USERNAME_PATTERN = re.compile(r"[a-z][a-z0-9_]{2,31}", re.ASCII)
PASSWORD_BLOCKLIST = ("password", "qwerty", "123456", "abcdef", "пароль", "йцукен")


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def normalize_email(value):
    email = value.strip().lower()
    try:
        return validate_email(email, check_deliverability=False, allow_smtputf8=False).ascii_email
    except EmailNotValidError as exc:
        raise ValueError("Введите корректный адрес электронной почты.") from exc


def normalize_username(value):
    username = value.strip().lower()
    if not USERNAME_PATTERN.fullmatch(username):
        raise ValueError("Логин: 3–32 латинские буквы, цифры или знак _. Первый символ — буква.")
    return username


def validate_name(value):
    name = value.strip()
    if (not 2 <= len(name) <= 80 or not any(char.isalpha() for char in name)
            or any(not (char.isalpha() or unicodedata.category(char) == "Mn"
                        or char in " .'-’‑–") for char in name)):
        raise ValueError("Имя: от 2 до 80 символов. Используйте буквы, пробелы, дефисы, точки или апострофы.")
    return name


def validate_password(password):
    categories = {unicodedata.category(char) for char in password}
    if (
        not 12 <= len(password) <= 128 or not password.isprintable()
        or not {"Lu", "Ll", "Nd"} <= categories
        or not any(category.startswith(("P", "S")) for category in categories)
        or any(word in password.lower() for word in PASSWORD_BLOCKLIST)
    ):
        raise ValueError("Пароль должен соответствовать всем критериям, указанным под полем.")


def new_password(form):
    password = form.get("password", "")
    validate_password(password)
    if form.get("confirm_password") != password:
        raise ValueError("Пароли не совпадают.")
    return password


def password_matches(stored, password):
    if len(password) > 128:
        return False
    if stored.startswith("legacy_pbkdf2$"):
        _, salt, expected = stored.split("$")
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 310000).hex()
        return hmac.compare_digest(actual, expected)
    return check_password_hash(stored, password)


def add_audit(action, detail="", actor=None):
    actor = g.get("user") if actor is None else actor
    db.session.add(AuditLog(actor_id=actor.id if actor else None, action=action, detail=detail))


def notify(user_id, title, body):
    db.session.add(Notification(user_id=user_id, title=title, body=body))


def revoke_sessions(user_id, except_id=None):
    conditions = [LoginSession.user_id == user_id, LoginSession.revoked_at.is_(None)]
    if except_id is not None:
        conditions.append(LoginSession.id != except_id)
    db.session.execute(update(LoginSession).where(*conditions).values(revoked_at=utcnow()))


def clear_reset_codes(user_id):
    db.session.execute(delete(EmailCode).where(EmailCode.user_id == user_id, EmailCode.purpose == "reset"))


def find_account(identity, *, active_only=False):
    identity = identity.strip().lower()
    if not identity.isprintable() or len(identity) > 254:
        return None
    if "@" in identity:
        try:
            normalized = normalize_email(identity)
        except ValueError:
            normalized = identity  # Retain sign-in for imported addresses.
        condition = or_(User.email == normalized, User.email == identity)
    else:
        condition = User.username == identity
    statement = select(User).where(condition).order_by((User.email == identity).desc()).limit(1)
    if active_only:
        statement = statement.where(User.active.is_(True)).with_for_update()
    return db.session.scalar(statement)


def load_user():
    g.user = None
    g.login_session = None
    if request.endpoint == "static" and request.method in {"GET", "HEAD"}:
        return
    device_secret = request.headers.get(DEVICE_HEADER, "")
    g.device_hash = digest("CyberSafeAI device:" + device_secret) if DEVICE_SECRET_PATTERN.fullmatch(device_secret) else None
    token = session.get("login_token")
    if token:
        result = db.session.execute(
            select(LoginSession, User, ProfileOptions, select(func.count(Notification.id)).where(
                Notification.user_id == User.id, Notification.is_read.is_(False),
                User.show_notification_badge.is_(True),
            ).correlate(User).scalar_subquery())
            .options(*([undefer(ProfileOptions.avatar)] if request.endpoint == "main.avatar" else []))
            .join(User, User.id == LoginSession.user_id)
            .outerjoin(ProfileOptions, ProfileOptions.user_id == User.id)
            .where(LoginSession.token_hash == digest(token), LoginSession.device_hash == g.device_hash,
                   LoginSession.revoked_at.is_(None),
                   LoginSession.expires_at > utcnow(), User.active.is_(True))
        ).one_or_none()
        if result:
            g.login_session, g.user, options, g.unread_notification_count = result
            g.options = options or ProfileOptions(user_id=g.user.id, scanner="link", quarantine="off", sound_volume=25)
        else:
            session.pop("login_token", None)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            if request.method == "GET":
                session["return_to"] = request.full_path if request.query_string else request.path
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)

    return wrapped


def roles_required(*roles):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if g.user.role not in roles:
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


def register_attempt(flow, email=""):
    current = utcnow()
    cutoff = current - timedelta(minutes=15)
    source = request.remote_addr or ""
    keys = {digest(f"{flow}|{source}"): 60 if flow != "register" else 20}
    if email and flow != "register":
        keys[digest(f"{flow}|{source}|{email}")] = 8
    counts = db.session.execute(select(LoginAttempt.actor_key, func.count()).where(
        LoginAttempt.actor_key.in_(keys), LoginAttempt.created_at > cutoff
    ).group_by(LoginAttempt.actor_key))
    if any(count >= keys[key] for key, count in counts):
        abort(429)
    db.session.execute(delete(LoginAttempt).where(LoginAttempt.created_at <= cutoff))
    db.session.add_all(LoginAttempt(actor_key=key, created_at=current) for key in keys)
    db.session.commit()


def start_page_url(user):
    page = "archive" if user.start_page == "quarantine" else user.start_page
    if page not in start_pages(user.role):
        page = "home"
    if page in STAFF_PAGES:
        return url_for(f"desk.{page}")
    if page == "learning":
        return url_for("main.learning", section="plan")
    return url_for(f"main.{page}")


def _expires_at(retention, now):
    if retention == "forever":
        # Keep a non-null timestamp for older databases with an expires_at constraint.
        return datetime(9999, 12, 31)
    lifetime = TEMPORARY_SESSION_LIFETIME if retention == "off" else timedelta(days=int(retention))
    return now + lifetime


def device_profile(user_id):
    return db.session.get(DeviceProfile, (g.device_hash, user_id)) if g.device_hash else None


def set_device_retention(retention):
    profile = device_profile(g.user.id)
    if profile is None or profile.login_session_id != g.login_session.id:
        raise ValueError("Этот параметр доступен для текущего входа в настольном приложении.")
    if retention not in DEVICE_RETENTIONS:
        raise ValueError("Выберите срок запоминания из списка.")
    profile.retention = retention
    g.login_session.expires_at = _expires_at(retention, utcnow())


def _device_profiles():
    if not g.device_hash:
        return []
    return db.session.execute(
        select(User, DeviceProfile, LoginSession.id.label("restorable_session"), ProfileOptions.avatar_version)
        .select_from(DeviceProfile)
        .join(User, User.id == DeviceProfile.user_id)
        .outerjoin(ProfileOptions, (ProfileOptions.user_id == User.id) & User.active.is_(True))
        .outerjoin(LoginSession, (LoginSession.id == DeviceProfile.login_session_id)
                   & (LoginSession.user_id == User.id) & (LoginSession.device_hash == g.device_hash)
                   & LoginSession.revoked_at.is_(None) & (LoginSession.expires_at > utcnow())
                   & (DeviceProfile.retention != "off") & User.active.is_(True))
        .where(DeviceProfile.device_hash == g.device_hash)
        .order_by(DeviceProfile.last_used_at.desc(), User.id)
    ).all()


def _finish_login(user, token):
    destination = session.get("return_to")
    session.clear()
    session["login_token"] = token
    if destination and destination not in {"/", "/start"} and destination.startswith("/") and not destination.startswith(("//", "/\\")):
        return destination
    return start_page_url(user)


def _resume_profile(saved):
    user, login_id = saved.User, saved.restorable_session
    profile = saved.DeviceProfile
    if login_id is None or profile is None or profile.login_session_id != login_id or profile.retention == "off":
        return None
    now = utcnow()
    token = secrets.token_urlsafe(32)
    changed = db.session.execute(
        update(LoginSession).where(LoginSession.id == login_id, LoginSession.user_id == user.id,
                                   LoginSession.device_hash == g.device_hash, LoginSession.revoked_at.is_(None),
                                   LoginSession.expires_at > now)
        .values(token_hash=digest(token))
    ).rowcount
    if not changed:
        db.session.rollback()
        return None
    profile.last_used_at = now
    db.session.commit()
    return _finish_login(user, token)


def desktop_start():
    if not g.device_hash:
        target = start_page_url(g.user) if g.user else url_for("auth.login")
        return redirect(target)
    session.clear()
    profiles = _device_profiles()
    if len(profiles) == 1:
        destination = _resume_profile(profiles[0])
        if destination:
            return redirect(destination)
    if request.args.get("initial") == "1" and g.user is None:
        return render_template("login.html", identity="", profiles=profiles, selected=None, show_form=not profiles)
    return redirect(url_for("auth.login"))


def start_session(user, password):
    previous_hash = user.password_hash
    new_hash = generate_password_hash(password) if previous_hash.startswith("legacy_pbkdf2$") else previous_hash
    changed = db.session.execute(update(User).where(
        User.id == user.id, User.active.is_(True), User.password_hash == previous_hash,
    ).values(password_hash=new_hash)).rowcount
    if not changed:
        db.session.rollback()
        return None
    # Claim the introduction once, in the same transaction as the first valid login.
    first_login = user.tour_pending and db.session.execute(
        update(User).where(User.id == user.id, User.tour_pending.is_(True)).values(tour_pending=False)
    ).rowcount == 1
    token = secrets.token_urlsafe(32)
    now = utcnow()
    profile = device_profile(user.id)
    if g.device_hash and profile is None:
        profile = DeviceProfile(device_hash=g.device_hash, user_id=user.id, retention="7")
        db.session.add(profile)
    if profile and profile.login_session_id:
        db.session.execute(update(LoginSession).where(LoginSession.id == profile.login_session_id,
                                                     LoginSession.revoked_at.is_(None)).values(revoked_at=now))
    login_entry = LoginSession(user_id=user.id, token_hash=digest(token), device_hash=g.device_hash,
                               user_agent=request.user_agent.string[:240],
                               expires_at=_expires_at(profile.retention if profile else "off", now))
    db.session.add(login_entry)
    if db.session.scalar(select(ProfileOptions.login_alerts).where(ProfileOptions.user_id == user.id)):
        notify(user.id, "Вход в аккаунт", "Выполнен вход по паролю. Если это были не вы, проверьте сеансы в настройках безопасности.")
    if profile:
        db.session.flush()
        profile.login_session_id = login_entry.id
        profile.last_used_at = now
    db.session.commit()
    destination = _finish_login(user, token)
    if first_login:
        session["first_tour"] = user.id
    return destination


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(start_page_url(g.user))
    identity = ""
    selected_id = request.args.get("profile", type=int)
    if request.method == "POST":
        identity = request.form.get("identity", request.form.get("email", "")).strip()
        register_attempt("login", identity.lower()[:254])
        user = find_account(identity)
        password = request.form.get("password", "")
        valid = password_matches(user.password_hash if user else DUMMY_HASH, password)
        if user and valid and user.active:
            destination = start_session(user, password)
            if destination:
                return redirect(destination)
        flash("Не удалось войти. Проверьте логин или почту и пароль.", "error")
    profiles = _device_profiles()
    selected = next((row for row in profiles if row.User.id == selected_id), None)
    if request.method == "GET" and selected:
        identity = selected.User.username or selected.User.email
    show_form = request.method == "POST" or not profiles or request.args.get("add") == "1" or selected is not None
    if selected and identity != (selected.User.username or selected.User.email):
        selected = None
    return render_template("login.html", identity=identity[:254], profiles=profiles,
                           selected=selected, show_form=show_form)


@bp.get("/login/profiles/<int(max=2147483647):user_id>/avatar/<version>")
def profile_avatar(user_id, version):
    """Only the signed-out picker on a device that saved this profile may load its photo."""
    if g.user is not None or not g.device_hash:
        abort(404)
    photo = db.session.scalar(
        select(ProfileOptions.avatar)
        .join(DeviceProfile, DeviceProfile.user_id == ProfileOptions.user_id)
        .join(User, User.id == ProfileOptions.user_id)
        .where(DeviceProfile.device_hash == g.device_hash, DeviceProfile.user_id == user_id,
               User.active.is_(True), ProfileOptions.avatar_version == version)
    )
    if not photo:
        abort(404)
    return Response(photo, mimetype="image/jpeg")


@bp.post("/login/profiles/<int(max=2147483647):user_id>")
def select_profile(user_id):
    if g.user is not None:
        return redirect(start_page_url(g.user))
    selected = next((row for row in _device_profiles() if row.User.id == user_id), None)
    if selected is None:
        abort(404)
    destination = _resume_profile(selected)
    return redirect(destination or url_for("auth.login", profile=user_id))


@bp.post("/login/profiles/<int(max=2147483647):user_id>/remove")
def remove_profile(user_id):
    if g.user is not None:
        return redirect(start_page_url(g.user))
    profile = device_profile(user_id)
    if profile is None:
        abort(404)
    if profile.login_session_id:
        db.session.execute(update(LoginSession).where(LoginSession.id == profile.login_session_id,
                                                     LoginSession.revoked_at.is_(None)).values(revoked_at=utcnow()))
    db.session.delete(profile)
    db.session.commit()
    flash("Профиль убран с этого устройства.", "success")
    return redirect(url_for("auth.login"))


@bp.route("/register", methods=["GET", "POST"])
def register():
    if g.user is not None:
        return redirect(url_for("main.home"))
    if request.method == "POST":
        action = request.form.get("action", "create")
        if action == "edit":
            session.pop("address_register", None)
            return redirect(url_for("auth.register"))
        register_attempt("register")
        try:
            if action == "send":
                recipient = normalize_email(request.form.get("email", ""))
                addresses.send("register", recipient)
                flash("Код отправлен. Проверьте почту и папку «Спам».", "success")
                return redirect(url_for("auth.register"))
            if action != "create":
                abort(400)
            name = validate_name(request.form.get("name", ""))
            username = normalize_username(request.form.get("username", ""))
            password = new_password(request.form)
            if db.session.scalar(select(User.id).where(User.username == username)):
                raise ValueError("Этот логин уже занят.")
            recipient = addresses.verify("register", request.form.get("code", "").strip())
            db.session.add(User(email=recipient, name=name, username=username, email_verified_at=utcnow(), tour_pending=True,
                                password_hash=generate_password_hash(password)))
            db.session.commit()
        except (MailError, ValueError) as exc:
            db.session.rollback()
            flash(str(exc), "error")
        except IntegrityError:
            db.session.rollback()
            flash("Этот логин или почта уже заняты.", "error")
        else:
            session.pop("address_register", None)
            flash("Почта подтверждена. Войдите в созданный аккаунт.", "success")
            return redirect(url_for("auth.login", add=1) if g.device_hash else url_for("auth.login"))
    recipient, cooldown = addresses.pending("register")
    fields = {key: request.form.get(key, "")[:length] for key, length in
              (("name", 80), ("username", 32), ("email", 254))}
    return render_template("register.html", fields=fields, recipient=recipient, cooldown=cooldown)


@bp.route("/recover", methods=["GET", "POST"])
def recover():
    if g.user is not None:
        return redirect(url_for("main.home"))
    identity = request.form.get("identity", request.form.get("email", "")).strip()
    stage = "request"
    if request.method == "POST":
        action = request.form.get("action")
        if action not in {"send", "reset"}:
            abort(400, description="Восстановление пароля доступно по коду из письма.")
        stage = "code"
        register_attempt("reset_email" if action == "send" else "recover", identity.lower()[:254])
        if action == "send":
            if not codes_ready():
                flash("Отправка писем временно недоступна. Попробуйте позже.", "error")
                stage = "request"
            else:
                user = find_account(identity)
                if user and user.active and user.email_verified_at:
                    try:
                        issue_code(user, "reset")
                    except MailError:
                        pass  # Do not disclose whether an account or verified address exists.
                session["reset_sent"] = utcnow().isoformat()
                flash("Если у аккаунта подтверждена почта, код отправлен на неё.", "success")
            return render_template("recover.html", stage=stage, identity=identity[:254],
                           cooldown=addresses.remaining(datetime.fromisoformat(session["reset_sent"])) if session.get("reset_sent") else 0)
        try:
            password = new_password(request.form)
            code = request.form.get("code", "").strip()
            user = find_account(identity, active_only=True)
            valid = user and user.email_verified_at and consume_code(user.id, "reset", code)
            if not valid:
                db.session.commit()
                raise ValueError("Код неверен, истёк или уже использован.")
            user.password_hash = generate_password_hash(password)
            clear_reset_codes(user.id)
            revoke_sessions(user.id)
            add_audit("password_recovered", actor=user)
            db.session.commit()
        except (ValueError, MailError) as exc:
            flash(str(exc), "error")
        else:
            flash("Пароль изменён. Войдите с новым паролем.", "success")
            return redirect(url_for("auth.login"))
    return render_template("recover.html", stage=stage, identity=identity[:254],
                           cooldown=addresses.remaining(datetime.fromisoformat(session["reset_sent"])) if session.get("reset_sent") else 0)


@bp.post("/logout")
@login_required
def logout():
    g.login_session.revoked_at = utcnow()
    db.session.commit()
    session.clear()
    return redirect(url_for("auth.login"))


@bp.post("/switch-profile")
@login_required
def switch_profile():
    profile = device_profile(g.user.id)
    if profile is None or profile.retention == "off":
        return logout()
    session.clear()
    return redirect(url_for("auth.login"))
