"""Profile photos, personal statistics and scanner behaviour."""
from io import BytesIO
from secrets import token_hex

from flask import g
from sqlalchemy import func, select

from .models import AiUsage, CheckRecord, LoginSession, db, utcnow
from .preferences import ARCHIVE_LEVELS


def photo_bytes(upload):
    from PIL import Image, ImageOps

    if not upload:
        raise ValueError("Выберите фотографию.")
    raw = upload.read(3 * 1024 * 1024 + 1)
    if len(raw) > 3 * 1024 * 1024:
        raise ValueError("Размер фотографии не должен превышать 3 МБ.")
    try:
        with Image.open(BytesIO(raw), formats=("JPEG", "PNG", "WEBP")) as source:
            if source.width * source.height > 16_000_000 or max(source.size) > 8192:
                raise ValueError("Выберите фотографию до 16 мегапикселей и 8192 пикселей по каждой стороне.")
            crop = ImageOps.fit(ImageOps.exif_transpose(source), (192, 192), method=Image.Resampling.LANCZOS)
            image = Image.new("RGB", crop.size, "white")
            layer = crop.convert("RGBA")
            image.paste(layer, mask=layer.getchannel("A"))
            result = BytesIO()
            image.save(result, "JPEG", quality=88)
            return result.getvalue()
    except (Image.DecompressionBombError, OSError, SyntaxError) as exc:
        raise ValueError("Нужна фотография в формате JPG, PNG или WebP.") from exc


def change_options(action, form, files, kinds):
    options = g.options
    if action == "avatar":
        options.avatar = photo_bytes(files.get("photo"))
        options.avatar_version = token_hex(16)
    elif action == "remove_avatar":
        options.avatar = options.avatar_version = None
    elif action == "scanner":
        if form.get("scanner") not in kinds or form.get("quarantine") not in ARCHIVE_LEVELS:
            raise ValueError("Выберите тип проверки и режим архивации.")
        options.scanner = form["scanner"]
        options.quarantine = form["quarantine"]
        options.private_checks = form.get("private_checks") == "1"
    elif action == "notifications":
        options.risk_alerts = form.get("risk_alerts") == "1"
        options.login_alerts = form.get("login_alerts") == "1"
        g.user.show_notification_badge = form.get("show_notification_badge") == "1"
    elif action == "interface":
        if "sound_volume" in form:
            volume = form["sound_volume"]
            if not (volume.isascii() and volume.isdecimal() and len(volume) <= 3 and int(volume) <= 100):
                raise ValueError("Выберите громкость от 0 до 100.")
            options.sound_volume = int(volume)
        options.hide_chat = form.get("hide_chat") == "1"
        options.hide_identity = form.get("hide_identity") == "1"
        options.reduce_motion = form.get("reduce_motion") == "1"
    else:
        raise ValueError("Неизвестная настройка.")
    db.session.add(options)


def stats():
    uid = g.user.id
    counted = func.count(CheckRecord.id)
    active = select(func.count(LoginSession.id)).where(
        LoginSession.user_id == uid, LoginSession.revoked_at.is_(None),
        LoginSession.expires_at > utcnow()).scalar_subquery()
    return db.session.execute(select(
        counted.label("total"), counted.filter(CheckRecord.favorite.is_(True)).label("stars"),
        active.label("sessions"),
    ).where(CheckRecord.user_id == uid)).one()


def ai_requests_today():
    return db.session.scalar(select(AiUsage.count).where(
        AiUsage.user_id == g.user.id, AiUsage.day == utcnow().date())) or 0


def auto_archive(severity):
    return ((severity == "high" and g.options.quarantine in ("medium", "high"))
            or (severity == "medium" and g.options.quarantine == "medium"))
