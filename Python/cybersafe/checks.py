"""Offline checks. Results contain observations, never the full input."""

import ipaddress
import re
from io import BytesIO
from urllib.parse import unquote, urlsplit, urlunsplit


MAX_IMAGE_BYTES = 6 * 1024 * 1024
MAX_IMAGE_PIXELS = 16_000_000
MAX_IMAGE_SIDE = 8_192
MAX_URL_LENGTH = 2_048
MAX_EMAIL_LENGTH = 20_000
MAX_PASSWORD_LENGTH = 512

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_SUFFIX = re.compile(r"[a-z]{2,63}|xn--[a-z0-9-]{2,59}", re.ASCII)
_WEB_SCHEME = re.compile(r"^[a-z][a-z\d+.-]*://", re.IGNORECASE | re.ASCII)
_WEB_URL_IN_TEXT = re.compile(r"(?:https?://|\bwww\.)[^\s<>\"'«»]+", re.IGNORECASE)
_LOCAL_SUFFIXES = (
    ".localhost", ".local", ".localdomain", ".internal", ".lan", ".home",
    ".home.arpa", ".test", ".invalid", ".example", ".onion",
)
_SHORTENERS = {"bit.ly", "cutt.ly", "is.gd", "rebrand.ly", "t.co", "tinyurl.com", "vk.cc"}
_SENSITIVE_TERMS = re.compile(
    r"(?:парол[ьяи]|код\w*\s+из\s+(?:смс|sms)|код\s+подтверждения|одноразов\w+\s+код|"
    r"\bcvv\b|\bcvc\b|пин[ -]?код|данн\w+\s+карт\w*|\bpassword\b|verification code|"
    r"one[ -]time code|card details)",
    re.IGNORECASE,
)
_URGENT_TERMS = re.compile(
    r"(?:срочно|немедленно|в течение \d+\s*(?:минут|час)|заблокир\w+|последнее предупреждение|"
    r"\burgent\b|immediately|account will be (?:blocked|suspended))",
    re.IGNORECASE,
)
_PAYMENT_TERMS = re.compile(
    r"(?:вознаграждени\w+|выигра\w+|предоплат\w+|переведите\s+(?:деньги|средства)|"
    r"оплатите\s+(?:комиссию|доставку)|claim your (?:prize|reward)|\bgift cards?\b|"
    r"wire transfer)",
    re.IGNORECASE,
)
_ATTACHMENT_TERMS = re.compile(
    r"\.(?:exe|scr|msi|bat|cmd|ps1|js|vbs|lnk|iso|docm|xlsm)\b|"
    r"включ\w+\s+макрос\w*|enable macros",
    re.IGNORECASE,
)
_WEAK_WORDS = {
    "123456", "111111", "12345678", "123456789", "1234567890", "qwerty", "qwertyuiop",
    "password", "letmein", "admin", "welcome", "iloveyou", "passw0rd", "пароль", "йцукен",
    "йцукенгшщз", "пароль123", "dragon", "football", "monkey",
}
_SEQUENCES = ("0123456789", "abcdefghi", "qwertyuiop", "asdfghjkl", "zxcvbnm", "йцукенгшщз")
EMAIL_FEATURE_LABELS = {
    "sensitive": "Упоминание паролей, кодов или платёжных данных",
    "urgent": "Давление через срочность или угрозу",
    "payment": "Упоминание денег или приза",
    "attachment": "Потенциально опасный тип файла или макросы",
    "suspicious_link": "Ссылка с признаками риска",
    "different_reply_domain": "Отдельный домен для ответа",
}


def _parse_link(value):
    value = value.strip()
    if not value or len(value) > MAX_URL_LENGTH:
        raise ValueError(f"Введите ссылку длиной до {MAX_URL_LENGTH} символов.")
    if any(character.isspace() or not character.isprintable() for character in value) or "\\" in value:
        raise ValueError("В ссылке есть пробелы или недопустимые символы.")

    if value.startswith("//"):
        candidate = "https:" + value
    else:
        candidate = value if _WEB_SCHEME.match(value) else "https://" + value

    try:
        parts = urlsplit(candidate)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError

        host = parts.hostname.removesuffix(".")
        port = parts.port
        if not host or "%" in host or port == 0:
            raise ValueError
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None

        if address is None:
            normalized_host = host.encode("idna").decode("ascii").lower()
            labels = normalized_host.split(".")
            if len(normalized_host) > 253 or not all(_LABEL.fullmatch(label) for label in labels):
                raise ValueError
            if len(labels) > 1 and not _SUFFIX.fullmatch(labels[-1]):
                raise ValueError
        else:
            normalized_host = str(address)
    except ValueError:
        raise ValueError("Введите корректную веб-ссылку с протоколом HTTP или HTTPS.") from None

    return parts, normalized_host, address


def _public_host(host, address):
    if address is not None:
        return address.is_global and not address.is_multicast and not address.is_reserved
    return "." in host and not host.endswith(_LOCAL_SUFFIXES)


def public_link(value, *, origin_only=False):
    """Normalize a public-looking address for display or storage without a network lookup."""
    parts, host, address = _parse_link(value)
    if parts.username is not None or parts.password is not None or not _public_host(host, address):
        raise ValueError("Укажите публичную веб-ссылку без логина и пароля в адресе.")

    authority = f"[{host}]" if isinstance(address, ipaddress.IPv6Address) else host
    if parts.port is not None and (parts.scheme, parts.port) not in {("https", 443), ("http", 80)}:
        authority += f":{parts.port}"
    return urlunsplit((parts.scheme, authority, "" if origin_only else parts.path, "", ""))


def _result(score, title, findings, display):
    score = min(score, 10)
    severity = "high" if score >= 6 else "medium" if score >= 3 else "low"
    return {"severity": severity, "score": score, "title": title, "findings": findings, "display": display}


def _link_findings(value):
    parts, host, address = _parse_link(value)
    public = _public_host(host, address)
    rules = (
        (parts.scheme == "http", 3, "Адрес использует HTTP. Передача данных по нему не шифруется."),
        (parts.username is not None, 6, "Часть адреса до знака @ может скрывать настоящий сайт."),
        (address is not None, 4, "В адресе указан IP вместо домена. Проверьте источник ссылки."),
        (not public, 2, "Адрес похож на локальный или служебный."),
        ("xn--" in host or not parts.hostname.isascii(), 3,
         "В домене есть национальные символы или Punycode. Сверьте написание домена."),
        (host.removeprefix("www.") in _SHORTENERS, 3, "Сервис сокращения скрывает конечный адрес."),
        (host.count(".") >= 4 and address is None, 1, "У адреса необычно много уровней поддоменов."),
        (parts.port is not None and (parts.scheme, parts.port) not in {("https", 443), ("http", 80)},
         2, "В ссылке указан нестандартный порт."),
        (len(value) > 140, 1, "Длинный адрес сложнее проверить вручную."),
        (_ATTACHMENT_TERMS.search(unquote(parts.path)), 4,
         "В пути есть расширение исполняемого файла или документа с макросами."),
    )
    findings = [message for applies, _, message in rules if applies]
    score = sum(weight for applies, weight, _ in rules if applies)
    return score, findings, host if public else "Локальный или служебный адрес"


def _check_link(value):
    score, findings, host = _link_findings(value)
    if not findings:
        findings = ["В структуре адреса нет явных признаков риска. Репутация и содержимое сайта не проверялись."]
    return _result(score, "Проверка ссылки", findings, host)


def _header_domain(value, header):
    match = re.search(rf"(?im)^(?:{header}):[^\r\n]*?@([\w.-]+\.[\w-]+)", value)
    return match.group(1).casefold().rstrip(".") if match else None


def _check_email(value):
    if not 1 <= len(value) <= MAX_EMAIL_LENGTH:
        raise ValueError(f"Введите текст письма длиной до {MAX_EMAIL_LENGTH} символов.")

    destinations = _WEB_URL_IN_TEXT.findall(value)
    unusual_links = False
    for destination in destinations[:20]:
        try:
            score, _, _ = _link_findings(destination.rstrip(".,!?;:)]}"))
        except ValueError:
            continue
        if score >= 3:
            unusual_links = True
            break

    from_domain = _header_domain(value, "From|От")
    reply_domain = _header_domain(value, "Reply-To|Ответить-На")
    rules = (
        ("sensitive", _SENSITIVE_TERMS.search(value), 3),
        ("urgent", _URGENT_TERMS.search(value), 2),
        ("payment", _PAYMENT_TERMS.search(value), 2),
        ("attachment", _ATTACHMENT_TERMS.search(value), 4),
        ("suspicious_link", unusual_links, 3),
        ("different_reply_domain", from_domain and reply_domain and from_domain != reply_domain, 2),
    )
    features = [feature for feature, applies, _ in rules if applies]
    from .fraud.signals import extract
    context = extract(value, features)
    findings = [EMAIL_FEATURE_LABELS[feature] + "." for feature in features]
    score = sum(weight for _, applies, weight in rules if applies)
    # A standalone warning or a completed-change notice is not a request for a secret.
    # Keep all flags for the model and keep the full rule score for mixed messages.
    if (features == ["sensitive"] and not destinations and context
            and set(context) <= {"warning", "notice"}
            and ("warning" in context or re.search(
                r"пароль (?:успешно |был )?(?:измен[её]н|обновл[её]н|сброшен)\b", value, re.IGNORECASE))):
        score = 1
        findings = ["Есть упоминание данных доступа в предупреждении или уведомлении. Сверьте отправителя."]
    if not findings:
        findings = ["В тексте нет явных признаков из набора проверок. Отправитель и вложения не подтверждены."]
    result = _result(score, "Проверка письма", findings, "Подозрительное письмо")
    result["features"] = features + context
    return result


def _check_screenshot(value):
    if not 1 <= len(value) <= MAX_EMAIL_LENGTH:
        raise ValueError("Введите текст со скриншота длиной до 20 000 символов.")
    analysis = _check_email(value)
    findings = analysis["findings"] if analysis["score"] else []
    score = analysis["score"]
    chat_terms = (
        (r"безопасн\w+\s+сч[её]т|safe account", "Просьба воспользоваться «безопасным счётом»."),
        (r"проголосуй\w*.{0,75}(?:конкурс|реб[её]н|дочь)|vote for.{0,45}contest",
         "Просьба проголосовать в конкурсе может быть предлогом для фишинга."),
        (r"(?:одолжи\w*|скинь\w*|переведи\w*)\s+(?:мне\s+)?(?:денег|деньги|на карту|\d+\s*(?:тенге|₸|руб))",
         "Отправитель просит перевести деньги."),
    )
    for pattern, message in chat_terms:
        if re.search(pattern, value, re.IGNORECASE):
            findings.append(message)
            score += 3
    if not findings:
        findings.append("В распознанном тексте нет явных признаков из набора проверок.")
    findings.append("Проверка оценивает текст переписки. Личность отправителя не подтверждена.")
    result = _result(score, "Проверка скриншота", findings, "Сообщение из мессенджера")
    result["features"] = analysis["features"]
    return result


def _check_password(value):
    if not 1 <= len(value) <= MAX_PASSWORD_LENGTH or not value.strip():
        raise ValueError(f"Введите пароль длиной до {MAX_PASSWORD_LENGTH} символов.")

    folded = value.casefold()
    base = re.sub(r"^[\W\d_]+|[\W\d_]+$", "", folded)
    repeated = any(
        len(folded) % size == 0 and folded == folded[:size] * (len(folded) // size)
        for size in range(1, min(4, len(folded) // 2) + 1)
    )
    ordered = len(folded) >= 4 and any(
        folded in sequence or folded in sequence[::-1] for sequence in _SEQUENCES
    )
    predictable = folded in _WEAK_WORDS or base in _WEAK_WORDS or repeated or ordered
    findings = []
    if len(value) < 12:
        findings.append("Пароль короткий. Попробуйте более длинную случайную фразу.")
    elif len(value) < 16:
        findings.append("Увеличьте длину до 16 символов или используйте сгенерированную парольную фразу.")
    if predictable:
        findings.append("Найдено распространённое слово, повтор или легко угадываемая последовательность.")
    score = 8 if len(value) < 12 or predictable else 3 if len(value) < 16 else 0
    if not findings:
        findings.append("Длины достаточно для этой проверки. Среди базовых шаблонов совпадений нет.")
    findings.append("Используйте отдельный пароль для каждого сервиса. Проверка утечек не выполняется.")
    return _result(score, "Надёжность пароля", findings, "Оценка пароля")


def _check_qr(value):
    if not value or len(value) > 8_192:
        raise ValueError("QR-код пуст или содержит слишком много данных.")
    looks_like_link = (
        value.lower().startswith(("https://", "http://", "www.", "//"))
        or re.match(r"^(?:[\w-]+\.)+[\w-]{2,}(?=[:/?#]|$)", value)
        and not any(character.isspace() for character in value)
    )
    if looks_like_link:
        try:
            score, findings, host = _link_findings(value)
        except ValueError:
            return _result(3, "Проверка QR-кода", ["В коде записана веб-ссылка с необычным форматом."], "QR-код")
        details = findings or ["В структуре адреса нет явных признаков риска. Репутация сайта не проверялась."]
        return _result(score, "Проверка QR-кода", details, host)

    prefix = value.lower()
    if prefix.startswith(("wifi:", "otpauth:", "bitcoin:", "upi:", "bank:", "st0001")):
        findings = ["Код похож на настройки подключения, ключ подтверждения или платёжные реквизиты. Сверьте источник."]
    elif _WEB_SCHEME.match(value) or prefix.startswith(("sms:", "tel:", "mailto:", "geo:")):
        findings = ["Код содержит команду для открытия приложения или контакта. Сверьте источник перед её выполнением."]
    else:
        findings = ["Код содержит текстовые или контактные данные. Они не сохраняются в истории."]
        return _result(0, "Проверка QR-кода", findings, "Текстовый QR-код")
    return _result(3, "Проверка QR-кода", findings, "QR-код с данными")


def run_check(kind, value):
    if kind == "sms" and isinstance(value, str):
        if not value.strip():
            raise ValueError("Вставьте текст SMS.")
        return _check_screenshot(value.strip()) | {"display": "SMS-сообщение", "title": "Проверка SMS"}
    handlers = {"link": _check_link, "email": _check_email, "password": _check_password,
                "qr": _check_qr, "screenshot": _check_screenshot}
    if kind not in handlers or not isinstance(value, str):
        raise ValueError("Выберите вид проверки и заполните поле.")
    return handlers[kind](value if kind == "password" else value.strip())


def read_gray_image(image_bytes):
    """Decode a bounded raster image without writing it to disk."""
    if not image_bytes or len(image_bytes) > MAX_IMAGE_BYTES:
        raise ValueError("Выберите изображение размером до 6 МБ.")

    from PIL import Image, ImageOps, UnidentifiedImageError

    try:
        with Image.open(BytesIO(image_bytes), formats=("PNG", "JPEG", "WEBP", "BMP")) as image:
            if image.width * image.height > MAX_IMAGE_PIXELS or max(image.size) > MAX_IMAGE_SIDE:
                raise ValueError("Выберите изображение до 16 мегапикселей и до 8192 пикселей по каждой стороне.")
            oriented = ImageOps.exif_transpose(image)
            if "A" in oriented.getbands() or "transparency" in oriented.info:
                rgba = oriented.convert("RGBA")
                gray = Image.new("L", rgba.size, 255)
                gray.paste(rgba.convert("L"), mask=rgba.getchannel("A"))
                return gray
            return oriented.convert("L")
    except (UnidentifiedImageError, OSError, SyntaxError, Image.DecompressionBombError):
        raise ValueError("Не удалось прочитать изображение. Используйте PNG, JPEG, WebP или BMP.") from None


def decode_qr(image_bytes):
    """Read one QR code from a bounded raster image."""
    import zxingcpp

    codes = zxingcpp.read_barcodes(read_gray_image(image_bytes), formats=zxingcpp.BarcodeFormat.QRCode)
    if not codes:
        raise ValueError("QR-код не найден. Загрузите чёткое изображение целого кода.")
    if len(codes) != 1:
        raise ValueError("На изображении несколько QR-кодов. Загрузите один код за раз.")
    if not codes[0].text.strip():
        raise ValueError("QR-код не содержит распознаваемого текста.")
    return codes[0].text
