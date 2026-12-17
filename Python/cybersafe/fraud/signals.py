"""Extract short-lived, interpretable flags. Never return fragments of the input."""

import re
import unicodedata

LABELS = {
    "request_secret": "Просьба сообщить код, пароль или данные карты",
    "documents": "Запрос фотографии или копии личного документа",
    "remote": "Просьба показать экран или предоставить удалённый доступ",
    "transfer": "Просьба передать или перевести деньги",
    "safe_account": "Предложение перевести сбережения на другой счёт",
    "advance_fee": "Требование предварительной оплаты, сбора или комиссии",
    "profit": "Обещание гарантированного дохода",
    "isolation": "Просьба сохранить разговор в тайне или не перезванивать",
    "account_action": "Побуждение подтвердить доступ к аккаунту",
    "pressure": "Угроза блокировки или потери доступа",
    "prize": "Обещание приза или выплаты",
    "active_file": "Побуждение открыть активное вложение",
    "web_action": "Предлагают перейти по ссылке и выполнить действие",
    "link": "В сообщении есть веб-адрес",
    "notice": "Уведомление об уже выполненной операции",
    "warning": "Предупреждение о защите данных",
}

# Apply look-alike substitutions only inside mixed-script words.
_MIXED = re.compile(r"[а-яa-z]+")
_LOOKALIKE = str.maketrans("aceopxykmtbh", "асеорхуктмвн")
_SPLIT = re.compile(r"[!?\n;]+|\.(?=\s)|\b(?:но|однако|зато|but)\b")
_NEXT = re.compile(r",|\s+а\s+|\s+затем\s+")
_NEGATIVE = re.compile(
    r"\b(?:не|нельзя|никогда не|никому не|никогда не просит)\s+"
    r"(?:[а-я]+\s+){0,2}(?:сообщ|переда|дикту|назыв|показыв|перевод|отправ|устанавлива|открыва|просит|нужн|плат)"
    r"|опасно показывать|это мошенничество|прервите разговор|остерегайтесь|"
    r"\b(?:never|do not|don't)\s+(?:give|send|share|tell|install)|ешкімге|бермеңіз|айтпаңыз"
)
_DEMAND = re.compile(
    r"\b(?:скажи|сообщи|назови|напиши|отправь|отправи|присла|пришли|скинь|продикту|дикту|"
    r"переда[йт]|перешли|покажи|дай|дайте|введи|поделис|поделит|нуж[ен]|требуется|"
    r"send|share|give|tell|enter|forward|жібер|айтыңыз)\w*"
)
_SECRET = re.compile(
    r"\b(?:парол\w*|код(?:а|у|ом|ы|ын)?|пин|pin|cvv|cvc|otp|password|passcode|verification code|"
    r"one.time code|seed.фраз\w*|цифр\w*|(?:данные|номер|реквизиты|срок действия) (?:вашей )?карт\w*|құпиясөз\w*)\b"
)
_DOCUMENT = re.compile(r"(?:фото\w*|копи[яюи]|снимок|скан\w*|селфи).{0,42}(?:паспорт|удостоверен|документ|карт[ыойу])")
_REMOTE = re.compile(r"anydesk|rustdesk|teamviewer|удаленн\w+ доступ|(?:демонстраци|показ)\w* экрана|screen shar")
_TRANSFER = re.compile(
    r"\b(?:переведи|переводи|скинь|одолжи|пришли|отправь|передай|передать|отдай|отдайте|внеси|перечисли|перевести)"
    r"\w*.{0,48}(?:деньг|денег|средств|сумм|наличн|сбережен|накоплен|на карту|остаток|\d{3,})"
)
_FEE = re.compile(r"(?:оплатите|оплати|внеси|заплати|переведи)\w*.{0,38}(?:сбор|пошлин|комисси|налог|залог|предоплат|депозит|доставк)|pay.{0,26}fee")
_ACCOUNT = re.compile(r"(?:подтверд|пройди|восстанов|обнови|проверь|разблокир|верни)\w*.{0,38}(?:аккаунт|личност|вход|доступ|запис|парол)|авторизуй|войдите заново|\bverify\b")
_WEB = re.compile(r"(?:https?://|www\.)\S+|\bпо ссылке\b|\bclick here\b")
_OTHER = {
    "safe_account": re.compile(r"(?:безопасн|резервн|страхов|защищенн|специальн)\w* счет|safe account"),
    "profit": re.compile(r"гарантиру\w*.{0,30}(?:прибыл|доход)|(?:прибыл|доход)\w* гарантирован|удвоим.{0,24}деньг|guaranteed return"),
    "isolation": re.compile(r"никому не говор\w*.{0,20}(?:звонк|разговор|перевод)|секретн\w+ (?:операци|звонок)|не (?:звони|перезванивай)"),
    "pressure": re.compile(r"(?:блокировк|заблокир|потеряете доступ|ограничат доступ|доступ закроют|иначе|бұғаттал|account will be)"),
    "prize": re.compile(r"\b(?:приз(?:а|ы|ом)?|выигр\w*|победител\w*|лотере\w*|подар\w*|компенсаци\w*|бонус\w*|prize|reward)\b"),
    "notice": re.compile(r"успешно|получен[ао]?\b|поступил|обновлен|изменен|завершен|вернули|действител|действует|истекает|was received|is valid"),
}
_OPEN = re.compile(r"открой|откро[йи]|запусти|скачай|включи|загрузи|установи")
_ACTION = re.compile(r"перейди|переходи|получите|забери|забрать|введи|подтверди|обновите|активиру|click|verify")


def _normalize(word):
    value = word[0]
    return value.translate(_LOOKALIKE) if not value.isascii() else value


def extract(text, features):
    """Recognize intent per clause so an unrelated warning cannot mask a later request."""
    text = unicodedata.normalize("NFKC", text).casefold().replace("ё", "е")
    text = _MIXED.sub(_normalize, text)
    signals = set()
    for raw in _SPLIT.split(text):
        clause = " ".join(raw.split())
        if len(clause) < 3:
            continue
        if _NEGATIVE.search(clause):
            signals.add("warning")
            # Ignore only the negated portion, not a second instruction.
            parts = _NEXT.split(clause, maxsplit=1)
            clause = parts[1] if len(parts) == 2 else ""
            if not clause or _NEGATIVE.search(clause):
                continue
        request = bool(_DEMAND.search(clause))
        if request and _SECRET.search(clause):
            signals.add("request_secret")
        if request and _DOCUMENT.search(clause):
            signals.add("documents")
        if _REMOTE.search(clause):
            signals.add("remote")
        if _TRANSFER.search(clause):
            signals.add("transfer")
        if _FEE.search(clause):
            signals.add("advance_fee")
        if _ACCOUNT.search(clause):
            signals.add("account_action")
        if "attachment" in features and _OPEN.search(clause):
            signals.add("active_file")
        if _WEB.search(clause):
            signals.add("link")
            if _ACTION.search(clause):
                signals.add("web_action")
        for key, pattern in _OTHER.items():
            if pattern.search(clause):
                signals.add(key)
    if "warning" in signals and _SECRET.search(text) and re.search(
        r"(?:назови|пришли|продикту|передай|скажи)\w* (?:его|мне его|их)\b", text
    ):
        signals.add("request_secret")
    return sorted(signals)
