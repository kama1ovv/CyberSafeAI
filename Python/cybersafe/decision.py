"""Rank precautionary actions by an explicit weighted-sum model."""


_LABELS = (
    "Защита от потери денег и данных",
    "Подтверждение подлинности",
    "Скорость и простота",
)
_WEIGHTS = {
    "low": (40, 35, 25),
    "medium": (55, 30, 15),
    "high": (65, 25, 10),
}
_ACTIONS = {
    "link": (
        (
            "Открыть нужный сервис самостоятельно",
            "Используйте сохранённую закладку, официальное приложение или заранее известный адрес сервиса.",
        ),
        (
            "Отложить переход и сообщить о ссылке",
            "Закройте сообщение и отправьте жалобу при подозрении на мошенничество.",
        ),
        (
            "Сверить адрес вручную",
            "Сравните домен в результате проверки с адресом сервиса из знакомого источника.",
        ),
    ),
    "email": (
        (
            "Связаться с отправителем по известному каналу",
            "Уточните просьбу через сохранённый номер, личный кабинет или знакомый рабочий чат.",
        ),
        (
            "Отложить ответ и сообщить о письме",
            "Оставьте вложения закрытыми и используйте функцию жалобы в почте или обратитесь в поддержку.",
        ),
        (
            "Посмотреть реквизиты письма",
            "Сравните адрес отправителя с известным вам адресом, проверьте тему и контекст запроса.",
        ),
    ),
    "qr": (
        (
            "Открыть официальный сайт или приложение",
            "Найдите описание услуги и её способ оплаты в известном вам канале организации.",
        ),
        (
            "Отложить сканирование и сообщить о коде",
            "При подозрении на подмену сообщите владельцу объявления или площадки.",
        ),
        (
            "Сверить место размещения и домен",
            "Посмотрите, где размещён код, есть ли поверх него наклейка и совпадает ли адрес с ожидаемым.",
        ),
    ),
    "screenshot": (
        ("Перепроверить просьбу по другому каналу", "Позвоните по известному номеру или напишите в другом приложении."),
        ("Отложить ответ и пожаловаться в мессенджере", "Сохраните нужные для обращения сведения и используйте жалобу на сообщение."),
        ("Проверить детали сообщения", "Сравните имя и номер отправителя с известными контактами. Ссылки и вложения оставьте закрытыми."),
    ),
}
_RATINGS = {
    "low": ((5, 5, 3), (5, 1, 4), (4, 3, 5)),
    "medium": ((5, 5, 3), (5, 2, 4), (3, 3, 5)),
    "high": ((4, 5, 3), (5, 4, 4), (2, 2, 5)),
}


def rank_actions(kind, severity, model=None):
    """Return the criteria and actions ordered from highest to lowest score."""
    actions = _ACTIONS.get("screenshot" if kind == "sms" else kind)
    # A model may increase caution but cannot cancel a warning from the rules.
    effective = severity
    if kind in {"email", "sms", "screenshot"} and model and severity in _WEIGHTS:
        levels = tuple(_WEIGHTS)
        level = model.get("level")
        if level in levels and levels.index(level) > levels.index(severity):
            effective = level
    weights = _WEIGHTS.get(effective)
    if actions is None or weights is None:
        raise ValueError("Для этого результата сравнение действий недоступно.")

    criteria = [{"label": label, "weight": weight} for label, weight in zip(_LABELS, weights)]
    options = []
    for (label, reason), ratings in zip(actions, _RATINGS[effective]):
        score = sum(weight * rating for weight, rating in zip(weights, ratings)) / 100
        options.append({"label": label, "ratings": ratings, "score": score, "reason": reason})
    options.sort(key=lambda option: option["score"], reverse=True)
    return {
        "criteria": criteria,
        "level": effective,
        "rule_level": model.get("rule_level", severity) if model else severity,
        "different": bool(model and model.get("level") != model.get("rule_level", severity)),
        "options": options,
        "explanation": (
            "Оценки от 1 до 5 заданы правилами проекта. Итог — сумма оценок, умноженных на доли критериев. "
            "Приоритеты зависят от уровня риска. Изменение весов не меняет исходную оценку проверки."
        ),
    }
