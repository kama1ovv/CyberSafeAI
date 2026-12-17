"""Small regularized logistic classifier for local messages, without network calls."""
from functools import lru_cache
from math import exp

from .checks import EMAIL_FEATURE_LABELS, run_check
from .fraud.signals import LABELS
from .fraud.training import ORDINARY, SUSPICIOUS

FEATURES = {**EMAIL_FEATURE_LABELS, **LABELS}
THRESHOLD = 35
HIGH = 70
TRAINING_SIZE = len(ORDINARY) + len(SUSPICIOUS)


def _fit():
    """Batch gradient descent with an unpenalized intercept and L2 regularization."""
    samples = [(tuple(run_check("email", text)["features"]), target)
               for target, texts in enumerate((ORDINARY, SUSPICIOUS)) for text in texts]
    weights = dict.fromkeys(FEATURES, 0.0)
    bias = 0.0
    for _ in range(180):
        gradient = {k: -0.55 * w for k, w in weights.items()}
        offset = 0.0
        for keys, target in samples:
            z = bias + sum(weights[k] for k in keys)
            error = target - 1 / (1 + exp(-z))
            offset += error
            for key in keys:
                gradient[key] += error
        step = 2.4 / len(samples)
        bias += step * offset
        for key in weights:
            weights[key] += step * gradient[key]
            # A sparse corpus must not turn a red flag into evidence of safety.
            if key not in {"notice", "warning"}:
                weights[key] = max(0.0, weights[key])
    return bias, weights


@lru_cache(maxsize=1)
def _parameters():
    # Only synthetic statistics survive in memory. Never cache a user's message.
    return _fit()


def classify_email(result):
    """Accept just the flags from an email, SMS or OCR check."""
    bias, weights = _parameters()
    active = [(weights[key], FEATURES[key]) for key in result["features"] if key in weights]
    z = bias + sum(weight for weight, _ in active)
    score = round(100 / (1 + exp(-z)))
    if score >= HIGH:
        level, label = "high", "Высокое сходство"
    elif score >= THRESHOLD:
        level, label = "medium", "Умеренное сходство"
    else:
        level, label = "low", "Низкое сходство"
    return {
        "label": label + " с учебными примерами мошенничества",
        "score": score, "level": level, "rule_level": result["severity"],
        "drivers": [name for weight, name in sorted(active, reverse=True) if weight > 0][:3],
        "explanation": (
            f"Логистическая регрессия обучена на {TRAINING_SIZE} вымышленных сообщениях. "
            "Балл показывает сходство с примерами. Модель не проверяет личность отправителя "
            "и может ошибиться в контексте."
        ),
    }


def demo_cases():
    """Use the production pipeline, without account history or provider calls."""
    from .decision import rank_actions
    examples = (
        ("План встречи", "План встречи: завтра в 10:00"),
        ("Проверка доступа", "Подтвердите вход в личный кабинет."),
        ("Запрос кода", "Срочно! Сообщите пароль и код подтверждения. Проверьте http://example.org"),
    )
    cases = []
    for title, text in examples:
        result = run_check("email", text)
        model = classify_email(result)
        choice = rank_actions("email", result["severity"], model)
        cases.append(dict(title=title, text=text, result=result, model=model, choice=choice))
    return cases


def metrics(rows):
    tp = sum(r["flagged"] and r["expected"] for r in rows)
    fp = sum(r["flagged"] and not r["expected"] for r in rows)
    fn = sum(not r["flagged"] and r["expected"] for r in rows)
    tn = len(rows) - tp - fp - fn
    return dict(tp=tp, fp=fp, fn=fn, tn=tn, accuracy=round(100*(tp+tn)/max(len(rows), 1), 1),
                precision=round(100*tp/max(tp+fp, 1), 1), recall=round(100*tp/max(tp+fn, 1), 1))


@lru_cache(maxsize=1)
def evaluation():
    """Score only fixed synthetic test data, once per process."""
    from .fraud.examples import ORIGINAL, CHALLENGE, HOLDOUT
    rows = []
    for group, samples in {"Исходный набор": ORIGINAL, **CHALLENGE, "Контрольный набор": HOLDOUT}.items():
        for expected, text in samples:
            check = run_check("email", text)
            model = classify_email(check)
            rows.append(dict(group=group, text=text, score=model["score"], expected=bool(expected),
                             flagged=model["score"] >= THRESHOLD, reasons=model["drivers"],
                             rules=check["severity"]))
    combined = metrics([{**r, "flagged": r["flagged"] or r["rules"] != "low"} for r in rows])
    return dict(rows=rows, **metrics(rows), threshold=THRESHOLD, training=TRAINING_SIZE, combined=combined,
                original=metrics(rows[:len(ORIGINAL)]), extra=metrics(rows[len(ORIGINAL):-len(HOLDOUT)]),
                holdout=metrics(rows[-len(HOLDOUT):]))
