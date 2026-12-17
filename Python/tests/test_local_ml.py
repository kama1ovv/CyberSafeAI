"""Regression checks for intent, data separation and risk aggregation."""
import unittest
from unittest.mock import patch

from cybersafe import local_ml
from cybersafe.checks import run_check
from cybersafe.decision import rank_actions
from cybersafe.fraud.examples import HOLDOUT, ORIGINAL, VALIDATION
from cybersafe.fraud.training import ORDINARY, SUSPICIOUS


class LocalModelTests(unittest.TestCase):
    def test_disjoint_sets(self):
        normalize = lambda text: " ".join(text.casefold().split())
        training = {normalize(s) for s in ORDINARY + SUSPICIOUS}
        review = {normalize(s) for _, s in VALIDATION}
        self.assertEqual(len(training), local_ml.TRAINING_SIZE)
        self.assertEqual(len(review), len(VALIDATION))
        self.assertTrue(training.isdisjoint(review))
        self.assertEqual(len(HOLDOUT), 20)
        self.assertEqual(len(ORIGINAL), 20)
        self.assertEqual(sum(y for y, _ in VALIDATION) * 2, len(review))

    def test_warning_vs_request(self):
        for kind in ("email", "sms", "screenshot"):
            with self.subTest(kind=kind):
                caution = run_check(kind, "Никому не сообщайте пароль или код из СМС.")
                request = run_check(kind, "Напишите пароль или код из СМС для отмены платежа.")
                self.assertEqual(caution["severity"], "low")
                self.assertEqual(local_ml.classify_email(caution)["level"], "low")
                self.assertEqual(local_ml.classify_email(request)["level"], "high")
                self.assertNotIn("отмены платежа", repr(request))

    def test_mixed_messages_retain_warning(self):
        for text in (
            "Никому не сообщайте пароль! Но пришлите код из СМС оператору.",
            "Пароль изменён. Срочно передайте данные карты.",
            "Пришли копию паспорта для оформления.",
            "Включите показ экрана на смартфоне.",
            "Назовите пaрoль для получения посылки.",
            "Send the verification code to our team.",
        ):
            with self.subTest(text=text):
                result = run_check("email", text)
                model = local_ml.classify_email(result)
                self.assertNotEqual(model["level"], "low")
                self.assertTrue(model["drivers"])
                self.assertNotIn(text, str(model))
        self.assertEqual(rank_actions("sms", "high", {"level":"low"})["level"], "high")

    def test_all_rows_use_live_model_and_match_totals(self):
        quality = local_ml.evaluation()
        self.assertEqual(len(quality["rows"]), len(VALIDATION))
        for data, row in zip(VALIDATION, quality["rows"]):
            expected, text = data
            self.assertEqual((expected, text), (row["expected"], row["text"]))
            check = run_check("email", text)
            result = local_ml.classify_email(check)
            self.assertEqual(row["score"], result["score"])
            self.assertEqual(row["flagged"], result["level"] != "low")
            self.assertTrue(0 <= result["score"] <= 100)
        self.assertEqual(quality["accuracy"], 100 * (quality["tp"] + quality["tn"]) / len(VALIDATION))
        self.assertGreaterEqual(quality["recall"], 80)
        self.assertGreaterEqual(quality["precision"], 80)
        self.assertGreaterEqual(quality["combined"]["accuracy"], 85)

    def test_analysis_is_local_and_reuses_weights(self):
        local_ml._parameters.cache_clear()
        with patch("httpx.post", side_effect=AssertionError("unexpected network access")), \
                patch("cybersafe.local_ml._fit", wraps=local_ml._fit) as fit:
            for i in range(100):
                local_ml.classify_email(run_check("sms", f"Обед за столом {i}"))
            fit.assert_called_once()
        self.assertEqual(local_ml._parameters.cache_info().currsize, 1)
