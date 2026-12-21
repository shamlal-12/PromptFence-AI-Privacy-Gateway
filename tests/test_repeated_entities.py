"""Regression tests for the repeated-entity leak found during manual testing."""
import unittest
from pathlib import Path

from app.ai.provider import UnsafePromptError, assert_safe_to_send
from app.detection.regex_detector import detect_regex
from app.detection.ml_detector import MLDetector
from app.protection.leak_check import check_leaks
from app.protection.pipeline import run_pipeline
from app.protection.redactor import redact_text, restore_text
from app.selftest import CASES, REPEATED_NAME_PROMPT, run_selftest

MODEL = Path(__file__).resolve().parents[1] / "app" / "models" / "promptfence_pii_ner_model.pkl"


class RepeatedEntityTests(unittest.TestCase):
    def test_reported_prompt_is_fully_redacted(self):
        r = run_pipeline(REPEATED_NAME_PROMPT, "Employee")
        self.assertEqual(
            r["protected"],
            "Prepare a customer report for [PERSON_1].\n"
            "Contact [PERSON_1] at [PHONE_1].\n"
            "[PERSON_1]'s CNIC is [CNIC_1].\n"
            "Mention [PERSON_1]'s name again in the conclusion.",
        )
        self.assertEqual(r["decision"], "BLOCK")
        self.assertEqual(r["leaks"], [])
        self.assertFalse(r["can_send"])

    def test_ordinary_words_are_not_names(self):
        self.assertEqual(detect_regex("Mention it again in the conclusion."), [])
        self.assertEqual(detect_regex("The name again in the report"), [])

    def test_propagation_beyond_detected_span(self):
        text = "Contact Ahmed Khan today. Ahmed Khan's file is ready. Ask ahmed."
        first = text.index("Ahmed Khan")
        det = [{"text": "Ahmed Khan", "type": "PERSON", "start": first, "end": first + 10, "source": "ml"}]
        protected, mapping, spans = redact_text(text, det)
        self.assertEqual(protected, "Contact [PERSON_1] today. [PERSON_1]'s file is ready. Ask [PERSON_1].")
        self.assertEqual(mapping, {"[PERSON_1]": "Ahmed Khan"})
        self.assertEqual(sum(s["propagated"] for s in spans), 2)

    def test_ambiguous_name_part_gets_own_placeholder_but_is_redacted(self):
        r = run_pipeline("Email to Ali Raza and Ali Khan. Ali will reply.", "Employee")
        self.assertNotIn("Ali", r["protected"])
        self.assertEqual(len(r["mapping"]), 3)

    def test_whole_token_matching(self):
        r = run_pipeline("Contact Ali Raza. Alina and Razak are different people.", "Employee")
        self.assertIn("Alina", r["protected"])
        self.assertIn("Razak", r["protected"])

    def test_restore_round_trip(self):
        r = run_pipeline("Contact Ahmed Khan at 03001234567.", "Employee")
        self.assertEqual(restore_text(r["protected"], r["mapping"]), "Contact Ahmed Khan at 03001234567.")

    def test_leak_check_detects_remaining_value(self):
        leaks = check_leaks("Hello Ahmed, see [PERSON_1].", {"[PERSON_1]": "Ahmed Khan"})
        self.assertTrue(leaks)
        self.assertNotIn("Ahmed", str(leaks))  # only masked previews are reported

    def test_leak_check_rescans_protected_text(self):
        self.assertTrue(check_leaks("call 03001234567", {}))
        self.assertEqual(check_leaks("call [PHONE_1]", {"[PHONE_1]": "03001234567"}), [])

    def test_provider_refuses_unsafe_prompt(self):
        with self.assertRaises(UnsafePromptError):
            assert_safe_to_send("Call 03001234567", {})
        assert_safe_to_send("Call [PHONE_1]", {"[PHONE_1]": "03001234567"})

    def test_allowed_types_are_not_redacted(self):
        policy = {"PERSON": "allow", "PHONE": "redact"}
        r = run_pipeline("Contact Ahmed Khan at 03001234567.", "Employee", policy=policy)
        self.assertEqual(r["protected"], "Contact Ahmed Khan at [PHONE_1].")

    def test_builtin_selftest_passes(self):
        failed = [(c["name"], [k["label"] for k in c["checks"] if not k["ok"]]) for c in run_selftest() if not c["ok"]]
        self.assertEqual(failed, [])
        self.assertGreaterEqual(len(CASES), 5)

    @unittest.skipUnless(MODEL.exists(), "Optional trained model is not installed")
    def test_selftest_passes_with_ml_enabled(self):
        ml = MLDetector(MODEL)
        failed = [c["name"] for c in run_selftest(ml) if not c["ok"]]
        self.assertEqual(failed, [])


if __name__ == "__main__":
    unittest.main()
