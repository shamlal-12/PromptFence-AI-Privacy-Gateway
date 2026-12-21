import unittest

from app.protection.redactor import redact_text


class RedactionTests(unittest.TestCase):
    def test_redacts_offsets_without_changing_other_text(self):
        text = "Email test@example.com and call 03001234567."
        detections = [
            {"text": "test@example.com", "type": "EMAIL", "start": 6, "end": 22, "source": "regex"},
            {"text": "03001234567", "type": "PHONE", "start": 32, "end": 43, "source": "regex"},
        ]
        protected, mapping, safe = redact_text(text, detections)
        self.assertEqual(protected, "Email [EMAIL_1] and call [PHONE_1].")
        self.assertNotIn("test@example.com", protected)
        self.assertEqual(len(safe), 2)
        self.assertEqual(len(mapping), 2)

    def test_invalid_offsets_are_ignored(self):
        text = "Keep this text unchanged."
        detections = [
            {"text": "wrong", "type": "PERSON", "start": 0, "end": 5, "source": "ml"}
        ]
        protected, mapping, safe = redact_text(text, detections)
        self.assertEqual(protected, text)
        self.assertEqual(mapping, {})
        self.assertEqual(safe, [])

    def test_repeated_values_reuse_placeholder(self):
        text = "Call 03001234567 or call 03001234567."
        first = text.index("03001234567")
        second = text.rindex("03001234567")
        detections = [
            {"text": "03001234567", "type": "PHONE", "start": first, "end": first + 11, "source": "regex"},
            {"text": "03001234567", "type": "PHONE", "start": second, "end": second + 11, "source": "regex"},
        ]
        protected, _, _ = redact_text(text, detections)
        self.assertEqual(protected, "Call [PHONE_1] or call [PHONE_1].")


if __name__ == "__main__":
    unittest.main()
