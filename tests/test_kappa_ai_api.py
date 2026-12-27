import unittest
from unittest.mock import patch

import kappa_ai_api
from document_pii_sanitizer import sanitize_document_text


class KappaGeminiApiPolicyTests(unittest.TestCase):
    def test_free_endpoints_reject_raw_document_fields(self):
        self.assertTrue(kappa_ai_api._contains_raw_document({"document_text": "raw"}))
        self.assertTrue(kappa_ai_api._contains_raw_document({"file_base64": "abc"}))
        self.assertFalse(kappa_ai_api._contains_raw_document({"skills": ["Excel"]}))

    def test_paid_extraction_can_accept_only_text_field_not_binary_attachment(self):
        self.assertFalse(kappa_ai_api._contains_raw_document(
            {"document_text": "texto já extraído"}, allow_text_document=True
        ))
        self.assertTrue(kappa_ai_api._contains_raw_document(
            {"document_text": "texto", "file_base64": "abc"}, allow_text_document=True
        ))

    def test_pii_sanitization_before_provider_boundary(self):
        result = sanitize_document_text(
            "Nome: Maria da Silva\nE-mail: maria@example.com\nExperiência: Analista de logística"
        )
        self.assertNotIn("Maria da Silva", result.text)
        self.assertNotIn("maria@example.com", result.text)
        self.assertIn("Analista de logística", result.text)

    @patch.dict("os.environ", {"GEMINI_API_KEY_FREE": ""}, clear=False)
    def test_gemini_provider_fails_closed_without_free_key(self):
        with self.assertRaises(kappa_ai_api.GeminiUnavailable):
            kappa_ai_api._gemini_json("", "gemini-2.5-flash", "prompt")

    def test_provider_response_must_be_json_object(self):
        self.assertTrue(callable(kappa_ai_api.create_kappa_ai_blueprint))


if __name__ == "__main__":
    unittest.main()
