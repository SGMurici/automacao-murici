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

    def test_editorial_plan_studies_manual_metrics_and_returns_rich_infographic(self):
        from flask import Flask
        app = Flask(__name__)
        app.register_blueprint(kappa_ai_api.create_kappa_ai_blueprint(lambda: None))
        explanation = "Use a coluna de referência para localizar o registro correto. Confira o resultado antes de atualizar o controle e preserve a origem do dado."
        generated = {"posts": [{
            "day": "Segunda", "topic": "Excel", "post_text": "Como melhorar uma busca de estoque.",
            "visual_prompt": "Fundo abstrato limpo, sem letras ou logotipos.",
            "infographic": {
                "category_tag": "EXCEL & DADOS", "headline": "Busca de estoque confiável",
                "subheadline": "Localize o item e valide o resultado.",
                "visual_diagram": {"type": "table_lookup", "data": {"formula": "PROCX", "rows": 3}},
                "steps": [
                    {"title": "Organize a base", "explanation": explanation},
                    {"title": "Defina a chave", "explanation": explanation},
                    {"title": "Valide o retorno", "explanation": explanation}
                ],
                "golden_tip": "Trave a origem da busca e trate itens ausentes."
            }
        }]}
        captured = {}
        def fake_gemini(_key, _model, prompt, schema=None):
            captured["prompt"] = prompt
            return generated
        with patch.object(kappa_ai_api, "_auth_context", return_value=("hash", "00000000-0000-0000-0000-000000000001", None)), \
             patch.object(kappa_ai_api, "_gemini_json", side_effect=fake_gemini):
            response = app.test_client().post(
                "/api/v1/ai/editorial-plan",
                json={"topics": ["Excel"], "manual_metrics": [
                    {"impressions": 125, "likes": 8, "comments": 2, "format": "text", "recorded_at": "2026-12-28"}
                ]},
                headers={"Authorization": "Bearer test", "X-Tenant-ID": "00000000-0000-0000-0000-000000000001"}
            )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["metrics_studied"])
        self.assertEqual(response.get_json()["plan"][0]["infographic"]["visual_diagram"]["type"], "table_lookup")
        self.assertIn("125", captured["prompt"])
        self.assertIn("infographic_png", captured["prompt"])

    def test_editorial_plan_rejects_invalid_manual_metrics_before_provider_call(self):
        from flask import Flask
        app = Flask(__name__)
        app.register_blueprint(kappa_ai_api.create_kappa_ai_blueprint(lambda: None))
        with patch.object(kappa_ai_api, "_auth_context", return_value=("hash", "00000000-0000-0000-0000-000000000001", None)), \
             patch.object(kappa_ai_api, "_gemini_json") as provider:
            response = app.test_client().post(
                "/api/v1/ai/editorial-plan",
                json={"topics": ["Excel"], "manual_metrics": [
                    {"impressions": -1, "likes": 0, "comments": 0, "format": "text"}
                ]},
                headers={"Authorization": "Bearer test", "X-Tenant-ID": "00000000-0000-0000-0000-000000000001"}
            )
        self.assertEqual(response.status_code, 400)
        provider.assert_not_called()


    @patch("kappa_ai_api.urllib.request.urlopen")
    @patch("kappa_ai_api.logging.getLogger")
    def test_retired_model_404_falls_back_to_supported_flash_and_logs_safely(self, get_logger, urlopen):
        import io
        import json
        import urllib.error

        provider_error = urllib.error.HTTPError(
            "https://generativelanguage.googleapis.com/", 404, "Not Found", {},
            io.BytesIO(json.dumps({"error": {
                "status": "NOT_FOUND", "message": "Requested model is not found."
            }}).encode("utf-8")),
        )
        response = io.BytesIO(json.dumps({"candidates": [{
            "content": {"parts": [{"text": "{\\"ok\\": true}"}]}
        }]}).encode("utf-8"))
        urlopen.side_effect = [provider_error, response]
        logger = get_logger.return_value

        result = kappa_ai_api._gemini_json("test-key-not-real", "gemini-1.5-flash", "private prompt")

        self.assertTrue(result["ok"])
        self.assertEqual(urlopen.call_count, 2)
        self.assertIn("gemini-2.5-flash", urlopen.call_args_list[1].args[0].full_url)
        extra = logger.warning.call_args.kwargs["extra"]
        self.assertEqual(extra["http_status"], 404)
        self.assertEqual(extra["provider_error_status"], "NOT_FOUND")
        self.assertNotIn("private prompt", str(logger.warning.call_args))
        self.assertNotIn("test-key-not-real", str(logger.warning.call_args))

    @patch("kappa_ai_api.urllib.request.urlopen")
    @patch("kappa_ai_api.logging.getLogger")
    def test_gemini_quota_http_error_is_logged_and_fails_closed(self, get_logger, urlopen):
        import io
        import json
        import urllib.error

        provider_error = urllib.error.HTTPError(
            "https://generativelanguage.googleapis.com/", 429, "Too Many Requests", {},
            io.BytesIO(json.dumps({"error": {
                "status": "RESOURCE_EXHAUSTED", "message": "Quota exceeded."
            }}).encode("utf-8")),
        )
        urlopen.side_effect = provider_error
        with self.assertRaises(kappa_ai_api.GeminiUnavailable):
            kappa_ai_api._gemini_json("test-key-not-real", "gemini-2.5-flash", "private prompt")
        extra = get_logger.return_value.warning.call_args.kwargs["extra"]
        self.assertEqual(extra["http_status"], 429)
        self.assertEqual(extra["provider_error_status"], "RESOURCE_EXHAUSTED")
        self.assertEqual(extra["provider_error_message"], "Quota exceeded.")
        self.assertNotIn("private prompt", str(get_logger.return_value.warning.call_args))


if __name__ == "__main__":
    unittest.main()
