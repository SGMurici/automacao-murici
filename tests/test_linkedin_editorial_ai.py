import io
import json
import unittest
from unittest.mock import patch
import urllib.error

import linkedin_editorial_ai as ai


def valid_drafts():
    return [
        {
            "sequence": 1,
            "topic": "Gestão de estoques",
            "hook": "O estoque pode esconder custos que não aparecem no primeiro olhar.",
            "body": "Conteúdo educativo sobre acuracidade e cobertura de estoque.",
            "image_prompt": "Ilustração editorial de um armazém organizado, sem texto legível.",
            "personal_claims": [],
            "editorial_status": "Rascunho",
        },
        {
            "sequence": 2,
            "topic": "Indicadores de distribuição",
            "hook": "OTIF não é apenas uma porcentagem.",
            "body": "Explicação prática sobre entrega completa e no prazo.",
            "image_prompt": "Infográfico conceitual de fluxo logístico, sem texto legível.",
            "personal_claims": [],
            "editorial_status": "Rascunho",
        },
    ]


def provider_response(drafts=None):
    payload = {
        "id": "resp_test_123",
        "status": "completed",
        "output": [{
            "type": "message",
            "content": [{
                "type": "output_text",
                "text": json.dumps({"drafts": drafts or valid_drafts()}, ensure_ascii=False),
            }],
        }],
        "usage": {"input_tokens": 1200, "output_tokens": 900, "total_tokens": 2100},
    }
    return io.BytesIO(json.dumps(payload).encode("utf-8"))


class EditorialAiAdapterTests(unittest.TestCase):
    def test_request_uses_responses_structured_output_store_false_and_bounded_tokens(self):
        captured = {}

        def opener(request, timeout):
            captured["request"] = request
            captured["timeout"] = timeout
            return provider_response()

        result = ai.generate_weekly_drafts(
            "Gere dois posts educativos.", 2, [], api_key="test-key",
            model="gpt-6-luna", opener=opener,
        )
        body = json.loads(captured["request"].data.decode("utf-8"))
        self.assertEqual(captured["request"].full_url, ai.API_URL)
        self.assertEqual(captured["request"].get_header("Authorization"), "Bearer test-key")
        self.assertEqual(captured["timeout"], ai.DEFAULT_TIMEOUT_SECONDS)
        self.assertFalse(body["store"])
        self.assertEqual(body["max_output_tokens"], ai.MAX_OUTPUT_TOKENS)
        self.assertEqual(body["text"]["format"]["type"], "json_schema")
        self.assertTrue(body["text"]["format"]["strict"])
        self.assertEqual(result["model"], "gpt-6-luna")
        self.assertEqual(result["usage"]["total_tokens"], 2100)
        self.assertFalse(result["stored_by_provider"])

    def test_rejects_wrong_count_duplicate_topics_and_non_draft_status(self):
        with self.assertRaises(ai.EditorialGenerationError):
            ai.validate_drafts(valid_drafts()[:1], 2, set())
        duplicate = valid_drafts()
        duplicate[1]["topic"] = duplicate[0]["topic"]
        with self.assertRaises(ai.EditorialGenerationError):
            ai.validate_drafts(duplicate, 2, set())
        wrong_status = valid_drafts()
        wrong_status[0]["editorial_status"] = "Aprovado"
        with self.assertRaises(ai.EditorialGenerationError):
            ai.validate_drafts(wrong_status, 2, set())

    def test_rejects_personal_claim_without_verified_evidence(self):
        drafts = valid_drafts()
        drafts[0]["personal_claims"] = [{
            "statement": "Tenho experiência profissional comprovada.",
            "evidence_ids": ["unverified-id"],
        }]
        with self.assertRaises(ai.EditorialGenerationError):
            ai.validate_drafts(drafts, 2, {"verified-id"})

    def test_accepts_personal_claim_with_verified_evidence(self):
        drafts = valid_drafts()
        drafts[0]["personal_claims"] = [{
            "statement": "Concluí formação em Excel básico.",
            "evidence_ids": ["certificate-1"],
        }]
        validated = ai.validate_drafts(drafts, 2, {"certificate-1"})
        self.assertEqual(validated[0]["personal_claims"][0]["evidence_ids"], ["certificate-1"])

    def test_refusal_and_incomplete_responses_are_not_saved_as_drafts(self):
        refusal = {"output": [{"type": "message", "content": [{"type": "refusal", "refusal": "blocked"}]}]}
        incomplete = {"status": "incomplete", "incomplete_details": {"reason": "max_output_tokens"}}
        with self.assertRaises(ai.EditorialGenerationError):
            ai._extract_output_text(refusal)
        with self.assertRaises(ai.EditorialGenerationError):
            ai._extract_output_text(incomplete)

    def test_provider_http_error_is_sanitized(self):
        error = urllib.error.HTTPError(ai.API_URL, 429, "Too Many Requests", {}, io.BytesIO(b"private prompt data"))
        def opener(request, timeout):
            raise error
        with self.assertRaises(ai.EditorialGenerationError) as caught:
            ai.generate_weekly_drafts("Prompt", 2, [], api_key="test-key", opener=opener)
        self.assertNotIn("private prompt data", str(caught.exception))

    def test_missing_key_does_not_make_network_request(self):
        with patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(ai.EditorialGenerationError):
                ai.generate_weekly_drafts("Prompt", 2, [], api_key=None, opener=lambda *a, **k: self.fail("network called"))

    def test_rejects_invalid_request_limits_before_network(self):
        for posts, prompt in ((0, "x"), (8, "x"), (2, " "), (2, "x" * (ai.MAX_PROMPT_CHARS + 1))):
            with self.subTest(posts=posts, length=len(prompt)):
                with self.assertRaises(ValueError):
                    ai.generate_weekly_drafts(prompt, posts, [], api_key="test-key",
                                               opener=lambda *a, **k: self.fail("network called"))


if __name__ == "__main__":
    unittest.main()
