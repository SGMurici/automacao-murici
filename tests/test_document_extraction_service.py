import unittest
import uuid

from document_extraction_service import (
    DocumentExtractionError,
    extract_document_text,
    validate_extraction_result,
)


def valid_result():
    return {
        "courses": [{
            "name": "Excel avançado",
            "institution": "Instituição de Ensino",
            "workload_hours": 40,
            "completion_date": "2026",
            "summary": "Fórmulas, tabelas dinâmicas e análise de dados.",
        }],
        "skills": [{"name": "Excel", "level": "Avançado", "evidence": "Conteúdo do certificado."}],
        "achievements": [{"statement": "Concluiu formação em Excel.", "evidence": "Certificado importado."}],
    }


class DocumentExtractionServiceTests(unittest.TestCase):
    def setUp(self):
        self.request_id = str(uuid.uuid4())
        self.events = []

    def debit(self, request_id, credits):
        self.events.append(("debit", request_id, credits))
        return {"debited": True, "balance": 8, "reason": "debited"}

    def refund(self, request_id, credits):
        self.events.append(("refund", request_id, credits))
        return {"refunded": True, "balance": 10}

    def test_provider_receives_only_sanitized_text_and_debit_precedes_generation(self):
        source = "CPF: 529.982.247-25\nE-mail: pessoa@example.com\nCurso: Excel avançado"
        captured = {}

        def provider(text):
            self.events.append(("provider",))
            captured["text"] = text
            return valid_result()

        result = extract_document_text(
            source,
            request_id=self.request_id,
            credits=2,
            provider=provider,
            debit_credit=self.debit,
            refund_credit=self.refund,
        )

        self.assertNotIn("529.982.247-25", captured["text"])
        self.assertNotIn("pessoa@example.com", captured["text"])
        self.assertIn("Excel avançado", captured["text"])
        self.assertEqual([event[0] for event in self.events], ["debit", "provider"])
        self.assertEqual(result["request_id"], self.request_id)
        self.assertEqual(result["charged_credits"], 2)
        self.assertFalse(result["stored_document"])
        self.assertFalse(result["provider_received_original_text"])
        self.assertGreaterEqual(result["redaction_total"], 2)

    def test_insufficient_credit_stops_before_provider(self):
        def no_debit(request_id, credits):
            self.events.append(("debit",))
            return {"debited": False, "balance": 0, "reason": "insufficient_credits"}

        with self.assertRaises(DocumentExtractionError) as caught:
            extract_document_text(
                "Curso: Excel",
                request_id=self.request_id,
                credits=1,
                provider=lambda text: self.fail("provider must not run"),
                debit_credit=no_debit,
                refund_credit=self.refund,
            )
        self.assertEqual(caught.exception.code, "insufficient_credits")
        self.assertEqual([event[0] for event in self.events], ["debit"])

    def test_reused_debit_request_id_never_calls_provider_twice(self):
        def already_debited(request_id, credits):
            self.events.append(("debit", request_id, credits))
            return {"debited": True, "balance": 8, "reason": "already_debited"}

        with self.assertRaises(DocumentExtractionError) as caught:
            extract_document_text(
                "Curso: Excel",
                request_id=self.request_id,
                credits=1,
                provider=lambda text: self.fail("duplicate provider call must be blocked"),
                debit_credit=already_debited,
                refund_credit=self.refund,
            )
        self.assertEqual(caught.exception.code, "duplicate_request")
        self.assertEqual([event[0] for event in self.events], ["debit"])

    def test_provider_failure_refunds_the_same_idempotency_request(self):
        with self.assertRaises(DocumentExtractionError) as caught:
            extract_document_text(
                "Curso: Excel",
                request_id=self.request_id,
                credits=3,
                provider=lambda text: (_ for _ in ()).throw(RuntimeError("private provider payload")),
                debit_credit=self.debit,
                refund_credit=self.refund,
            )
        self.assertEqual(caught.exception.code, "provider_or_validation_failed")
        self.assertTrue(caught.exception.refund_confirmed)
        self.assertEqual([event[0] for event in self.events], ["debit", "refund"])
        self.assertEqual(self.events[0][1], self.events[1][1])
        self.assertEqual(self.events[0][2], self.events[1][2])
        self.assertNotIn("private provider payload", str(caught.exception))

    def test_failed_refund_is_explicitly_marked_for_reconciliation(self):
        def refund_failure(request_id, credits):
            self.events.append(("refund", request_id, credits))
            raise RuntimeError("database secret details")

        with self.assertRaises(DocumentExtractionError) as caught:
            extract_document_text(
                "Curso: Excel",
                request_id=self.request_id,
                credits=1,
                provider=lambda text: (_ for _ in ()).throw(RuntimeError("provider error")),
                debit_credit=self.debit,
                refund_credit=refund_failure,
            )
        self.assertEqual(caught.exception.code, "refund_pending")
        self.assertFalse(caught.exception.refund_confirmed)
        self.assertNotIn("database secret details", str(caught.exception))

    def test_invalid_provider_output_is_refunded(self):
        with self.assertRaises(DocumentExtractionError) as caught:
            extract_document_text(
                "Curso: Excel",
                request_id=self.request_id,
                credits=1,
                provider=lambda text: {"courses": [], "skills": [], "achievements": [], "raw_document": "unexpected"},
                debit_credit=self.debit,
                refund_credit=self.refund,
            )
        self.assertEqual(caught.exception.code, "provider_or_validation_failed")
        self.assertEqual([event[0] for event in self.events], ["debit", "refund"])

    def test_empty_sanitized_text_does_not_debit(self):
        with self.assertRaises(DocumentExtractionError) as caught:
            extract_document_text(
                "CPF: 529.982.247-25",
                request_id=self.request_id,
                credits=1,
                provider=lambda text: valid_result(),
                debit_credit=self.debit,
                refund_credit=self.refund,
            )
        self.assertEqual(caught.exception.code, "empty_sanitized_document")
        self.assertEqual(self.events, [])

    def test_rejects_invalid_uuid_and_credit_amount_before_callbacks(self):
        with self.assertRaises(ValueError):
            extract_document_text(
                "Curso: Excel",
                request_id="invalid",
                credits=1,
                provider=lambda text: valid_result(),
                debit_credit=self.debit,
                refund_credit=self.refund,
            )
        with self.assertRaises(ValueError):
            extract_document_text(
                "Curso: Excel",
                request_id=self.request_id,
                credits=0,
                provider=lambda text: valid_result(),
                debit_credit=self.debit,
                refund_credit=self.refund,
            )
        self.assertEqual(self.events, [])

    def test_provider_output_is_sanitized_before_returning_to_the_app(self):
        output = valid_result()
        output["courses"][0]["institution"] = "pessoa@example.com"
        output["skills"][0]["evidence"] = "CPF: 529.982.247-25"
        output["achievements"][0]["evidence"] = "Telefone: +55 (21) 98765-4321"

        result = extract_document_text(
            "Curso: Excel avançado",
            request_id=self.request_id,
            credits=1,
            provider=lambda text: output,
            debit_credit=self.debit,
            refund_credit=self.refund,
        )

        serialized = str(result["extraction"])
        self.assertNotIn("pessoa@example.com", serialized)
        self.assertNotIn("529.982.247-25", serialized)
        self.assertNotIn("98765-4321", serialized)
        self.assertIn("[EMAIL_REMOVIDO]", serialized)
        self.assertIn("[CPF_REMOVIDO]", serialized)
        self.assertIn("[TELEFONE_REMOVIDO]", serialized)

    def test_extraction_schema_rejects_unexpected_fields_and_unbounded_items(self):
        invalid = valid_result()
        invalid["skills"][0]["token"] = "should-not-pass"
        with self.assertRaises(DocumentExtractionError):
            validate_extraction_result(invalid)
        invalid = {"courses": [{}] * 51, "skills": [], "achievements": []}
        with self.assertRaises(DocumentExtractionError):
            validate_extraction_result(invalid)


if __name__ == "__main__":
    unittest.main()
