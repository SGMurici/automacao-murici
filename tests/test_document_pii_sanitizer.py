import unittest

import document_pii_sanitizer as sanitizer


class DocumentPiiSanitizerTests(unittest.TestCase):
    def test_redacts_brazilian_identity_contact_and_address_lines(self):
        source = """Nome completo: Pessoa Exemplo
CPF: 529.982.247-25
RG: 12.345.678-9
CTPS: 1234567 série 1234
Endereço: Rua das Flores, 123, Centro, Rio de Janeiro - RJ, CEP 20000-000
Telefone: +55 (21) 98765-4321
E-mail: pessoa.exemplo@example.com
Curso: Excel avançado e indicadores logísticos
"""
        result = sanitizer.sanitize_document_text(source)

        for secret in (
            "Pessoa Exemplo",
            "529.982.247-25",
            "12.345.678-9",
            "1234567",
            "1234",
            "Rua das Flores",
            "20000-000",
            "98765-4321",
            "pessoa.exemplo@example.com",
        ):
            self.assertNotIn(secret, result.text)
        self.assertIn("Excel avançado e indicadores logísticos", result.text)
        self.assertEqual(result.redaction_counts["phone_labelled"], 1)
        self.assertGreaterEqual(result.total_redactions, 7)

    def test_redacts_inline_valid_cpf_email_and_phone(self):
        source = "Contato: +55 (11) 91234-5678 | pessoa@example.org | CPF 52998224725"
        result = sanitizer.sanitize_document_text(source)
        self.assertNotIn("+55 (11) 91234-5678", result.text)
        self.assertNotIn("pessoa@example.org", result.text)
        self.assertNotIn("52998224725", result.text)
        self.assertIn("[TELEFONE_REMOVIDO]", result.text)
        self.assertIn("[EMAIL_REMOVIDO]", result.text)
        self.assertIn("[CPF_REMOVIDO]", result.text)

    def test_invalid_unlabelled_eleven_digit_number_is_not_assumed_to_be_cpf(self):
        source = "Indicador interno: 12345678901"
        result = sanitizer.sanitize_document_text(source)
        self.assertEqual(result.text, source)
        self.assertEqual(result.redaction_counts["cpf"], 0)

    def test_labeled_cpf_is_redacted_even_when_checksum_is_invalid(self):
        result = sanitizer.sanitize_document_text("CPF: 11111111111")
        self.assertNotIn("11111111111", result.text)
        self.assertIn("[CPF_REMOVIDO]", result.text)
        self.assertEqual(result.redaction_counts["cpf_labelled"], 1)

    def test_sanitization_is_idempotent_and_reports_counts(self):
        first = sanitizer.sanitize_document_text("Email: pessoa@example.com")
        second = sanitizer.sanitize_document_text(first.text)
        self.assertEqual(second.text, first.text)
        self.assertEqual(first.redaction_counts["email"], 1)
        self.assertEqual(second.total_redactions, 0)

    def test_redacts_postal_address_apartment_and_third_party_identity(self):
        source = """Endereço: Avenida das Nações, 120
Bloco: B
Apto: 302
CEP: 20000-000
RG: 12.345.678-9
PIS: 123.45678.90-1
CTPS: 1234567
Recrutador: Carlos Exemplo
Entrevistadora: Maria Exemplo
Experiência: controle de estoque e inventário
"""
        result = sanitizer.sanitize_document_text(source)
        for secret in ("Avenida das Nações", "120", "Bloco: B", "302",
                       "20000-000", "12.345.678-9", "123.45678.90-1",
                       "1234567", "Carlos Exemplo", "Maria Exemplo"):
            self.assertNotIn(secret, result.text)
        self.assertIn("controle de estoque e inventário", result.text)
        self.assertGreaterEqual(result.redaction_counts["third_party"], 2)

    def test_redacts_inline_work_document_labels(self):
        source = "RG: 12.345.678-9 | PIS: 123.45678.90-1 | CTPS: 1234567"
        result = sanitizer.sanitize_document_text(source)
        self.assertNotIn("12.345.678-9", result.text)
        self.assertNotIn("123.45678.90-1", result.text)
        self.assertNotIn("1234567", result.text)

    def test_rejects_non_text_and_oversized_input(self):
        with self.assertRaises(TypeError):
            sanitizer.sanitize_document_text(b"document bytes")
        with self.assertRaises(ValueError):
            sanitizer.sanitize_document_text("x" * (sanitizer.MAX_DOCUMENT_TEXT_CHARS + 1))


if __name__ == "__main__":
    unittest.main()
