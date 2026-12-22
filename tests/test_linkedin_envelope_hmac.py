"""Regression tests for the versioned LinkedIn publication envelope HMAC."""
import base64
import unittest

from linkedin_envelope_hmac import (
    EnvelopeHMACError,
    build_publication_envelope,
    canonical_envelope_bytes,
    load_hmac_key,
    sign_publication_envelope,
    verify_publication_envelope,
)


class LinkedInEnvelopeHMACTests(unittest.TestCase):
    def setUp(self):
        self.key = bytes(range(32))
        self.encoded_key = base64.urlsafe_b64encode(self.key).decode("ascii").rstrip("=")
        self.envelope = build_publication_envelope(
            tenant_id="tenant-123", client_post_id="post-456", approval_id="approval-789",
            post_number=12, title="Título",
            content="Conteúdo aprovado exatamente como será enfileirado.",
            visibility="PUBLIC", scheduled_for="2026-12-30T12:00:00+00:00",
        )

    def test_loads_only_32_byte_urlsafe_base64_backend_key(self):
        self.assertEqual(load_hmac_key(self.encoded_key), self.key)
        for invalid in (None, "", "short", "not base64!"):
            with self.subTest(invalid=invalid), self.assertRaises(EnvelopeHMACError):
                load_hmac_key(invalid)
        wrong_size = base64.urlsafe_b64encode(b"too-short").decode("ascii")
        with self.assertRaisesRegex(EnvelopeHMACError, "must_be_32_bytes"):
            load_hmac_key(wrong_size)

    def test_canonicalization_is_deterministic_and_utf8(self):
        reordered = dict(reversed(list(self.envelope.items())))
        self.assertEqual(canonical_envelope_bytes(self.envelope), canonical_envelope_bytes(reordered))
        self.assertIn("Título".encode("utf-8"), canonical_envelope_bytes(self.envelope))

    def test_signature_is_versioned_and_verifies_exact_envelope(self):
        signature = sign_publication_envelope(self.envelope, self.key)
        self.assertRegex(signature, r"^v1:[0-9a-f]{64}$")
        self.assertTrue(verify_publication_envelope(self.envelope, signature, self.key))

    def test_tampering_any_bound_field_invalidates_signature(self):
        signature = sign_publication_envelope(self.envelope, self.key)
        for field, value in (("tenant_id", "other-tenant"), ("client_post_id", "other-post"),
                             ("approval_id", "other-approval"), ("content", "Texto alterado"),
                             ("scheduled_for", "2026-12-30T13:00:00+00:00"),
                             ("visibility", "CONNECTIONS")):
            changed = dict(self.envelope, **{field: value})
            self.assertFalse(verify_publication_envelope(changed, signature, self.key), field)

    def test_wrong_key_malformed_signature_and_unknown_version_fail_closed(self):
        signature = sign_publication_envelope(self.envelope, self.key)
        self.assertFalse(verify_publication_envelope(self.envelope, signature, b"x" * 32))
        self.assertFalse(verify_publication_envelope(self.envelope, "v2:" + signature[3:], self.key))
        self.assertFalse(verify_publication_envelope(self.envelope, "invalid", self.key))

    def test_envelope_rejects_unknown_fields_and_unsupported_version(self):
        with self.assertRaisesRegex(EnvelopeHMACError, "schema_invalid"):
            canonical_envelope_bytes(dict(self.envelope, extra="not signed"))
        with self.assertRaisesRegex(EnvelopeHMACError, "version_unsupported"):
            canonical_envelope_bytes(dict(self.envelope, schema_version=2))

    def test_envelope_rejects_non_public_or_invalid_post_number(self):
        with self.assertRaisesRegex(EnvelopeHMACError, "visibility_invalid"):
            build_publication_envelope(tenant_id="t", client_post_id="p", approval_id="a",
                post_number=None, title=None, content="Texto aprovado suficientemente longo.",
                visibility="CONNECTIONS", scheduled_for="2026-12-30T12:00:00+00:00")
        with self.assertRaisesRegex(EnvelopeHMACError, "post_number_invalid"):
            build_publication_envelope(tenant_id="t", client_post_id="p", approval_id="a",
                post_number=True, title=None, content="Texto aprovado suficientemente longo.",
                visibility="PUBLIC", scheduled_for="2026-12-30T12:00:00+00:00")

if __name__ == "__main__":
    unittest.main()
