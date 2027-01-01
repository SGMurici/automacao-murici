import base64
import hashlib
import io
import json
import os
import struct
import zlib
import unittest
import uuid
from unittest.mock import patch

from cryptography.fernet import Fernet
from flask import Flask

import linkedin_immediate_publish_api as immediate
from linkedin_envelope_hmac import sign_immediate_publication_envelope


class FakeCursor:
    def __init__(self, rows):
        self.rows = rows

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, query, params=None):
        self.params = params

    def fetchone(self):
        return self.rows.pop(0) if self.rows else None


class FakeConnection:
    def __init__(self, rows):
        self.rows = rows

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def cursor(self):
        return FakeCursor(self.rows)

    def commit(self):
        pass

    def rollback(self):
        pass


class ImmediatePublishApiTests(unittest.TestCase):
    def setUp(self):
        self.tenant = str(uuid.uuid4())
        self.client_post = str(uuid.uuid4())
        self.approval = str(uuid.uuid4())
        self.connection = str(uuid.uuid4())
        self.publication = str(uuid.uuid4())
        self.idempotency = str(uuid.uuid4())
        self.key = base64.urlsafe_b64encode(b"K" * 32).decode("ascii").rstrip("=")
        self.fernet_key = Fernet.generate_key()
        self.ciphertext = Fernet(self.fernet_key).encrypt(b"oauth-access-token")
        self.rows = []
        self.app = Flask(__name__)
        self.app.config["TESTING"] = True
        self.app.register_blueprint(immediate.create_linkedin_immediate_publish_blueprint(
            lambda: FakeConnection(self.rows),
            lambda message, status=500: ({"status": "erro", "mensagem": message}, status),
        ))
        self.client = self.app.test_client()
        self.headers = {
            "Authorization": "Bearer " + "session-token-" + "x" * 40,
            "X-Tenant-ID": self.tenant,
        }
        self.env = patch.dict(os.environ, {
            "LINKEDIN_ENVELOPE_HMAC_KEY": self.key,
            "TOKEN_ENCRYPTION_KEY": self.fernet_key.decode("ascii"),
            "LINKEDIN_API_VERSION": "202608",
            "LINKEDIN_AUTOMATIC_PUBLISHING_ENABLED": "true",
        }, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)

    def _signature(self, content, media_sha256=None):
        envelope = immediate._approval_envelope(
            self.tenant, self.client_post, self.approval,
            self.connection, content, media_sha256,
        )
        return sign_immediate_publication_envelope(
            envelope, base64.urlsafe_b64decode(self.key + "=" * (-len(self.key) % 4))
        )

    def _png(self, width=1080, height=1350):
        def chunk(kind, payload):
            crc = zlib.crc32(kind + payload) & 0xffffffff
            return len(payload).to_bytes(4, "big") + kind + payload + crc.to_bytes(4, "big")
        ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
        scanlines = (b"\x00" + (b"\x00" * (width * 3))) * height
        return (immediate.PNG_SIGNATURE + chunk(b"IHDR", ihdr)
                + chunk(b"IDAT", zlib.compress(scanlines, 9)) + chunk(b"IEND", b""))

    def _form(self, content="Conteúdo aprovado para publicação imediata."):
        return {
            "approval_id": self.approval,
            "client_post_id": self.client_post,
            "connection_id": self.connection,
            "idempotency_key": self.idempotency,
            "content": content,
            "envelope_signature": self._signature(content),
        }

    def test_hmac_v2_binds_tenant_connection_content_and_media(self):
        envelope = immediate._approval_envelope(
            self.tenant, self.client_post, self.approval,
            self.connection, "Conteúdo aprovado para publicação imediata.", None,
        )
        signature = self._signature("Conteúdo aprovado para publicação imediata.")
        key = base64.urlsafe_b64decode(self.key + "=" * (-len(self.key) % 4))
        from linkedin_envelope_hmac import verify_immediate_publication_envelope
        self.assertTrue(verify_immediate_publication_envelope(envelope, signature, key))
        envelope["connection_id"] = str(uuid.uuid4())
        self.assertFalse(verify_immediate_publication_envelope(envelope, signature, key))

    def test_png_requires_valid_chunks_crc_raster_and_exact_1080_by_1350(self):
        valid = self._png()
        self.assertEqual(immediate._png_dimensions(valid), (1080, 1350))
        with self.assertRaises(ValueError):
            immediate._png_dimensions(b"not-a-png")
        with self.assertRaises(ValueError):
            immediate._png_dimensions(self._png(800, 600))
        corrupt_crc = bytearray(valid)
        corrupt_crc[29] ^= 0x01
        with self.assertRaises(ValueError):
            immediate._png_dimensions(bytes(corrupt_crc))


    def test_disabled_global_gate_blocks_valid_approved_immediate_publication(self):
        with patch.dict(os.environ, {"LINKEDIN_AUTOMATIC_PUBLISHING_ENABLED": "false"}), \
             patch.object(immediate, "_linkedin_request") as provider, \
             patch.object(immediate, "_mark_dispatch_intent") as dispatch_intent, \
             self.assertLogs("kappa.linkedin.publication_gate", level="WARNING"):
            response = self.client.post(
                "/api/v1/linkedin/publish-approved",
                data=self._form(),
                headers=self.headers,
                content_type="multipart/form-data",
            )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json()["code"], "linkedin_publication_disabled")
        provider.assert_not_called()
        dispatch_intent.assert_not_called()

    def test_cross_tenant_or_wrong_connection_denial_never_calls_provider(self):
        self.rows.extend([(False, None, "failed", None, False, None)])
        with patch.object(immediate, "_linkedin_request") as provider:
            response = self.client.post(
                "/api/v1/linkedin/publish-approved",
                data=self._form(),
                headers=self.headers,
                content_type="multipart/form-data",
            )
        self.assertEqual(response.status_code, 409)
        provider.assert_not_called()

    def test_text_only_publish_uses_authorized_token_and_persists_post_urn(self):
        self.rows.extend([
            (True, self.publication, "publishing", self.ciphertext, False, None),
            (True,),
            (True,),
        ])
        with patch.object(immediate, "_linkedin_request", side_effect=[
            (200, {}, {"sub": "member-123"}),
            (201, {"x-restli-id": "urn:li:share:approved-1"}, {}),
        ]) as provider:
            response = self.client.post(
                "/api/v1/linkedin/publish-approved",
                data=self._form(),
                headers=self.headers,
                content_type="multipart/form-data",
            )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.get_json()["status"], "published")
        self.assertEqual(response.get_json()["post_urn"], "urn:li:share:approved-1")
        self.assertEqual(provider.call_count, 2)
        self.assertEqual(provider.call_args_list[-1].args[0], "POST")
        self.assertIn("/posts", provider.call_args_list[-1].args[1])

    def test_png_upload_precedes_posts_api(self):
        png = self._png()
        media_hash = hashlib.sha256(png).hexdigest()
        form = self._form()
        form["envelope_signature"] = self._signature(form["content"], media_hash)
        self.rows.extend([
            (True, self.publication, "uploading_media", self.ciphertext, False, None),
            (True,),
            (True,),
            (True,),
        ])
        with patch.object(immediate, "_linkedin_request", side_effect=[
            (200, {}, {"sub": "member-123"}),
            (201, {}, {"value": {"uploadUrl": "https://www.linkedin.com/dms-uploads/signed", "image": "urn:li:image:abc"}}),
            (201, {}, {}),
            (201, {"x-restli-id": "urn:li:share:with-image"}, {}),
        ]) as provider:
            response = self.client.post(
                "/api/v1/linkedin/publish-approved",
                data={**form, "image": (io.BytesIO(png), "approved.png")},
                headers=self.headers,
                content_type="multipart/form-data",
            )
        self.assertEqual(response.status_code, 201)
        self.assertEqual([call.args[0] for call in provider.call_args_list], ["GET", "POST", "PUT", "POST"])
        self.assertIn("/images?action=initializeUpload", provider.call_args_list[1].args[1])
        self.assertIn("/posts", provider.call_args_list[3].args[1])

    def test_network_failure_after_posts_dispatch_is_uncertain_and_not_retried(self):
        self.rows.extend([
            (True, self.publication, "publishing", self.ciphertext, False, None),
            (True,),
            (True,),
            (True, self.publication, "uncertain", None, True, None),
        ])
        with patch.object(immediate, "_linkedin_request", side_effect=[
            (200, {}, {"sub": "member-123"}),
            immediate.LinkedInNetworkError("network"),
        ]) as provider:
            first = self.client.post(
                "/api/v1/linkedin/publish-approved",
                data=self._form(),
                headers=self.headers,
                content_type="multipart/form-data",
            )
            self.assertEqual(first.status_code, 502)
            self.assertEqual(first.get_json()["status"], "uncertain")
            second = self.client.post(
                "/api/v1/linkedin/publish-approved",
                data=self._form(),
                headers=self.headers,
                content_type="multipart/form-data",
            )
        self.assertEqual(second.status_code, 409)
        self.assertFalse(second.get_json()["retry_allowed"])
        self.assertEqual(provider.call_count, 2)

    def test_migration_declares_session_bound_security_definer_and_execute_only(self):
        from pathlib import Path
        migration = (Path(__file__).resolve().parents[1] / "migrations" /
                     "0073_kappa_linkedin_immediate_publish_capability.sql").read_text(encoding="utf-8")
        self.assertIn("SECURITY DEFINER SET search_path=pg_catalog", migration)
        self.assertIn("kappa_resolve_session_tenant_context", migration)
        self.assertIn("kappa_mark_linkedin_immediate_dispatch_intent", migration)
        self.assertIn("dispatch_intent_at", migration)
        self.assertIn("kappa_guard_linkedin_immediate_publication_account_purge", migration)
        self.assertIn("GRANT EXECUTE ON FUNCTION public.kappa_begin_linkedin_immediate_publish_for_session", migration)
        self.assertIn("REVOKE ALL ON public.linkedin_immediate_publications FROM PUBLIC,kappa_api_oauth_executor", migration)
        self.assertIn("has_table_privilege('kappa_api_oauth_executor'", migration)


if __name__ == "__main__":
    unittest.main()
