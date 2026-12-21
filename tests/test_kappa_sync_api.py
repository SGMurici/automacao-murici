import os
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet, InvalidToken
from flask import Flask

from kappa_sync_api import (
    KappaSyncContractError,
    create_kappa_sync_api_blueprint,
    decrypt_sync_payload_for_test,
    encrypt_sync_payload,
    validate_sync_request,
)


ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "migrations" / "0067_android_encrypted_sync_inbox.sql"


def valid_request():
    request_id = str(uuid.uuid4())
    operation_id = str(uuid.uuid4())
    return {
        "contractVersion": 1,
        "requestId": request_id,
        "operationId": operation_id,
        "idempotencyKey": "sync-operation-00000001",
        "aggregateType": "CAREER_PROFILE",
        "aggregateId": "profile-1",
        "operation": "UPDATE",
        "schemaVersion": 1,
        "createdAtEpochMillis": 1_800_000_000_000,
        "payload": {"displayName": "Example", "skills": ["Excel"]},
    }


class FakeCursor:
    def __init__(self, connection):
        self.connection = connection
        self.row = None

    def execute(self, query, params=None):
        self.connection.last_query = query
        self.connection.last_params = params
        if "to_regclass" in query:
            self.row = (self.connection.schema_ready,)
        elif "kappa_enqueue_android_sync_operation_for_session" in query:
            self.row = (
                self.connection.outcome,
                self.connection.stored_operation_id,
                "revision-1" if self.connection.outcome != "CONFLICT" else None,
            )

    def fetchone(self):
        return self.row

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class FakeConnection:
    def __init__(self, outcome="CREATED", schema_ready=True):
        self.outcome = outcome
        self.schema_ready = schema_ready
        self.stored_operation_id = str(uuid.uuid4())
        self.last_query = None
        self.last_params = None

    def cursor(self):
        return FakeCursor(self)

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class KappaSyncContractTests(unittest.TestCase):
    def test_validates_exact_versioned_operation_envelope(self):
        body = valid_request()
        result = validate_sync_request(body, body["requestId"], body["idempotencyKey"])
        self.assertEqual(result["operation_id"], body["operationId"])
        self.assertEqual(result["aggregate_type"], "CAREER_PROFILE")
        self.assertEqual(result["payload_sha256"], __import__("hashlib").sha256(result["payload_bytes"]).hexdigest())

    def test_rejects_unknown_fields_and_header_mismatch(self):
        body = valid_request()
        body["tenant_id"] = str(uuid.uuid4())
        with self.assertRaises(KappaSyncContractError):
            validate_sync_request(body, body["requestId"], body["idempotencyKey"])
        body = valid_request()
        with self.assertRaises(KappaSyncContractError):
            validate_sync_request(body, str(uuid.uuid4()), body["idempotencyKey"])

    def test_rejects_boolean_schema_version_and_unsupported_aggregate(self):
        body = valid_request()
        body["schemaVersion"] = True
        with self.assertRaises(KappaSyncContractError):
            validate_sync_request(body, body["requestId"], body["idempotencyKey"])
        body = valid_request()
        body["aggregateType"] = "ADMIN_SESSION"
        with self.assertRaises(KappaSyncContractError):
            validate_sync_request(body, body["requestId"], body["idempotencyKey"])

    def test_rejects_oversized_payload(self):
        body = valid_request()
        body["payload"] = {"large": "x" * (64 * 1024)}
        with self.assertRaises(KappaSyncContractError):
            validate_sync_request(body, body["requestId"], body["idempotencyKey"])

    def test_payload_ciphertext_is_tenant_derived_and_not_plaintext(self):
        key = Fernet.generate_key().decode("ascii")
        tenant_a = uuid.uuid4()
        tenant_b = uuid.uuid4()
        plaintext = b'{"private":"career profile"}'
        ciphertext = encrypt_sync_payload(plaintext, tenant_a, key)
        self.assertNotEqual(ciphertext, plaintext)
        self.assertEqual(decrypt_sync_payload_for_test(ciphertext, tenant_a, key), plaintext)
        with self.assertRaises(InvalidToken):
            decrypt_sync_payload_for_test(ciphertext, tenant_b, key)


class KappaSyncApiRouteTests(unittest.TestCase):
    def setUp(self):
        self.tenant_id = uuid.uuid4()
        self.user_id = uuid.uuid4()
        self.connection = FakeConnection()
        self.app = Flask(__name__)
        self.app.register_blueprint(
            create_kappa_sync_api_blueprint(
                lambda: self.connection,
                lambda _conn, token: self.user_id if token == "valid-session-token" else None,
                lambda _conn, user_id, tenant_id: user_id == self.user_id and tenant_id == self.tenant_id,
            )
        )
        self.client = self.app.test_client()
        self.headers = {
            "Authorization": "Bearer valid-session-token",
            "X-Tenant-ID": str(self.tenant_id),
            "X-Kappa-Contract-Version": "1",
        }
        self.key = Fernet.generate_key().decode("ascii")

    def test_capabilities_are_disabled_by_default_and_never_cache(self):
        with patch.dict(os.environ, {"KAPPA_SYNC_API_ENABLED": "false"}, clear=False):
            response = self.client.get("/api/v1/sync/capabilities", headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.get_json()["syncEnabled"])
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_capabilities_require_schema_executor_and_encryption_key(self):
        self.connection.schema_ready = True
        with patch.dict(os.environ, {
            "KAPPA_SYNC_API_ENABLED": "true",
            "KAPPA_SYNC_ENCRYPTION_KEY": self.key,
            "KAPPA_SYNC_ENCRYPTION_KEY_VERSION": "1",
        }, clear=False):
            response = self.client.get("/api/v1/sync/capabilities", headers=self.headers)
        self.assertTrue(response.get_json()["syncEnabled"])
        self.assertTrue(response.get_json()["idempotencySupported"])

    def test_missing_schema_fails_closed_in_capabilities(self):
        self.connection.schema_ready = False
        with patch.dict(os.environ, {
            "KAPPA_SYNC_API_ENABLED": "true",
            "KAPPA_SYNC_ENCRYPTION_KEY": self.key,
            "KAPPA_SYNC_ENCRYPTION_KEY_VERSION": "1",
        }, clear=False):
            response = self.client.get("/api/v1/sync/capabilities", headers=self.headers)
        self.assertFalse(response.get_json()["syncEnabled"])

    def test_post_stores_ciphertext_and_returns_created_contract(self):
        body = valid_request()
        headers = dict(self.headers)
        headers["X-Request-ID"] = body["requestId"]
        headers["Idempotency-Key"] = body["idempotencyKey"]
        with patch.dict(os.environ, {
            "KAPPA_SYNC_API_ENABLED": "true",
            "KAPPA_SYNC_ENCRYPTION_KEY": self.key,
            "KAPPA_SYNC_ENCRYPTION_KEY_VERSION": "1",
        }, clear=False):
            response = self.client.post("/api/v1/sync/operations", json=body, headers=headers)
        self.assertEqual(response.status_code, 202)
        payload = response.get_json()
        self.assertEqual(payload["outcome"], "ACKNOWLEDGED")
        self.assertEqual(payload["idempotencyStatus"], "CREATED")
        ciphertext = self.connection.last_params[8]
        self.assertNotIn(body["payload"]["displayName"].encode(), ciphertext)
        decrypted = decrypt_sync_payload_for_test(ciphertext, self.tenant_id, self.key)
        self.assertIn(b'"displayName":"Example"', decrypted)

    def test_replay_and_conflict_are_explicit(self):
        body = valid_request()
        headers = dict(self.headers)
        headers["X-Request-ID"] = body["requestId"]
        headers["Idempotency-Key"] = body["idempotencyKey"]
        with patch.dict(os.environ, {
            "KAPPA_SYNC_API_ENABLED": "true",
            "KAPPA_SYNC_ENCRYPTION_KEY": self.key,
            "KAPPA_SYNC_ENCRYPTION_KEY_VERSION": "1",
        }, clear=False):
            self.connection.outcome = "REPLAYED"
            replay = self.client.post("/api/v1/sync/operations", json=body, headers=headers)
            self.connection.outcome = "CONFLICT"
            conflict = self.client.post("/api/v1/sync/operations", json=body, headers=headers)
        self.assertEqual(replay.status_code, 200)
        self.assertEqual(replay.get_json()["idempotencyStatus"], "REPLAYED")
        self.assertEqual(conflict.status_code, 409)
        self.assertEqual(conflict.get_json()["code"], "IDEMPOTENCY_REPLAY_MISMATCH")

    def test_invalid_contract_and_missing_session_are_rejected(self):
        body = valid_request()
        headers = dict(self.headers)
        headers["X-Request-ID"] = str(uuid.uuid4())
        headers["Idempotency-Key"] = body["idempotencyKey"]
        with patch.dict(os.environ, {
            "KAPPA_SYNC_API_ENABLED": "true",
            "KAPPA_SYNC_ENCRYPTION_KEY": self.key,
            "KAPPA_SYNC_ENCRYPTION_KEY_VERSION": "1",
        }, clear=False):
            invalid = self.client.post("/api/v1/sync/operations", json=body, headers=headers)
            unauthenticated = self.client.get(
                "/api/v1/sync/capabilities",
                headers={
                    "X-Tenant-ID": str(self.tenant_id),
                    "X-Kappa-Contract-Version": "1",
                },
            )
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(unauthenticated.status_code, 401)
        missing_contract = self.client.get(
            "/api/v1/sync/capabilities",
            headers={
                "Authorization": "Bearer valid-session-token",
                "X-Tenant-ID": str(self.tenant_id),
            },
        )
        self.assertEqual(missing_contract.status_code, 400)

    def test_disabled_endpoint_does_not_touch_database(self):
        with patch.dict(os.environ, {"KAPPA_SYNC_API_ENABLED": "false"}, clear=False):
            response = self.client.post("/api/v1/sync/operations", json=valid_request(), headers=self.headers)
        self.assertEqual(response.status_code, 503)
        self.assertIsNone(self.connection.last_query)


class KappaSyncMigrationContractTests(unittest.TestCase):
    def test_migration_uses_ciphertext_and_session_bound_capability(self):
        sql = MIGRATION.read_text(encoding="utf-8")
        self.assertIn("payload_ciphertext bytea NOT NULL", sql)
        self.assertIn("payload_sha256 char(64) NOT NULL", sql)
        self.assertIn("kappa_resolve_session_tenant_context", sql)
        self.assertIn("SECURITY DEFINER SET search_path = pg_catalog", sql)
        self.assertIn("REVOKE ALL ON public.kappa_android_sync_operations", sql)
        self.assertIn("TO kappa_api_oauth_executor", sql)
        self.assertNotIn("GRANT INSERT ON public.kappa_android_sync_operations TO kappa_api_oauth_executor", sql)

    def test_migration_has_tenant_scoped_idempotency_and_no_runtime_ddl(self):
        sql = MIGRATION.read_text(encoding="utf-8")
        self.assertIn("UNIQUE (tenant_id,idempotency_key)", sql)
        self.assertIn("UNIQUE (tenant_id,operation_id)", sql)
        self.assertNotIn("CREATE TABLE IF NOT EXISTS", sql)


if __name__ == "__main__":
    unittest.main()
