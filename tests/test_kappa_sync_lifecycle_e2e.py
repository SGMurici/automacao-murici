"""Component E2E: authenticated enqueue -> encrypted consumer -> conflict -> v2 rekey -> status -> erasure.

The database adapter models the SQL capability boundary deterministically. PostgreSQL
16/18.7 disposable-database execution remains a separate integration gate.
"""
import hashlib
import json
import os
import unittest
import uuid
from datetime import datetime, timezone
from unittest.mock import patch

from cryptography.fernet import Fernet
from flask import Flask

from account_deletion_core import purge_android_sync_data_for_user
from kappa_sync_api import (
    create_kappa_sync_api_blueprint,
    decrypt_sync_payload,
)
from kappa_sync_consumer import process_one, reencrypt_one_domain_record


class LifecycleCursor:
    def __init__(self, db):
        self.db = db
        self.row = None

    def execute(self, query, params=None):
        if "kappa_enqueue_android_sync_operation_for_session" in query:
            self.db.enqueue_params = params
            self.db.claim_row = (
                str(uuid.uuid4()), params[1], self.db.user_id, params[2],
                params[4], params[5], params[6], params[7],
                params[8], params[9], params[10], 0,
            )
            self.row = ("CREATED", params[2], None)
        elif "kappa_claim_android_sync_operation_for_worker" in query:
            self.row = self.db.claim_row
            self.db.claim_row = None
        elif "kappa_apply_android_sync_domain_operation_for_worker" in query:
            self.db.apply_params = params
            self.row = ("CONFLICT", 2, "REVISION_MISMATCH")
        elif "kappa_read_android_sync_domain_record_for_rekey" in query:
            self.row = self.db.domain_row
        elif "kappa_update_android_sync_domain_record_key_for_worker" in query:
            self.db.rekey_params = params
            self.row = (True,)
        elif "kappa_get_android_sync_operation_status_for_session" in query:
            self.row = self.db.status_row
        elif "to_regclass" in query:
            self.row = (True, True)
        elif query.lstrip().startswith("DELETE FROM public.kappa_android_sync_operations"):
            self.db.erased_operations.append(params[0])
            self.row = None
        elif query.lstrip().startswith("DELETE FROM public.kappa_android_sync_domain_records"):
            self.db.erased_snapshots.append(params[0])
            self.row = None
        else:
            raise AssertionError("Unexpected SQL capability in lifecycle test")

    def fetchone(self):
        return self.row

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class LifecycleConnection:
    def __init__(self, db):
        self.db = db

    def cursor(self):
        return LifecycleCursor(self.db)

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class LifecycleDatabase:
    def __init__(self, tenant_id, user_id):
        self.tenant_id = tenant_id
        self.user_id = user_id
        self.claim_row = None
        self.enqueue_params = None
        self.apply_params = None
        self.rekey_params = None
        self.domain_row = None
        self.status_row = None
        self.erased_operations = []
        self.erased_snapshots = []

    def __call__(self):
        return LifecycleConnection(self)


class KappaSyncFullLifecycleE2ETests(unittest.TestCase):
    def setUp(self):
        self.tenant_id = uuid.uuid4()
        self.user_id = uuid.uuid4()
        self.operation_id = str(uuid.uuid4())
        self.db = LifecycleDatabase(self.tenant_id, self.user_id)
        self.v1 = Fernet.generate_key().decode("ascii")
        self.v2 = Fernet.generate_key().decode("ascii")
        self.keyring = json.dumps({"1": self.v1, "2": self.v2})
        self.app = Flask(__name__)
        self.app.register_blueprint(create_kappa_sync_api_blueprint(
            self.db,
            lambda _conn, token: self.user_id if token == "valid-lifecycle-session" else None,
            lambda _conn, user_id, tenant_id: user_id == self.user_id and tenant_id == self.tenant_id,
        ))
        self.client = self.app.test_client()
        self.headers = {
            "Authorization": "Bearer valid-lifecycle-session",
            "X-Tenant-ID": str(self.tenant_id),
            "X-Kappa-Contract-Version": "1",
        }

    def test_enqueue_v1_consume_conflict_rotate_reencrypt_status_and_account_erasure(self):
        body = {
            "contractVersion": 1,
            "requestId": str(uuid.uuid4()),
            "operationId": self.operation_id,
            "idempotencyKey": "lifecycle-operation-00000001",
            "aggregateType": "CAREER_PROFILE",
            "aggregateId": "profile-e2e",
            "operation": "UPDATE",
            "schemaVersion": 1,
            "createdAtEpochMillis": 1_800_000_000_000,
            "payload": {
                "baseRevision": 1,
                "record": {"id": "profile-e2e", "summary": "Private professional profile"},
            },
        }
        post_headers = dict(self.headers)
        post_headers["X-Request-ID"] = body["requestId"]
        post_headers["Idempotency-Key"] = body["idempotencyKey"]
        with patch.dict(os.environ, {
            "KAPPA_SYNC_API_ENABLED": "true",
            "KAPPA_SYNC_ENCRYPTION_KEYS": self.keyring,
            "KAPPA_SYNC_ENCRYPTION_KEY_VERSION": "1",
        }, clear=True):
            accepted = self.client.post("/api/v1/sync/operations", json=body, headers=post_headers)
            self.assertEqual(202, accepted.status_code)
            self.assertEqual("ACKNOWLEDGED", accepted.get_json()["outcome"])
            self.assertNotIn(body["payload"]["record"]["summary"].encode(), self.db.enqueue_params[8])

            # The consumer decrypts v1 in memory, validates the revision envelope,
            # and the SQL capability returns a conflict without applying the mutation.
            result = process_one(self.db)
            self.assertEqual("CONFLICT", result["outcome"])
            self.assertEqual("REVISION_MISMATCH", result["conflict_code"])
            self.assertEqual("CAREER_PROFILE", result["aggregate_type"])
            self.assertNotIn("payload", result)

            # A previously applied v1 snapshot is re-encrypted under active v2.
            snapshot = {"id": "profile-existing", "summary": "Encrypted snapshot"}
            snapshot_bytes = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()
            snapshot_digest = hashlib.sha256(snapshot_bytes).hexdigest()
            old_ciphertext = __import__("kappa_sync_api").encrypt_sync_payload(
                snapshot_bytes, self.tenant_id, key_version=1
            )
            self.db.domain_row = (
                self.tenant_id, self.user_id, "CAREER_PROFILE", "profile-existing",
                7, old_ciphertext, snapshot_digest, 1,
            )

        with patch.dict(os.environ, {
            "KAPPA_SYNC_API_ENABLED": "true",
            "KAPPA_SYNC_ENCRYPTION_KEYS": self.keyring,
            "KAPPA_SYNC_ENCRYPTION_KEY_VERSION": "2",
        }, clear=True):
            rekeyed = reencrypt_one_domain_record(self.db)
            self.assertEqual("REKEYED", rekeyed["outcome"])
            new_ciphertext = self.db.rekey_params[6]
            self.assertNotEqual(old_ciphertext, new_ciphertext)
            self.assertEqual(
                snapshot_bytes,
                decrypt_sync_payload(new_ciphertext, self.tenant_id, key_version=2),
            )

            self.db.status_row = (
                self.operation_id, "CAREER_PROFILE", "profile-e2e", "UPDATE",
                "conflict", "REVISION_MISMATCH", 2, datetime.now(timezone.utc),
            )
            status = self.client.get(
                f"/api/v1/sync/operations/{self.operation_id}", headers=self.headers
            )
            self.assertEqual(200, status.status_code)
            status_body = status.get_json()
            self.assertEqual("CONFLICT", status_body["status"])
            self.assertEqual("REVISION_MISMATCH", status_body["conflictCode"])
            self.assertEqual(2, status_body["serverRevision"])
            self.assertNotIn("payload", status_body)
            self.assertNotIn("ciphertext", status_body)
            self.assertNotIn("idempotencyKey", status_body)

        # The account-erasure capability deletes both the inbox and domain snapshots.
        class ErasureConnection:
            def __init__(self, db):
                self.db = db
                self.row = None

            def cursor(self):
                # Support both connection.cursor().execute(...) and direct
                # connection.execute(...) adapters used by the erasure core.
                return self

            def execute(self, query, params=None):
                if "to_regclass" in query:
                    self.row = (True, True)
                elif "kappa_android_sync_operations" in query:
                    self.db.erased_operations.append(params[0])
                    self.row = None
                elif "kappa_android_sync_domain_records" in query:
                    self.db.erased_snapshots.append(params[0])
                    self.row = None
                else:
                    raise AssertionError("Unexpected SQL capability in account-erasure test")

            def fetchone(self):
                return self.row

        purge_android_sync_data_for_user(ErasureConnection(self.db), str(self.user_id))
        self.assertEqual([str(self.user_id)], self.db.erased_operations)
        self.assertEqual([str(self.user_id)], self.db.erased_snapshots)


if __name__ == "__main__":
    unittest.main()
