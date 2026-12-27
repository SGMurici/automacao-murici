import hashlib
import os
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from flask import Flask, jsonify

import admob_ssv_api
from admob_ssv_verifier import AdMobSSVError, AdMobSSVKeyFetchError


class FakeDatabase:
    def __init__(self, rows=None):
        self.rows = list(rows or [])
        self.calls = []
        self.commits = 0
        self.rollbacks = 0

    def connect(self):
        return FakeConnection(self)


class FakeConnection:
    def __init__(self, database):
        self.database = database

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def cursor(self):
        return FakeCursor(self.database)

    def commit(self):
        self.database.commits += 1

    def rollback(self):
        self.database.rollbacks += 1


class FakeCursor:
    def __init__(self, database):
        self.database = database
        self.row = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def execute(self, query, params=None):
        self.database.calls.append((query, params))
        self.row = self.database.rows.pop(0) if self.database.rows else None

    def fetchone(self):
        return self.row


class AdMobSSVApiTests(unittest.TestCase):
    def setUp(self):
        self.tenant_id = str(uuid.uuid4())
        self.request_id = str(uuid.uuid4())
        self.database = FakeDatabase()
        self.app = Flask(__name__)
        self.app.register_blueprint(
            admob_ssv_api.create_admob_ssv_blueprint(
                self.database.connect,
                lambda message: (jsonify({"status": "erro", "mensagem": message}), 500),
            )
        )
        self.client = self.app.test_client()
        self.env = patch.dict(
            os.environ,
            {
                "ADMOB_SSV_ENABLED": "true",
                "ADMOB_REWARD_INTENT_HMAC_KEY": "k" * 48,
                "ADMOB_REWARDED_AD_UNIT_ID": "ca-app-pub-3940256099942544/5224354917",
                "ADMOB_REWARDED_REWARD_ITEM": "kappa_ai_credit",
                "ADMOB_REWARDED_REWARD_AMOUNT": "1",
                "ADMOB_REWARDED_CREDIT_AMOUNT": "2",
                "ADMOB_REWARD_INTENT_TTL_SECONDS": "3600",
            },
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        self.session_hash_patch = patch.object(
            admob_ssv_api.identity_core,
            "hash_session_token",
            return_value="a" * 64,
        )
        self.session_hash_patch.start()
        self.addCleanup(self.session_hash_patch.stop)
        self.headers = {
            "Authorization": "Bearer test-session-token",
            "X-Tenant-ID": self.tenant_id,
        }

    def test_reward_intent_returns_opaque_custom_data_and_stores_only_hash(self):
        intent_id = uuid.uuid4()
        expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
        self.database.rows.append((True, intent_id, expires_at, "created"))

        response = self.client.post(
            "/api/v1/ads/reward-intents",
            headers=self.headers,
            json={"client_request_id": self.request_id},
        )

        self.assertEqual(response.status_code, 201)
        payload = response.get_json()
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["reward_intent_id"], str(intent_id))
        self.assertEqual(len(payload["custom_data"]), 43)
        self.assertTrue(payload["requires_server_verification"])
        params = self.database.calls[0][1]
        self.assertEqual(params[4], "5224354917")
        self.assertEqual(params[3], hashlib.sha256(payload["custom_data"].encode("ascii")).hexdigest())
        self.assertNotEqual(params[3], payload["custom_data"])
        self.assertEqual(self.database.commits, 1)

    def test_reward_intent_rejects_suffix_only_ad_unit_configuration(self):
        with patch.dict(os.environ, {"ADMOB_REWARDED_AD_UNIT_ID": "2747237135"}):
            response = self.client.post(
                "/api/v1/ads/reward-intents",
                headers=self.headers,
                json={"client_request_id": self.request_id},
            )

        self.assertEqual(response.status_code, 503)
        self.assertEqual(self.database.calls, [])

    def test_reward_intent_replay_returns_same_opaque_token(self):
        intent_id = uuid.uuid4()
        expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
        self.database.rows.append((True, intent_id, expires_at, "replayed"))

        response = self.client.post(
            "/api/v1/ads/reward-intents",
            headers=self.headers,
            json={"client_request_id": self.request_id},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["reward_intent_id"], str(intent_id))

    def test_ssv_callback_credits_only_after_verified_payload(self):
        custom_data = "B" * 43
        self.database.rows.append((True, 2, "credited"))
        callback = {
            "custom_data": custom_data,
            "ad_unit": "5224354917",
            "reward_item": "kappa_ai_credit",
            "reward_amount": 1,
            "timestamp": 1507770365237823,
            "transaction_id": "18fa792de1bca816048293fc71035638",
        }
        with patch.object(admob_ssv_api, "verify_admob_ssv_query", return_value=callback):
            response = self.client.get("/api/v1/ads/ssv-callback?signature=verified")

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["credited"])
        params = self.database.calls[0][1]
        self.assertEqual(params[0], hashlib.sha256(custom_data.encode("ascii")).hexdigest())
        self.assertEqual(params[1], callback["transaction_id"])
        self.assertEqual(params[2], "5224354917")

    def test_duplicate_ssv_callback_is_acknowledged_without_second_credit(self):
        self.database.rows.append((False, 2, "duplicate"))
        callback = {
            "custom_data": "C" * 43,
            "ad_unit": "5224354917",
            "reward_item": "kappa_ai_credit",
            "reward_amount": 1,
            "timestamp": 1507770365237823,
            "transaction_id": "18fa792de1bca816048293fc71035638",
        }
        with patch.object(admob_ssv_api, "verify_admob_ssv_query", return_value=callback):
            response = self.client.get("/api/v1/ads/ssv-callback?signature=verified")

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["duplicate"])
        self.assertFalse(response.get_json()["credited"])

    def test_invalid_signature_never_reaches_database(self):
        with patch.object(admob_ssv_api, "verify_admob_ssv_query", side_effect=AdMobSSVError("invalid_signature")):
            response = self.client.get("/api/v1/ads/ssv-callback?signature=bad")

        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.database.calls, [])

    def test_unavailable_google_key_server_returns_retryable_status(self):
        with patch.object(admob_ssv_api, "verify_admob_ssv_query", side_effect=AdMobSSVKeyFetchError("unavailable")):
            response = self.client.get("/api/v1/ads/ssv-callback?signature=verified")

        self.assertEqual(response.status_code, 503)
        self.assertEqual(self.database.calls, [])

    def test_mismatched_reward_configuration_is_rejected(self):
        callback = {
            "custom_data": "D" * 43,
            "ad_unit": "another-ad-unit",
            "reward_item": "kappa_ai_credit",
            "reward_amount": 1,
            "timestamp": 1507770365237823,
            "transaction_id": "18fa792de1bca816048293fc71035638",
        }
        self.database.rows.append((False, None, "reward_mismatch"))
        with patch.object(admob_ssv_api, "verify_admob_ssv_query", return_value=callback):
            response = self.client.get("/api/v1/ads/ssv-callback?signature=verified")

        self.assertEqual(response.status_code, 400)
        self.assertEqual(len(self.database.calls), 1)

    def test_credit_balance_is_bound_to_authenticated_tenant(self):
        self.database.rows.append((True, 7, "ok"))
        response = self.client.get("/api/v1/ai/credits", headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["balance"], 7)
        self.assertEqual(self.database.calls[0][1], ("a" * 64, self.tenant_id))

    def test_credit_balance_requires_bearer_session(self):
        response = self.client.get("/api/v1/ai/credits", headers={"X-Tenant-ID": self.tenant_id})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.database.calls, [])

    def test_feature_flag_defaults_to_off(self):
        with patch.dict(os.environ, {"ADMOB_SSV_ENABLED": "false"}):
            response = self.client.get("/api/v1/ads/ssv-callback?signature=verified")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(self.database.calls, [])


    def test_reward_intent_status_returns_exact_credited_intent_for_session_and_tenant(self):
        intent_id = str(uuid.uuid4())
        expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
        self.database.rows.append((True, "credited", 2, expires_at, "ok"))

        response = self.client.get(
            f"/api/v1/ads/reward-intents/{intent_id}",
            headers=self.headers,
        )

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["reward_intent_id"], intent_id)
        self.assertEqual(payload["intent_status"], "credited")
        self.assertEqual(payload["credited_amount"], 2)
        self.assertEqual(
            self.database.calls[0][1],
            ("a" * 64, self.tenant_id, intent_id),
        )

    def test_reward_intent_status_returns_pending_and_zero_credited_amount(self):
        intent_id = str(uuid.uuid4())
        expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
        self.database.rows.append((True, "pending", 0, expires_at, "ok"))

        response = self.client.get(
            f"/api/v1/ads/reward-intents/{intent_id}",
            headers=self.headers,
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["intent_status"], "pending")
        self.assertEqual(response.get_json()["credited_amount"], 0)

    def test_reward_intent_status_requires_authenticated_session(self):
        response = self.client.get(
            f"/api/v1/ads/reward-intents/{uuid.uuid4()}",
            headers={"X-Tenant-ID": self.tenant_id},
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.database.calls, [])

    def test_reward_intent_status_rejects_invalid_uuid_without_database_access(self):
        response = self.client.get(
            "/api/v1/ads/reward-intents/not-a-uuid",
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.database.calls, [])

    def test_reward_intent_status_hides_intents_outside_current_tenant(self):
        intent_id = str(uuid.uuid4())
        self.database.rows.append((True, None, None, None, "not_found"))

        response = self.client.get(
            f"/api/v1/ads/reward-intents/{intent_id}",
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 404)
        self.assertEqual(self.database.calls[0][1][1], self.tenant_id)

if __name__ == "__main__":
    unittest.main()
