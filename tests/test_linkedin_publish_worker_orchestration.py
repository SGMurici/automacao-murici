"""Orchestration tests for the tenant-scoped LinkedIn publication worker."""
import unittest
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from uuid import uuid4

from cryptography.fernet import Fernet

import linkedin_publish_worker as worker


class _Connection:
    def __init__(self):
        self.commits = 0

    def commit(self):
        self.commits += 1


class LinkedInPublishWorkerOrchestrationTests(unittest.TestCase):
    def setUp(self):
        self.publication_flag = patch.dict("os.environ", {"LINKEDIN_AUTOMATIC_PUBLISHING_ENABLED": "true"}, clear=False)
        self.publication_flag.start()
        self.addCleanup(self.publication_flag.stop)
        self.queue_id = 73
        self.lease = uuid4()
        self.tenant_id = uuid4()
        self.user_id = uuid4()
        self.connection_id = uuid4()
        self.connection = _Connection()
        self.connection_factory = lambda: nullcontext(self.connection)
        self.key = Fernet.generate_key().decode("ascii")
        cipher = Fernet(self.key.encode("ascii"))
        self.delivery = {
            "queue_id": self.queue_id,
            "tenant_id": self.tenant_id,
            "requested_by_user_id": self.user_id,
            "external_connection_id": self.connection_id,
            "content": "Approved publication text",
            "lease_token": self.lease,
        }
        self.token_data = {
            "tenant_id": self.tenant_id,
            "requested_by_user_id": self.user_id,
            "external_connection_id": self.connection_id,
            "external_account_id": "member-123",
            "granted_scopes": ["openid", "w_member_social"],
            "access_token_ciphertext": cipher.encrypt(b"opaque-token"),
            "token_expires_at": datetime.now(timezone.utc) + timedelta(hours=1),
        }
        self.userinfo_patch = patch.object(
            worker, "_get_linkedin_member_subject", return_value="member-123"
        )
        self.userinfo_mock = self.userinfo_patch.start()
        self.addCleanup(self.userinfo_patch.stop)
        self.dispatch_intent_patch = patch.object(
            worker.capabilities, "mark_dispatch_intent", return_value=True
        )
        self.dispatch_intent_mock = self.dispatch_intent_patch.start()
        self.addCleanup(self.dispatch_intent_patch.stop)

    def _base_patches(self):
        return [
            patch.object(worker.capabilities, "recover_expired_leases"),
            patch.object(worker.capabilities, "claim_one", return_value=self.delivery),
            patch.object(worker.capabilities, "read_token", return_value=self.token_data),
            patch.object(worker.capabilities, "mark_uncertain", return_value=True),
            patch.object(worker.capabilities, "retry", return_value=True),
            patch.object(worker.capabilities, "finalize_success", return_value=True),
        ]

    def test_disabled_flag_blocks_approved_queue_before_claim_or_provider_call(self):
        with patch.dict("os.environ", {"LINKEDIN_AUTOMATIC_PUBLISHING_ENABLED": "true"}, clear=True), \
             patch.object(worker.capabilities, "recover_expired_leases") as recover, \
             patch.object(worker.capabilities, "claim_one") as claim, \
             patch.object(worker, "_provider_publish") as provider, \
             self.assertLogs("kappa.linkedin.publication_gate", level="WARNING"):
            result = worker.process_one(
                self.connection_factory, token_encryption_key=self.key,
                linkedin_api_version="202612",
            )
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["code"], "linkedin_publication_disabled")
        recover.assert_not_called()
        claim.assert_not_called()
        provider.assert_not_called()

    def test_ambiguous_provider_outcome_is_quarantined_without_retry(self):
        patches = self._base_patches()
        with patches[0], patches[1], patches[2], patches[3] as mark_uncertain, patches[4] as retry, patches[5] as finalize:
            with patch.object(worker, "_provider_publish",
                              side_effect=worker.AmbiguousLinkedInOutcome("linkedin_network_outcome_unknown")):
                result = worker.process_one(
                    self.connection_factory, token_encryption_key=self.key, linkedin_api_version="202608"
                )
        self.assertEqual(result["status"], "incerto")
        mark_uncertain.assert_called_once_with(
            unittest.mock.ANY, self.queue_id, self.lease, "linkedin_network_outcome_unknown"
        )
        retry.assert_not_called()
        finalize.assert_not_called()

    def test_unexpected_pre_dispatch_error_is_left_for_lease_recovery(self):
        patches = self._base_patches()
        with patches[0], patches[1], patch.object(
            worker.capabilities, "read_token", side_effect=RuntimeError("temporary DB read failure")
        ), patch.object(worker.capabilities, "mark_uncertain", return_value=False) as mark_uncertain, \
             patches[4] as retry:
            result = worker.process_one(
                self.connection_factory, token_encryption_key=self.key,
                linkedin_api_version="202608",
            )
        self.assertEqual(result["status"], "recovery_pending")
        mark_uncertain.assert_called_once_with(
            unittest.mock.ANY, self.queue_id, self.lease, "linkedin_worker_unexpected_error"
        )
        retry.assert_not_called()

    def test_rate_limit_uses_only_bounded_retry_path(self):
        patches = self._base_patches()
        with patches[0], patches[1], patches[2], patches[3] as mark_uncertain, patches[4] as retry, patches[5] as finalize:
            with patch.object(worker, "_provider_publish",
                              side_effect=worker.RetryableLinkedInError("linkedin_rate_limited", 45)):
                result = worker.process_one(
                    self.connection_factory, token_encryption_key=self.key, linkedin_api_version="202608"
                )
        self.assertEqual(result["status"], "retry_scheduled")
        retry.assert_called_once_with(
            unittest.mock.ANY, self.queue_id, self.lease, "linkedin_rate_limited", 45
        )
        mark_uncertain.assert_not_called()
        finalize.assert_not_called()

    def test_confirmed_provider_success_is_finalized_once(self):
        patches = self._base_patches()
        with patches[0], patches[1], patches[2], patches[3] as mark_uncertain, patches[4] as retry, patches[5] as finalize:
            with patch.object(worker, "_provider_publish",
                              return_value=("urn:li:share:73", "https://www.linkedin.com/feed/update/urn:li:share:73")):
                result = worker.process_one(
                    self.connection_factory, token_encryption_key=self.key, linkedin_api_version="202608"
                )
        self.assertEqual(result["status"], "published")
        finalize.assert_called_once_with(
            unittest.mock.ANY, self.queue_id, self.lease, "urn:li:share:73",
            "https://www.linkedin.com/feed/update/urn:li:share:73",
        )
        mark_uncertain.assert_not_called()
        retry.assert_not_called()

    def test_provider_success_with_database_finalization_exception_is_quarantined_not_retried(self):
        patches = self._base_patches()
        patches[5] = patch.object(
            worker.capabilities, "finalize_success",
            side_effect=RuntimeError("database commit outcome unknown"),
        )
        with patches[0], patches[1], patches[2], \
             patches[3] as mark_uncertain, patches[4] as retry, patches[5] as finalize, \
             patch.object(worker, "_provider_publish",
                          return_value=("urn:li:share:75", "https://www.linkedin.com/feed/update/urn:li:share:75")):
            result = worker.process_one(
                self.connection_factory, token_encryption_key=self.key,
                linkedin_api_version="202612",
            )
        self.assertEqual(result["status"], "incerto")
        finalize.assert_called_once()
        mark_uncertain.assert_called_once_with(
            unittest.mock.ANY, self.queue_id, self.lease,
            "linkedin_worker_unexpected_error",
        )
        retry.assert_not_called()

    def test_success_with_lost_lease_is_reported_uncertain_not_retried(self):
        patches = self._base_patches()
        patches[5] = patch.object(worker.capabilities, "finalize_success", return_value=False)
        with patches[0], patches[1], patches[2], patches[3] as mark_uncertain, patches[4] as retry, patches[5] as finalize:
            with patch.object(worker, "_provider_publish",
                              return_value=("urn:li:share:74", "https://www.linkedin.com/feed/update/urn:li:share:74")):
                result = worker.process_one(
                    self.connection_factory, token_encryption_key=self.key, linkedin_api_version="202608"
                )
        self.assertEqual(result["status"], "outcome_uncertain")
        finalize.assert_called_once()
        mark_uncertain.assert_not_called()
        retry.assert_not_called()

    def test_tenant_user_or_connection_mismatch_fails_without_provider_call(self):
        for field in ("tenant_id", "requested_by_user_id", "external_connection_id"):
            with self.subTest(field=field):
                original = self.token_data[field]
                self.token_data[field] = uuid4()
                patches = self._base_patches()
                with patches[0], patches[1], patches[2], \
                     patch.object(worker.capabilities, "fail", return_value=True) as fail, \
                     patch.object(worker, "_provider_publish") as publish:
                    result = worker.process_one(
                        self.connection_factory, token_encryption_key=self.key,
                        linkedin_api_version="202612",
                    )
                self.token_data[field] = original
                self.assertEqual(result["status"], "failed")
                fail.assert_called_once_with(
                    unittest.mock.ANY, self.queue_id, self.lease,
                    "linkedin_connection_scope_mismatch",
                )
                publish.assert_not_called()

    def test_unapproved_scopes_require_reauthorization_without_provider_call(self):
        self.token_data["granted_scopes"] = ["openid", "profile", "w_member_social"]
        patches = self._base_patches()
        with patches[0], patches[1], patches[2], \
             patch.object(worker.capabilities, "mark_reauthorization_required", return_value=True) as reauthorize, \
             patch.object(worker, "_provider_publish") as publish:
            result = worker.process_one(
                self.connection_factory, token_encryption_key=self.key,
                linkedin_api_version="202612",
            )
        self.assertEqual(result["status"], "reauthorization_required")
        reauthorize.assert_called_once_with(unittest.mock.ANY, self.queue_id, self.lease)
        publish.assert_not_called()

    def test_expired_token_requires_reauthorization_without_provider_call(self):
        self.token_data["token_expires_at"] = datetime.now(timezone.utc) - timedelta(seconds=1)
        patches = self._base_patches()
        with patches[0], patches[1], patches[2], \
             patch.object(worker.capabilities, "mark_reauthorization_required", return_value=True) as reauthorize, \
             patch.object(worker, "_provider_publish") as publish:
            result = worker.process_one(
                self.connection_factory, token_encryption_key=self.key,
                linkedin_api_version="202612",
            )
        self.assertEqual(result["status"], "reauthorization_required")
        reauthorize.assert_called_once_with(unittest.mock.ANY, self.queue_id, self.lease)
        publish.assert_not_called()

    def test_undecryptable_token_fails_without_provider_call(self):
        self.token_data["access_token_ciphertext"] = b"not-a-fernet-token"
        patches = self._base_patches()
        with patches[0], patches[1], patches[2], \
             patch.object(worker.capabilities, "fail", return_value=True) as fail, \
             patch.object(worker, "_provider_publish") as publish:
            result = worker.process_one(
                self.connection_factory, token_encryption_key=self.key,
                linkedin_api_version="202612",
            )
        self.assertEqual(result["status"], "failed")
        fail.assert_called_once_with(
            unittest.mock.ANY, self.queue_id, self.lease,
            "access_token_decryption_failed",
        )
        publish.assert_not_called()

    def test_missing_token_data_requires_reauthorization_or_terminal_failure(self):
        patches = self._base_patches()
        patches[2] = patch.object(worker.capabilities, "read_token", return_value=None)
        with patches[0], patches[1], patches[2], \
             patch.object(worker.capabilities, "mark_reauthorization_required", return_value=False) as reauthorize, \
             patch.object(worker.capabilities, "fail", return_value=True) as fail, \
             patch.object(worker, "_provider_publish") as publish:
            result = worker.process_one(
                self.connection_factory, token_encryption_key=self.key,
                linkedin_api_version="202612",
            )
        self.assertEqual(result["status"], "reauthorization_required")
        reauthorize.assert_called_once_with(unittest.mock.ANY, self.queue_id, self.lease)
        fail.assert_called_once_with(
            unittest.mock.ANY, self.queue_id, self.lease,
            "linkedin_connection_unavailable",
        )
        publish.assert_not_called()

    def test_invalid_encryption_key_fails_before_claiming_a_publication(self):
        with patch.object(worker.capabilities, "recover_expired_leases") as recover, \
             patch.object(worker.capabilities, "claim_one") as claim:
            with self.assertRaisesRegex(ValueError, "TOKEN_ENCRYPTION_KEY"):
                worker.process_one(
                    self.connection_factory, token_encryption_key="not-a-fernet-key"
                )
        recover.assert_not_called()
        claim.assert_not_called()

    def test_missing_api_version_fails_before_claiming_a_publication(self):
        with patch.dict("os.environ", {}, clear=True), \
             patch.object(worker.capabilities, "recover_expired_leases") as recover, \
             patch.object(worker.capabilities, "claim_one") as claim:
            with self.assertRaisesRegex(ValueError, "LINKEDIN_API_VERSION is required"):
                worker.process_one(
                    self.connection_factory, token_encryption_key=self.key
                )
        recover.assert_not_called()
        claim.assert_not_called()

    def test_invalid_api_version_fails_before_claiming_a_publication(self):
        with patch.object(worker.capabilities, "recover_expired_leases") as recover, \
             patch.object(worker.capabilities, "claim_one") as claim:
            with self.assertRaisesRegex(ValueError, "YYYYMM"):
                worker.process_one(
                    self.connection_factory, token_encryption_key=self.key,
                    linkedin_api_version="latest",
                )
        recover.assert_not_called()
        claim.assert_not_called()

    def test_api_version_with_invalid_calendar_month_fails_before_claiming(self):
        for invalid_version in ("202600", "202613", "20A608", "2026"):
            with self.subTest(version=invalid_version):
                with patch.object(worker.capabilities, "recover_expired_leases") as recover, \
                     patch.object(worker.capabilities, "claim_one") as claim:
                    with self.assertRaisesRegex(ValueError, "YYYYMM"):
                        worker.process_one(
                            self.connection_factory, token_encryption_key=self.key,
                            linkedin_api_version=invalid_version,
                        )
                recover.assert_not_called()
                claim.assert_not_called()

    def test_valid_api_version_with_calendar_month_is_accepted_before_claim(self):
        with patch.object(worker.capabilities, "recover_expired_leases") as recover, \
             patch.object(worker.capabilities, "claim_one", return_value=None) as claim:
            result = worker.process_one(
                self.connection_factory, token_encryption_key=self.key,
                linkedin_api_version="202612",
            )
        self.assertEqual(result["status"], "idle")
        recover.assert_called_once()
        claim.assert_called_once()


    def test_userinfo_preflight_and_dispatch_intent_precede_provider_post(self):
        events = []
        self.userinfo_mock.side_effect = lambda _token: events.append("userinfo") or "member-123"
        self.dispatch_intent_mock.side_effect = (
            lambda *_args: events.append("dispatch_intent") or True
        )
        patches = self._base_patches()
        with patches[0], patches[1], patches[2], patches[5], patch.object(
            worker, "_provider_publish",
            side_effect=lambda *_args: (
                events.append("post") or
                ("urn:li:share:73", "https://www.linkedin.com/feed/update/urn:li:share:73")
            ),
        ):
            result = worker.process_one(
                self.connection_factory, token_encryption_key=self.key,
                linkedin_api_version="202612",
            )
        self.assertEqual(result["status"], "published")
        self.assertEqual(events, ["userinfo", "dispatch_intent", "post"])

    def test_userinfo_failure_retries_before_dispatch_intent_without_post(self):
        self.userinfo_mock.side_effect = worker.RetryableLinkedInError(
            "linkedin_userinfo_network_error", 60
        )
        patches = self._base_patches()
        with patches[0], patches[1], patches[2], patches[3] as mark_uncertain, \
             patches[4] as retry, patch.object(worker, "_provider_publish") as publish:
            result = worker.process_one(
                self.connection_factory, token_encryption_key=self.key,
                linkedin_api_version="202612",
            )
        self.assertEqual(result["status"], "retry_scheduled")
        retry.assert_called_once_with(
            unittest.mock.ANY, self.queue_id, self.lease,
            "linkedin_userinfo_network_error", 60,
        )
        self.dispatch_intent_mock.assert_not_called()
        mark_uncertain.assert_not_called()
        publish.assert_not_called()

    def test_rejected_dispatch_intent_blocks_provider_post(self):
        self.dispatch_intent_mock.return_value = False
        patches = self._base_patches()
        with patches[0], patches[1], patches[2], patch.object(
            worker.capabilities, "mark_reauthorization_required", return_value=True
        ) as reauthorize, patch.object(worker, "_provider_publish") as publish:
            result = worker.process_one(
                self.connection_factory, token_encryption_key=self.key,
                linkedin_api_version="202612",
            )
        self.assertEqual(result["status"], "reauthorization_required")
        reauthorize.assert_called_once_with(unittest.mock.ANY, self.queue_id, self.lease)
        publish.assert_not_called()

if __name__ == "__main__":
    unittest.main()
