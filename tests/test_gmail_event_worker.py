"""Unit tests for the Gmail event worker's bounded, consent-gated pipeline."""
import unittest

from cryptography.fernet import Fernet
from contextlib import contextmanager
from unittest.mock import Mock, patch

import gmail_event_worker as worker

VALID_FERNET_KEY = Fernet.generate_key().decode('ascii')


@contextmanager
def fake_connection():
    yield Mock()


class GmailEventWorkerTests(unittest.TestCase):
    def _delivery(self):
        return {
            "delivery_id": 17,
            "event_id": "event-1",
            "lease_token": "lease-token",
            "attempts": 1,
            "consumer_key": "gmail_integrations",
            "tenant_id": "11111111-1111-4111-8111-111111111111",
            "event_type": "gmail.connection.sync.requested",
            "payload": {
                "schema_version": 1,
                "external_connection_id": "22222222-2222-4222-8222-222222222222",
            },
        }

    def test_process_delivery_stores_aggregate_only_summary(self):
        listing = {"messages": [{"id": "message-1"}]}
        triage_item = {"triage": {"categories": ["entrevista"]}}
        summary = {
            "total": 1,
            "categories": {"entrevista": 1},
            "priorities": {"alta": 1},
            "unclassified_signals": {},
        }
        with (
            patch.object(worker, "_provider_request", side_effect=[listing, {"id": "message-1"}]),
            patch.object(worker, "build_triage_item", return_value=triage_item),
            patch.object(worker, "summarize_triage_items", return_value=summary),
            patch.object(worker.capabilities, "store_summary", return_value=True) as store,
        ):
            result = worker.process_delivery(
                fake_connection, self._delivery(),
                token_encryption_key=VALID_FERNET_KEY,
                google_client_id="client-id",
                google_client_secret="client-secret",
            )

        self.assertEqual(result["status"], "processed")
        self.assertEqual(result["messages_scanned"], 1)
        store.assert_called_once()
        self.assertEqual(store.call_args.args[4], 1)
        self.assertEqual(store.call_args.args[5], summary)
        self.assertNotIn("message-1", str(store.call_args.args[5]))

    def test_process_delivery_stops_when_consent_or_tokens_are_unavailable(self):
        with patch.object(worker, "_provider_request", return_value=None), \
             patch.object(worker.capabilities, "store_summary") as store:
            result = worker.process_delivery(
                fake_connection, self._delivery(),
                token_encryption_key=VALID_FERNET_KEY,
                google_client_id="client-id",
                google_client_secret="client-secret",
            )
        self.assertEqual(result["status"], "authorization_or_consent_unavailable")
        store.assert_not_called()

    def test_rejects_summary_store_that_does_not_accept_current_lease(self):
        listing = {"messages": []}
        summary = {
            "total": 0,
            "categories": {},
            "priorities": {},
            "unclassified_signals": {},
        }
        with (
            patch.object(worker, "_provider_request", return_value=listing),
            patch.object(worker, "summarize_triage_items", return_value=summary),
            patch.object(worker.capabilities, "store_summary", return_value=False),
        ):
            with self.assertRaisesRegex(worker.RetryableGmailError, "summary_store_rejected"):
                worker.process_delivery(
                    fake_connection, self._delivery(),
                    token_encryption_key=VALID_FERNET_KEY,
                    google_client_id="client-id",
                    google_client_secret="client-secret",
                )

    def test_run_once_returns_idle_without_claim(self):
        @contextmanager
        def connection_factory():
            yield Mock()

        with (
            patch.object(worker.capabilities, "purge_expired_summaries"),
            patch.object(worker.capabilities, "recover_exhausted"),
            patch.object(worker.capabilities, "claim_one", return_value=None),
        ):
            stats = worker.run_once(
                connection_factory,
                token_encryption_key="key",
                google_client_id="id",
                google_client_secret="secret",
            )
        self.assertEqual(stats, {"claimed": 0, "processed": 0, "retrying": 0, "reauthorization": 0})

    def test_run_once_retries_transient_provider_failure(self):
        delivery = self._delivery()
        @contextmanager
        def connection_factory():
            yield Mock()

        with (
            patch.object(worker.capabilities, "purge_expired_summaries"),
            patch.object(worker.capabilities, "recover_exhausted"),
            patch.object(worker.capabilities, "claim_one", return_value=delivery),
            patch.object(worker, "process_delivery", side_effect=worker.RetryableGmailError("google_rate_limited")),
            patch.object(worker.capabilities, "retry", return_value=True) as retry,
        ):
            stats = worker.run_once(
                connection_factory,
                token_encryption_key="key",
                google_client_id="id",
                google_client_secret="secret",
            )
        self.assertEqual(stats["retrying"], 1)
        retry.assert_called_once_with(
            unittest.mock.ANY, delivery["delivery_id"],
            delivery["lease_token"], delivery["attempts"], "google_rate_limited",
        )

    def test_run_once_acknowledges_only_after_reauthorization_is_marked(self):
        delivery = self._delivery()
        @contextmanager
        def connection_factory():
            yield Mock()

        with (
            patch.object(worker.capabilities, "purge_expired_summaries"),
            patch.object(worker.capabilities, "recover_exhausted"),
            patch.object(worker.capabilities, "claim_one", return_value=delivery),
            patch.object(worker, "process_delivery", side_effect=worker.ReauthorizationRequired("invalid_grant")),
            patch.object(worker.capabilities, "acknowledge", return_value=True) as ack,
        ):
            stats = worker.run_once(
                connection_factory,
                token_encryption_key="key",
                google_client_id="id",
                google_client_secret="secret",
            )
        self.assertEqual(stats["reauthorization"], 1)
        ack.assert_called_once_with(unittest.mock.ANY, delivery["delivery_id"], delivery["lease_token"])


if __name__ == "__main__":
    unittest.main()
