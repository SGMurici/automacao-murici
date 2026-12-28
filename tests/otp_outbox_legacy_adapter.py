"""Test-only bridge for legacy isolated-schema integration fixtures.

The production worker defaults to SQL capabilities. Existing route integration
fixtures create private schemas and intentionally do not install migration 0032,
whose functions are hard-bound to public.*. These tests inject this bridge so
they continue testing the legacy isolated-schema end-to-end flow explicitly.
"""
import sys
from unittest.mock import patch

import otp_email_outbox as legacy
import otp_email_outbox_worker


OutboxConfigurationError = legacy.OutboxConfigurationError
OutboxPayloadError = legacy.OutboxPayloadError
decrypt_payload = legacy.decrypt_payload


def expire_due(conn):
    return legacy.expire_due(conn)


def claim_batch(conn, limit=1):
    return legacy.claim_batch(conn, limit)


def mark_dispatching(conn, challenge_id, lease_token, attempts):
    return legacy.mark_dispatching(conn, challenge_id, lease_token)


def mark_sent(conn, challenge_id, lease_token, attempts, provider_reference):
    return legacy.mark_sent(conn, challenge_id, lease_token, provider_reference)


def mark_failure(conn, challenge_id, lease_token, attempts, terminal, error_code):
    return legacy.mark_failure(conn, challenge_id, lease_token, attempts, terminal, error_code)


def mark_uncertain(conn, challenge_id, lease_token, attempts):
    return legacy.mark_uncertain(conn, challenge_id, lease_token)


def run_worker(connection_factory, batch_size=1):
    """Run the worker with this legacy adapter only inside isolated test fixtures."""
    with patch.object(otp_email_outbox_worker, "otp_email_outbox", sys.modules[__name__]):
        return otp_email_outbox_worker.run_once(connection_factory, batch_size)
