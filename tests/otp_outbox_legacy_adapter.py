"""Test-only bridge for legacy isolated-schema integration fixtures.

The production worker defaults to SQL capabilities. Existing route integration
fixtures create private schemas and intentionally do not install migration 0032,
whose functions are hard-bound to public.*. These tests inject this bridge so
they continue testing the legacy isolated-schema end-to-end flow explicitly.
"""
import otp_email_outbox as legacy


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
