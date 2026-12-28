"""Narrow Python adapter for the OTP outbox SQL capabilities.

This module deliberately performs no table DML. All state transitions are
executed by the SECURITY DEFINER functions in migration 0032. Payload
encryption/decryption remains in otp_email_outbox because enqueue is part of
the API's challenge-creation transaction.
"""
import otp_email_outbox as payloads


OutboxConfigurationError = payloads.OutboxConfigurationError
OutboxPayloadError = payloads.OutboxPayloadError
decrypt_payload = payloads.decrypt_payload
validate_key_configuration = payloads.validate_key_configuration

_MAX_ATTEMPTS = 8


def _one(cursor, query, params=()):
    cursor.execute(query, params)
    return cursor.fetchone()


def expire_due(conn):
    """Return separate counts from the database's atomic expiry capability."""
    with conn.cursor() as cur:
        row = _one(cur, "SELECT uncertain, failed FROM public.kappa_otp_outbox_expire_due()")
    if row is None:
        raise RuntimeError("OTP expiry capability returned no result")
    return {"uncertain": int(row[0] or 0), "failed": int(row[1] or 0)}


def claim_batch(conn, limit=1):
    """Claim one item only; serial SMTP processing must not outlive queued leases."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit != 1:
        raise ValueError("OTP capability worker claims exactly one item per invocation")
    with conn.cursor() as cur:
        row = _one(cur, """
            SELECT challenge_id, payload_ciphertext, lease_token, attempts
              FROM public.kappa_otp_outbox_claim_one()
        """)
    if row is None:
        return []
    return [{
        "challenge_id": str(row[0]),
        "ciphertext": row[1],
        "lease_token": str(row[2]),
        "attempts": int(row[3]),
    }]


def _validate_lease(challenge_id, lease_token, attempts):
    if not challenge_id or not lease_token:
        raise ValueError("OTP lease identity is required")
    if isinstance(attempts, bool) or not isinstance(attempts, int) or not 1 <= attempts <= _MAX_ATTEMPTS:
        raise ValueError("OTP attempt count is invalid")


def mark_dispatching(conn, challenge_id, lease_token, attempts):
    _validate_lease(challenge_id, lease_token, attempts)
    with conn.cursor() as cur:
        row = _one(cur, """
            SELECT public.kappa_otp_outbox_mark_dispatching(%s, %s, %s)
        """, (challenge_id, lease_token, attempts))
    return bool(row and row[0])


def mark_sent(conn, challenge_id, lease_token, attempts, provider_reference):
    _validate_lease(challenge_id, lease_token, attempts)
    if not isinstance(provider_reference, str) or not provider_reference.strip() or len(provider_reference) > 160:
        raise ValueError("Invalid provider reference")
    with conn.cursor() as cur:
        row = _one(cur, """
            SELECT public.kappa_otp_outbox_mark_sent(%s, %s, %s, %s)
        """, (challenge_id, lease_token, attempts, provider_reference.strip()))
    return bool(row and row[0])


def mark_failure(conn, challenge_id, lease_token, attempts, terminal, error_code):
    _validate_lease(challenge_id, lease_token, attempts)
    if not isinstance(terminal, bool):
        raise ValueError("OTP terminal flag must be boolean")
    allowed_codes = {"configuration", "provider_transient", "payload_invalid", "expired"}
    safe_error = error_code if error_code in allowed_codes else "provider_transient"
    with conn.cursor() as cur:
        row = _one(cur, """
            SELECT public.kappa_otp_outbox_mark_failure(%s, %s, %s, %s, %s)
        """, (challenge_id, lease_token, attempts, terminal, safe_error))
    return bool(row and row[0])


def mark_uncertain(conn, challenge_id, lease_token, attempts):
    _validate_lease(challenge_id, lease_token, attempts)
    with conn.cursor() as cur:
        row = _one(cur, """
            SELECT public.kappa_otp_outbox_mark_uncertain(%s, %s, %s)
        """, (challenge_id, lease_token, attempts))
    return bool(row and row[0])
