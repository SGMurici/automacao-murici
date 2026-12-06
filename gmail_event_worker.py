"""One-shot Gmail integration worker.

The worker consumes only the fixed Gmail event capability, rechecks current
consent before every provider request, and persists aggregate counts only.
"""
from __future__ import annotations

import logging
import urllib.error
import uuid
from datetime import datetime, timedelta, timezone

from cryptography.fernet import Fernet, InvalidToken

import gmail_event_capabilities as capabilities
from gmail_event_contract import validate_gmail_sync_event
from gmail_google_client import (
    GmailAPIError,
    GmailReadOnlyClient,
    GoogleOAuthError,
    refresh_access_token,
)
from gmail_workflow import build_triage_item, summarize_triage_items


logger = logging.getLogger("kappa.gmail.worker")
MAX_MESSAGES_PER_SYNC = 20
GMAIL_QUERY = "newer_than:30d"


class RetryableGmailError(RuntimeError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


class ReauthorizationRequired(RuntimeError):
    pass


def _fernet(key):
    if not isinstance(key, str) or not key:
        raise ValueError("TOKEN_ENCRYPTION_KEY is required")
    try:
        return Fernet(key.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError("TOKEN_ENCRYPTION_KEY is invalid") from exc


def _decrypt_token(ciphertext, fernet):
    if not isinstance(ciphertext, (bytes, bytearray)):
        raise ValueError("Encrypted Gmail token is missing")
    try:
        return fernet.decrypt(bytes(ciphertext)).decode("utf-8")
    except (InvalidToken, UnicodeDecodeError) as exc:
        raise RetryableGmailError("token_decryption_failed") from exc


def _load_access_token(connection_factory, delivery, connection_id,
                       fernet, google_client_id, google_client_secret):
    with connection_factory() as conn:
        tokens = capabilities.read_tokens(
            conn, delivery["delivery_id"], delivery["lease_token"], connection_id
        )
        conn.commit()
    if tokens is None:
        return None

    access_token = _decrypt_token(tokens["access_token_ciphertext"], fernet)
    expires_at = tokens["token_expires_at"]
    if expires_at and expires_at > datetime.now(timezone.utc) + timedelta(minutes=5):
        return access_token

    refresh_lease_token = uuid.uuid4()
    with connection_factory() as conn:
        refresh_lease = capabilities.acquire_refresh_lease(
            conn, delivery["delivery_id"], delivery["lease_token"],
            connection_id, refresh_lease_token,
        )
        conn.commit()

    if refresh_lease is None:
        # Another event for the same connection may own the refresh lease.
        with connection_factory() as conn:
            latest = capabilities.read_tokens(
                conn, delivery["delivery_id"], delivery["lease_token"], connection_id
            )
            conn.commit()
        if latest and latest["token_expires_at"] > datetime.now(timezone.utc) + timedelta(minutes=5):
            return _decrypt_token(latest["access_token_ciphertext"], fernet)
        raise RetryableGmailError("refresh_lease_unavailable")

    refresh_token = _decrypt_token(refresh_lease["refresh_token_ciphertext"], fernet)
    try:
        refreshed = refresh_access_token(
            refresh_token, google_client_id, google_client_secret
        )
    except GoogleOAuthError as exc:
        if exc.error == "invalid_grant":
            with connection_factory() as conn:
                marked = capabilities.mark_reauthorization_required(
                    conn, delivery["delivery_id"], delivery["lease_token"],
                    connection_id, refresh_lease_token,
                    refresh_lease["expected_token_expires_at"], "invalid_grant",
                )
                conn.commit()
            if marked:
                raise ReauthorizationRequired("invalid_grant") from exc
            raise RetryableGmailError("refresh_lease_lost") from exc
        raise RetryableGmailError("google_refresh_provider_error") from exc
    except (urllib.error.URLError, TimeoutError):
        raise RetryableGmailError("google_refresh_network_error")

    new_access_cipher = fernet.encrypt(refreshed["access_token"].encode("utf-8"))
    new_refresh_cipher = (
        fernet.encrypt(refreshed["refresh_token"].encode("utf-8"))
        if refreshed["refresh_token"] else None
    )
    new_expiry = datetime.now(timezone.utc) + timedelta(seconds=refreshed["expires_in"])
    with connection_factory() as conn:
        completed = capabilities.complete_refresh(
            conn, delivery["delivery_id"], delivery["lease_token"],
            connection_id, refresh_lease_token,
            refresh_lease["expected_token_expires_at"],
            new_access_cipher, new_refresh_cipher, new_expiry,
        )
        conn.commit()
    if not completed:
        raise RetryableGmailError("refresh_completion_rejected")
    return refreshed["access_token"]


def _provider_request(connection_factory, delivery, connection_id,
                      fernet, google_client_id, google_client_secret, operation):
    access_token = _load_access_token(
        connection_factory, delivery, connection_id, fernet,
        google_client_id, google_client_secret,
    )
    if access_token is None:
        return None
    client = GmailReadOnlyClient(access_token)
    try:
        return operation(client)
    except GmailAPIError as exc:
        if exc.status_code == 429:
            raise RetryableGmailError("google_rate_limited") from exc
        if exc.status_code >= 500:
            raise RetryableGmailError("google_provider_unavailable") from exc
        if exc.status_code in (401, 403):
            raise RetryableGmailError("google_authorization_rejected") from exc
        raise RetryableGmailError("google_request_rejected") from exc
    except (urllib.error.URLError, TimeoutError) as exc:
        raise RetryableGmailError("google_network_error") from exc


def process_delivery(connection_factory, delivery, *, token_encryption_key,
                     google_client_id, google_client_secret):
    connection_id = validate_gmail_sync_event(
        consumer_key=delivery["consumer_key"],
        event_type=delivery["event_type"],
        tenant_id=str(delivery["tenant_id"]),
        payload=delivery["payload"],
    )
    fernet = _fernet(token_encryption_key)

    listing = _provider_request(
        connection_factory, delivery, connection_id, fernet,
        google_client_id, google_client_secret,
        lambda client: client.list_messages(
            max_results=MAX_MESSAGES_PER_SYNC, query=GMAIL_QUERY
        ),
    )
    if listing is None:
        return {"status": "authorization_or_consent_unavailable"}

    items = []
    for reference in listing["messages"]:
        message = _provider_request(
            connection_factory, delivery, connection_id, fernet,
            google_client_id, google_client_secret,
            lambda client, message_id=reference["id"]: client.get_message(message_id),
        )
        if message is None:
            return {"status": "authorization_or_consent_unavailable"}
        items.append(build_triage_item(message, account="customer", career_mode=True))

    summary = summarize_triage_items(items)
    if summary["total"] != len(items):
        raise RetryableGmailError("summary_count_mismatch")

    with connection_factory() as conn:
        stored = capabilities.store_summary(
            conn, delivery["delivery_id"], delivery["lease_token"],
            connection_id, len(items), summary,
        )
        conn.commit()
    if not stored:
        raise RetryableGmailError("summary_store_rejected")

    return {
        "status": "processed",
        "messages_scanned": len(items),
        "categories": summary["categories"],
        "priorities": summary["priorities"],
    }


def run_once(connection_factory, *, token_encryption_key,
             google_client_id, google_client_secret):
    stats = {"claimed": 0, "processed": 0, "retrying": 0, "reauthorization": 0}
    with connection_factory() as conn:
        # Retention is enforced by the database capability. Running it before
        # queue work keeps expiry independent of whether a new message arrives.
        capabilities.purge_expired_summaries(conn)
        capabilities.recover_exhausted(conn)
        delivery = capabilities.claim_one(conn)
        conn.commit()
    if delivery is None:
        return stats

    stats["claimed"] = 1
    try:
        result = process_delivery(
            connection_factory, delivery,
            token_encryption_key=token_encryption_key,
            google_client_id=google_client_id,
            google_client_secret=google_client_secret,
        )
    except ReauthorizationRequired:
        with connection_factory() as conn:
            capabilities.acknowledge(
                conn, delivery["delivery_id"], delivery["lease_token"]
            )
            conn.commit()
        stats["reauthorization"] += 1
        return stats
    except RetryableGmailError as exc:
        with connection_factory() as conn:
            retried = capabilities.retry(
                conn, delivery["delivery_id"], delivery["lease_token"],
                delivery["attempts"], exc.code,
            )
            conn.commit()
        if retried:
            stats["retrying"] += 1
        return stats
    except Exception:
        logger.exception("Gmail worker processing failed; no message content is logged")
        with connection_factory() as conn:
            retried = capabilities.retry(
                conn, delivery["delivery_id"], delivery["lease_token"],
                delivery["attempts"], "worker_internal_error",
            )
            conn.commit()
        if retried:
            stats["retrying"] += 1
        return stats

    # Consent revocation may have invalidated the lease during a provider call.
    # In that case the DB ack returns false and no further action is attempted.
    with connection_factory() as conn:
        acknowledged = capabilities.acknowledge(
            conn, delivery["delivery_id"], delivery["lease_token"]
        )
        conn.commit()
    if acknowledged and result["status"] == "processed":
        stats["processed"] += 1
    return stats
