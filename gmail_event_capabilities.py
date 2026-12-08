"""Narrow SQL capability adapter for the dedicated Gmail event worker.

No direct table DML is exposed here. Every state transition is a fixed,
consumer-scoped database function.
"""
from __future__ import annotations

import json


def recover_exhausted(conn):
    return conn.execute(
        "SELECT public.kappa_recover_exhausted_event_leases_gmail_integrations()"
    ).fetchone()[0]


def purge_expired_summaries(conn):
    """Delete aggregate summaries whose approved 90-day retention has elapsed."""
    return int(conn.execute(
        "SELECT public.kappa_purge_expired_gmail_sync_summaries()"
    ).fetchone()[0])


def claim_one(conn):
    row = conn.execute(
        """SELECT delivery_id,event_id,lease_token,attempts,consumer_key,
                  tenant_id,event_type,payload
             FROM public.kappa_claim_event_delivery_gmail_integrations(1)"""
    ).fetchone()
    if row is None:
        return None
    return {
        "delivery_id": row[0],
        "event_id": row[1],
        "lease_token": row[2],
        "attempts": row[3],
        "consumer_key": row[4],
        "tenant_id": row[5],
        "event_type": row[6],
        "payload": row[7],
    }


def acknowledge(conn, delivery_id, lease_token):
    return bool(conn.execute(
        "SELECT public.kappa_ack_event_delivery_gmail_integrations(%s,%s)",
        (delivery_id, lease_token),
    ).fetchone()[0])


def retry(conn, delivery_id, lease_token, attempts, error_code):
    if not isinstance(error_code, str) or not error_code or len(error_code) > 80:
        raise ValueError("Invalid Gmail worker error code")
    return bool(conn.execute(
        "SELECT public.kappa_retry_event_delivery_gmail_integrations(%s,%s,%s,%s)",
        (delivery_id, lease_token, attempts, error_code),
    ).fetchone()[0])


def read_tokens(conn, delivery_id, lease_token, external_connection_id):
    row = conn.execute(
        """SELECT external_connection_id,tenant_id,external_account_id,account_label,
                  granted_scopes,token_expires_at,access_token_ciphertext,
                  refresh_token_ciphertext
             FROM public.kappa_read_google_gmail_tokens_for_delivery(%s,%s,%s)""",
        (delivery_id, lease_token, external_connection_id),
    ).fetchone()
    if row is None:
        return None
    return {
        "external_connection_id": row[0],
        "tenant_id": row[1],
        "external_account_id": row[2],
        "account_label": row[3],
        "granted_scopes": row[4],
        "token_expires_at": row[5],
        "access_token_ciphertext": row[6],
        "refresh_token_ciphertext": row[7],
    }


def acquire_refresh_lease(conn, delivery_id, delivery_lease_token,
                          external_connection_id, refresh_lease_token):
    row = conn.execute(
        """SELECT external_connection_id,expected_token_expires_at,
                  refresh_token_ciphertext,refresh_lease_expires_at
             FROM public.kappa_acquire_google_gmail_refresh_lease(%s,%s,%s,%s)""",
        (delivery_id, delivery_lease_token, external_connection_id, refresh_lease_token),
    ).fetchone()
    if row is None:
        return None
    return {
        "external_connection_id": row[0],
        "expected_token_expires_at": row[1],
        "refresh_token_ciphertext": row[2],
        "refresh_lease_expires_at": row[3],
    }


def complete_refresh(conn, delivery_id, delivery_lease_token,
                     external_connection_id, refresh_lease_token,
                     expected_token_expires_at, access_token_ciphertext,
                     refresh_token_ciphertext, new_token_expires_at):
    return bool(conn.execute(
        """SELECT public.kappa_complete_google_gmail_refresh(
            %s,%s,%s,%s,%s,%s,%s,%s
        )""",
        (
            delivery_id, delivery_lease_token, external_connection_id,
            refresh_lease_token, expected_token_expires_at,
            access_token_ciphertext, refresh_token_ciphertext,
            new_token_expires_at,
        ),
    ).fetchone()[0])


def mark_reauthorization_required(conn, delivery_id, delivery_lease_token,
                                  external_connection_id, refresh_lease_token,
                                  expected_token_expires_at, provider_error):
    return bool(conn.execute(
        """SELECT public.kappa_mark_google_gmail_reauthorization_required(
            %s,%s,%s,%s,%s,%s
        )""",
        (
            delivery_id, delivery_lease_token, external_connection_id,
            refresh_lease_token, expected_token_expires_at, provider_error,
        ),
    ).fetchone()[0])


def store_summary(conn, delivery_id, lease_token, external_connection_id,
                  messages_scanned, summary):
    return bool(conn.execute(
        """SELECT public.kappa_store_gmail_sync_summary_for_delivery(
            %s,%s,%s,%s,%s::jsonb
        )""",
        (delivery_id, lease_token, external_connection_id, messages_scanned, json.dumps(summary, separators=(",", ":"))),
    ).fetchone()[0])
