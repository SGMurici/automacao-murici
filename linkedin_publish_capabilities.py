"""Narrow SQL capability adapter for tenant-scoped LinkedIn publication worker."""
from __future__ import annotations


def recover_expired_leases(conn):
    return int(conn.execute(
        "SELECT public.kappa_recover_expired_linkedin_publication_leases()"
    ).fetchone()[0])


def claim_one(conn, lease_token, lease_seconds=120):
    row = conn.execute(
        """SELECT queue_id,tenant_id,requested_by_user_id,external_connection_id,
                  title,content,attempts,lease_token,scheduled_for
             FROM public.kappa_claim_linkedin_publication_for_worker(%s,%s)""",
        (lease_token, lease_seconds),
    ).fetchone()
    if row is None:
        return None
    return {
        "queue_id": row[0],
        "tenant_id": row[1],
        "requested_by_user_id": row[2],
        "external_connection_id": row[3],
        "title": row[4],
        "content": row[5],
        "attempts": row[6],
        "lease_token": row[7],
        "scheduled_for": row[8],
    }


def read_token(conn, queue_id, lease_token):
    row = conn.execute(
        """SELECT external_connection_id,tenant_id,requested_by_user_id,
                  external_account_id,granted_scopes,access_token_ciphertext,
                  token_expires_at
             FROM public.kappa_read_linkedin_token_for_publication(%s,%s)""",
        (queue_id, lease_token),
    ).fetchone()
    if row is None:
        return None
    return {
        "external_connection_id": row[0],
        "tenant_id": row[1],
        "requested_by_user_id": row[2],
        "external_account_id": row[3],
        "granted_scopes": row[4],
        "access_token_ciphertext": row[5],
        "token_expires_at": row[6],
    }


def mark_dispatch_intent(conn, queue_id, lease_token):
    return bool(conn.execute(
        "SELECT public.kappa_mark_linkedin_publication_dispatch_intent(%s,%s)",
        (queue_id, lease_token),
    ).fetchone()[0])


def finalize_success(conn, queue_id, lease_token, post_id, post_url):
    return bool(conn.execute(
        "SELECT public.kappa_finalize_linkedin_publication_success(%s,%s,%s,%s)",
        (queue_id, lease_token, post_id, post_url),
    ).fetchone()[0])


def mark_uncertain(conn, queue_id, lease_token, error_code):
    return bool(conn.execute(
        "SELECT public.kappa_mark_linkedin_publication_uncertain(%s,%s,%s)",
        (queue_id, lease_token, error_code),
    ).fetchone()[0])


def retry(conn, queue_id, lease_token, error_code, delay_seconds):
    return bool(conn.execute(
        "SELECT public.kappa_retry_linkedin_publication(%s,%s,%s,%s)",
        (queue_id, lease_token, error_code, delay_seconds),
    ).fetchone()[0])


def fail(conn, queue_id, lease_token, error_code):
    return bool(conn.execute(
        "SELECT public.kappa_fail_linkedin_publication(%s,%s,%s)",
        (queue_id, lease_token, error_code),
    ).fetchone()[0])


def mark_reauthorization_required(conn, queue_id, lease_token):
    return bool(conn.execute(
        "SELECT public.kappa_mark_linkedin_reauthorization_required_for_publication(%s,%s)",
        (queue_id, lease_token),
    ).fetchone()[0])
