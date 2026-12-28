"""One-shot OTP email outbox worker. No scheduler is installed by this module."""
import argparse
import json
import os
import sys

import psycopg

import email_delivery
import otp_email_outbox_capabilities as otp_email_outbox


EXPECTED_OTP_RUNTIME_ROLE = "kappa_otp_worker_runtime_login"
EXPECTED_OTP_RUNTIME_MEMBERSHIP = (
    "kappa_otp_outbox_worker_executor|inherit=t|set=f|admin=f"
)


def connect_worker(database_url, *, require_tls=True):
    """Connect only as the dedicated, non-admin OTP runtime principal.

    TLS is required before the PostgreSQL authentication handshake. The
    explicit opt-out is reserved for disposable localhost integration tests.
    """
    connect_options = {"connect_timeout": 10}
    if require_tls:
        connect_options["sslmode"] = "require"
    conn = psycopg.connect(database_url, **connect_options)
    try:
        if require_tls and not getattr(getattr(conn, "info", None), "ssl_in_use", False):
            raise RuntimeError("OTP worker database connection did not negotiate TLS")
        with conn.cursor() as cur:
            cur.execute("""
                SELECT session_user,
                       current_user,
                       r.rolcanlogin,
                       r.rolsuper,
                       r.rolcreatedb,
                       r.rolcreaterole,
                       r.rolreplication,
                       r.rolbypassrls,
                       r.rolinherit,
                       COALESCE((
                           SELECT pg_catalog.array_agg(
                               pg_catalog.format(
                                   '%s|inherit=%s|set=%s|admin=%s',
                                   granted.rolname,
                                   membership.inherit_option,
                                   membership.set_option,
                                   membership.admin_option
                               )
                               ORDER BY granted.rolname
                           )
                             FROM pg_catalog.pg_auth_members AS membership
                             JOIN pg_catalog.pg_roles AS granted
                               ON granted.oid = membership.roleid
                            WHERE membership.member = r.oid
                       ), ARRAY[]::text[]) AS memberships,
                       COALESCE((
                           SELECT NOT executor.rolcanlogin
                              AND NOT executor.rolsuper
                              AND NOT executor.rolcreatedb
                              AND NOT executor.rolcreaterole
                              AND NOT executor.rolreplication
                              AND NOT executor.rolbypassrls
                              AND NOT executor.rolinherit
                              AND NOT EXISTS (
                                  SELECT 1
                                    FROM pg_catalog.pg_auth_members AS nested
                                   WHERE nested.member = executor.oid
                              )
                             FROM pg_catalog.pg_roles AS executor
                            WHERE executor.rolname = 'kappa_otp_outbox_worker_executor'
                       ), FALSE) AS executor_role_is_restricted
                  FROM pg_catalog.pg_roles AS r
                 WHERE r.rolname = session_user
            """)
            row = cur.fetchone()
        if row is None:
            raise RuntimeError("OTP worker database principal is missing")
        (
            session_user, current_user, can_login, is_superuser, can_createdb,
            can_createrole, can_replication, bypass_rls, inherits,
            memberships, executor_role_is_restricted,
        ) = row
        if (
            session_user != EXPECTED_OTP_RUNTIME_ROLE
            or current_user != EXPECTED_OTP_RUNTIME_ROLE
            or not can_login
            or is_superuser
            or can_createdb
            or can_createrole
            or can_replication
            or bypass_rls
            or not inherits
            or sorted(memberships or []) != [EXPECTED_OTP_RUNTIME_MEMBERSHIP]
            or not executor_role_is_restricted
        ):
            raise RuntimeError("OTP worker database principal failed least-privilege validation")
        return conn
    except Exception:
        conn.close()
        raise

def run_once(connection_factory, batch_size=1):
    if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size != 1:
        raise ValueError("OTP worker processes exactly one claimed item per invocation")

    outbox = otp_email_outbox
    stats = {"claimed": 0, "sent": 0, "retrying": 0, "failed": 0, "uncertain": 0}
    with connection_factory() as conn:
        expired = outbox.expire_due(conn)
        if isinstance(expired, dict):
            stats["uncertain"] += int(expired.get("uncertain", 0) or 0)
            stats["failed"] += int(expired.get("failed", 0) or 0)
        jobs = outbox.claim_batch(conn, 1)
        conn.commit()
    stats["claimed"] = len(jobs)

    for job in jobs:
        # Decryption/configuration failures happen before SMTP dispatch and are safe to retry.
        try:
            payload = outbox.decrypt_payload(job["ciphertext"])
            if payload["challenge_id"] != job["challenge_id"]:
                raise outbox.OutboxPayloadError("OTP challenge mismatch")
        except outbox.OutboxPayloadError:
            with connection_factory() as conn:
                finalized = outbox.mark_failure(
                    conn, job["challenge_id"], job["lease_token"],
                    job["attempts"], True, "payload_invalid",
                )
                conn.commit()
            if finalized:
                stats["failed"] += 1
            continue
        except outbox.OutboxConfigurationError:
            with connection_factory() as conn:
                finalized = outbox.mark_failure(
                    conn, job["challenge_id"], job["lease_token"],
                    job["attempts"], False, "configuration",
                )
                conn.commit()
            if finalized:
                stats["retrying"] += 1
            continue

        # Commit dispatching before touching SMTP. The database capability
        # revalidates challenge state and lease/attempt ownership atomically.
        with connection_factory() as conn:
            dispatching = outbox.mark_dispatching(
                conn, job["challenge_id"], job["lease_token"], job["attempts"]
            )
            conn.commit()
        if not dispatching:
            # No SMTP call occurred; this is not an uncertain delivery.
            continue

        try:
            delivery = email_delivery.send_otp_email(
                payload["recipient"], payload["code"], payload["purpose"],
                expires_minutes=payload["expires_minutes"],
            )
        except email_delivery.EmailDeliveryUncertain:
            with connection_factory() as conn:
                finalized = outbox.mark_uncertain(
                    conn, job["challenge_id"], job["lease_token"], job["attempts"]
                )
                conn.commit()
            if finalized:
                stats["uncertain"] += 1
            continue
        except email_delivery.EmailDeliveryError:
            # This exception is reserved for failures before SMTP DATA or an
            # explicit recipient refusal, where automatic retry cannot duplicate.
            with connection_factory() as conn:
                finalized = outbox.mark_failure(
                    conn, job["challenge_id"], job["lease_token"],
                    job["attempts"], False, "provider_transient",
                )
                conn.commit()
            if finalized:
                stats["retrying"] += 1
            continue
        except Exception:
            # Unknown send-phase failures are conservative: do not risk a duplicate.
            with connection_factory() as conn:
                finalized = outbox.mark_uncertain(
                    conn, job["challenge_id"], job["lease_token"], job["attempts"]
                )
                conn.commit()
            if finalized:
                stats["uncertain"] += 1
            continue

        # If SMTP returned success but DB finalization fails, let the lease expire.
        # expire_due will mark it uncertain; this code must never schedule a retry.
        with connection_factory() as conn:
            finalized = outbox.mark_sent(
                conn, job["challenge_id"], job["lease_token"],
                job["attempts"], delivery["message_id"],
            )
            conn.commit()
        if finalized:
            stats["sent"] += 1
        else:
            stats["uncertain"] += 1
    return stats


def main(argv=None):
    parser = argparse.ArgumentParser(description="Worker transacional de e-mail OTP.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check",
        action="store_true",
        help="valida banco, identidade, chave de payload e SMTP sem reivindicar ou enviar e-mails",
    )
    mode.add_argument(
        "--once",
        action="store_true",
        help="processa no máximo um e-mail OTP (modo padrão)",
    )
    args = parser.parse_args(argv)

    database_url = os.environ.get("OTP_WORKER_DATABASE_URL")
    if not database_url:
        print("OTP_WORKER_DATABASE_URL não configurado.", file=sys.stderr)
        return 2
    try:
        if args.check:
            # All checks are read-only: no lease is claimed and SMTP is not contacted.
            otp_email_outbox.validate_key_configuration()
            email_delivery.validate_email_config()
            conn = connect_worker(database_url)
            conn.close()
            print(json.dumps({"status": "ready"}, ensure_ascii=False))
            return 0

        result = run_once(lambda: connect_worker(database_url))
    except Exception:
        print("Falha ao executar worker de e-mail OTP.", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0 if not result["failed"] and not result["uncertain"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
