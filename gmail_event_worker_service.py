"""Dedicated long-running Gmail integration worker process.

Must run as a separate Render Background Worker or equivalent process. It
never accepts DATABASE_URL as a fallback and validates its DB principal on
every connection before any event or token capability is called.
"""
from __future__ import annotations

import argparse
import logging
import os
import signal
import threading

import psycopg

import gmail_event_worker


logger = logging.getLogger("kappa.gmail.worker.service")
EXPECTED_RUNTIME_ROLE = "kappa_gmail_integrations_runtime_login"
EXPECTED_EXECUTOR_ROLE = "kappa_event_gmail_integrations_executor"
EXPECTED_MEMBERSHIP = (
    "kappa_event_gmail_integrations_executor|inherit=t|set=f|admin=f"
)


def load_settings(environ=None):
    env = os.environ if environ is None else environ
    database_url = env.get("GMAIL_WORKER_DATABASE_URL")
    if not database_url:
        raise ValueError("GMAIL_WORKER_DATABASE_URL is required; DATABASE_URL is not accepted")
    encryption_key = env.get("TOKEN_ENCRYPTION_KEY")
    client_id = env.get("GOOGLE_CLIENT_ID")
    client_secret = env.get("GOOGLE_CLIENT_SECRET")
    if not encryption_key or not client_id or not client_secret:
        raise ValueError("TOKEN_ENCRYPTION_KEY, GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are required")
    raw_interval = env.get("GMAIL_WORKER_POLL_INTERVAL_SECONDS", "2")
    try:
        poll_interval = int(raw_interval)
    except (TypeError, ValueError) as exc:
        raise ValueError("GMAIL_WORKER_POLL_INTERVAL_SECONDS must be an integer") from exc
    if not 1 <= poll_interval <= 60:
        raise ValueError("GMAIL_WORKER_POLL_INTERVAL_SECONDS must be between 1 and 60")
    return database_url, encryption_key, client_id, client_secret, poll_interval


def connect_worker(database_url, *, require_tls=True):
    """Open a connection only as the exact restricted Gmail runtime login."""
    connect_options = {"connect_timeout": 10}
    if require_tls:
        # Require TLS during the handshake; post-connect inspection alone is too late
        # because PostgreSQL credentials could otherwise cross a plaintext channel.
        connect_options["sslmode"] = "require"
    conn = psycopg.connect(database_url, **connect_options)
    try:
        if require_tls and not getattr(getattr(conn, "info", None), "ssl_in_use", False):
            raise RuntimeError("Gmail worker database connection must use TLS")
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
                                   '%%s|inherit=%%s|set=%%s|admin=%%s',
                                   granted.rolname,
                                   membership.inherit_option,
                                   membership.set_option,
                                   membership.admin_option
                               )
                               ORDER BY granted.rolname
                           )
                             FROM pg_catalog.pg_auth_members AS membership
                             JOIN pg_catalog.pg_roles AS granted
                               ON granted.oid=membership.roleid
                            WHERE membership.member=r.oid
                       ), ARRAY[]::text[]) AS memberships,
                       NOT EXISTS (
                           SELECT 1
                             FROM pg_catalog.pg_auth_members AS runtime_member
                             JOIN pg_catalog.pg_roles AS member_role
                               ON member_role.oid=runtime_member.member
                            WHERE runtime_member.roleid=r.oid
                              AND NOT (
                                  member_role.rolname='neondb_owner'
                                  AND runtime_member.admin_option
                                  AND NOT runtime_member.inherit_option
                                  AND NOT runtime_member.set_option
                              )
                       ) AS runtime_role_has_no_members,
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
                                   WHERE nested.member=executor.oid
                              )
                             FROM pg_catalog.pg_roles AS executor
                            WHERE executor.rolname=%s
                       ),FALSE) AS executor_role_is_restricted
                  FROM pg_catalog.pg_roles AS r
                 WHERE r.rolname=session_user
            """, (EXPECTED_EXECUTOR_ROLE,))
            row = cur.fetchone()
        if row is None:
            raise RuntimeError("Gmail worker database principal is missing")
        (
            session_user, current_user, can_login, is_superuser, can_createdb,
            can_createrole, can_replication, bypass_rls, inherits,
            memberships, runtime_role_has_no_members, executor_safe,
        ) = row
        if (
            session_user != EXPECTED_RUNTIME_ROLE
            or current_user != EXPECTED_RUNTIME_ROLE
            or not can_login
            or is_superuser
            or can_createdb
            or can_createrole
            or can_replication
            or bypass_rls
            or not inherits
            or sorted(memberships or []) != [EXPECTED_MEMBERSHIP]
            or not runtime_role_has_no_members
            or not executor_safe
        ):
            raise RuntimeError("Gmail worker database principal failed least-privilege validation")
        return conn
    except Exception:
        conn.close()
        raise


def run_forever(connection_factory, stop_event, *, token_encryption_key,
                google_client_id, google_client_secret, poll_interval_seconds=2):
    while not stop_event.is_set():
        try:
            stats = gmail_event_worker.run_once(
                connection_factory,
                token_encryption_key=token_encryption_key,
                google_client_id=google_client_id,
                google_client_secret=google_client_secret,
            )
        except Exception:
            logger.exception("Gmail worker iteration failed; no message content is logged")
            stop_event.wait(min(max(poll_interval_seconds * 5, poll_interval_seconds), 30))
            continue
        if not stats.get("claimed", 0):
            stop_event.wait(poll_interval_seconds)


def run_batch(connection_factory, *, token_encryption_key, google_client_id,
              google_client_secret, max_events=10):
    if not isinstance(max_events, int) or not 1 <= max_events <= 100:
        raise ValueError("max_events must be between 1 and 100")
    totals = {"claimed": 0, "processed": 0, "retrying": 0, "reauthorization": 0}
    for _ in range(max_events):
        stats = gmail_event_worker.run_once(
            connection_factory,
            token_encryption_key=token_encryption_key,
            google_client_id=google_client_id,
            google_client_secret=google_client_secret,
        )
        for key in totals:
            totals[key] += int(stats.get(key, 0))
        if not stats.get("claimed", 0):
            break
    return totals


def main(argv=None):
    parser = argparse.ArgumentParser(description="Dedicated Gmail integration worker")
    parser.add_argument(
        "--once", action="store_true",
        help="process a bounded batch and exit (for Render Cron Jobs)",
    )
    parser.add_argument(
        "--max-events", type=int, default=10,
        help="maximum events processed by --once (1–100; default: 10)",
    )
    args = parser.parse_args(argv)
    if not 1 <= args.max_events <= 100:
        parser.error("--max-events must be between 1 and 100")

    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    try:
        (
            database_url, encryption_key, client_id, client_secret, poll_interval
        ) = load_settings()
    except ValueError as exc:
        logger.error("%s", exc)
        return 2

    connection_factory = lambda: connect_worker(database_url)
    if args.once:
        try:
            stats = run_batch(
                connection_factory,
                token_encryption_key=encryption_key,
                google_client_id=client_id,
                google_client_secret=client_secret,
                max_events=args.max_events,
            )
        except Exception:
            logger.exception("Gmail one-shot batch failed; no message content is logged")
            return 1
        logger.info(
            "Gmail one-shot batch completed: claimed=%d processed=%d retrying=%d reauthorization=%d",
            stats["claimed"], stats["processed"], stats["retrying"], stats["reauthorization"],
        )
        return 0

    stop_event = threading.Event()

    def request_stop(signum, frame):
        logger.info("Received shutdown signal; stopping Gmail worker after current iteration")
        stop_event.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    run_forever(
        connection_factory, stop_event,
        token_encryption_key=encryption_key,
        google_client_id=client_id,
        google_client_secret=client_secret,
        poll_interval_seconds=poll_interval,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
