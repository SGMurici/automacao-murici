"""Render entrypoint and read-only readiness check for the KAPPA sync consumer.

Deploy as a separate, manually configured Render Background Worker only after
homologation. This module never applies migrations or provisions roles/secrets.
"""
import argparse
import json
import logging
import os
import signal
import threading
import sys

import psycopg

from kappa_sync_api import active_sync_key_version, configured_sync_keyring
from kappa_sync_consumer import run_forever

LOGGER = logging.getLogger("kappa.sync.runtime")
EXPECTED_RUNTIME_ROLE = "kappa_sync_worker_runtime_login"
EXPECTED_EXECUTOR_ROLE = "kappa_sync_worker_executor"
REQUIRED_FUNCTIONS = (
    "public.kappa_claim_android_sync_operation_for_worker()",
    "public.kappa_apply_android_sync_domain_operation_for_worker(uuid,bigint,bytea,text,smallint)",
    "public.kappa_purge_android_sync_retention_for_worker()",
    "public.kappa_read_android_sync_domain_record_for_rekey(smallint)",
    "public.kappa_update_android_sync_domain_record_key_for_worker(uuid,uuid,text,text,bigint,smallint,bytea,text,smallint)",
)
REQUIRED_STATUS_FUNCTION = (
    "public.kappa_get_android_sync_operation_status_for_session(text,uuid,uuid)"
)
REQUIRED_ENQUEUE_FUNCTION = (
    "public.kappa_enqueue_android_sync_operation_for_session(text,uuid,uuid,text,text,text,text,integer,bytea,text,smallint)"
)
REQUIRED_TABLES = (
    "public.kappa_android_sync_operations",
    "public.kappa_android_sync_domain_records",
)


def connect_worker(database_url, *, require_tls=True):
    """Connect as the dedicated non-admin runtime role, never a service owner."""
    options = {"connect_timeout": 10}
    if require_tls:
        options["sslmode"] = "require"
    conn = psycopg.connect(database_url, **options)
    try:
        if require_tls and not getattr(getattr(conn, "info", None), "ssl_in_use", False):
            raise RuntimeError("KAPPA sync worker exige TLS no PostgreSQL.")
        with conn.cursor() as cur:
            cur.execute(
                """SELECT session_user,current_user,r.rolcanlogin,r.rolsuper,
                          r.rolcreatedb,r.rolcreaterole,r.rolreplication,
                          r.rolbypassrls,r.rolinherit,
                          pg_catalog.pg_has_role(session_user,%s,'MEMBER')
                     FROM pg_catalog.pg_roles AS r
                    WHERE r.rolname=session_user""",
                (EXPECTED_EXECUTOR_ROLE,),
            )
            row = cur.fetchone()
        if row is None:
            raise RuntimeError("Principal PostgreSQL do worker não encontrado.")
        (session_user,current_user,can_login,is_super,can_createdb,can_createrole,
         can_replication,bypass_rls,inherits,is_executor_member) = row
        if (
            session_user != EXPECTED_RUNTIME_ROLE
            or current_user != EXPECTED_RUNTIME_ROLE
            or not can_login or is_super or can_createdb or can_createrole
            or can_replication or bypass_rls or not inherits or not is_executor_member
        ):
            raise RuntimeError("Principal do worker não atende ao perfil de menor privilégio.")
        return conn
    except Exception:
        conn.close()
        raise


def readiness_report(connection_factory, *, env=None):
    """Read-only readiness for migrations 0067–0070 and worker-only ACLs."""
    env = env or os.environ
    if env.get("KAPPA_SYNC_CONSUMER_ENABLED", "false").strip().lower() not in {"1","true","yes","on"}:
        raise RuntimeError("KAPPA_SYNC_CONSUMER_ENABLED não está habilitado.")
    keyring = configured_sync_keyring()
    active_version = active_sync_key_version()
    if active_version not in keyring:
        raise RuntimeError("A chave ativa não existe no keyring configurado.")
    with connection_factory() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """SELECT current_user,
                          pg_catalog.pg_has_role(current_user,%s,'MEMBER'),
                          pg_catalog.to_regclass(%s) IS NOT NULL,
                          pg_catalog.to_regclass(%s) IS NOT NULL,
                          pg_catalog.to_regprocedure(%s) IS NOT NULL,
                          pg_catalog.to_regprocedure(%s) IS NOT NULL,
                          pg_catalog.to_regprocedure(%s) IS NOT NULL,
                          pg_catalog.to_regprocedure(%s) IS NOT NULL,
                          pg_catalog.to_regprocedure(%s) IS NOT NULL,
                          pg_catalog.to_regprocedure(%s) IS NOT NULL,
                          pg_catalog.to_regprocedure(%s) IS NOT NULL,
                          pg_catalog.has_function_privilege(current_user,%s,'EXECUTE'),
                          pg_catalog.has_function_privilege(current_user,%s,'EXECUTE'),
                          pg_catalog.has_function_privilege(current_user,%s,'EXECUTE'),
                          pg_catalog.has_function_privilege(current_user,%s,'EXECUTE'),
                          pg_catalog.has_function_privilege(current_user,%s,'EXECUTE')""",
                (
                    EXPECTED_EXECUTOR_ROLE,*REQUIRED_TABLES,
                    *REQUIRED_FUNCTIONS,REQUIRED_STATUS_FUNCTION,REQUIRED_ENQUEUE_FUNCTION,*REQUIRED_FUNCTIONS,
                ),
            )
            row = cur.fetchone()
    (db_user,is_member,operations_table,domain_table,*flags) = row
    expected = [True,True,True,True,True,True,True,True,True,True,True,True]
    if db_user != EXPECTED_RUNTIME_ROLE or not is_member or not operations_table or not domain_table:
        raise RuntimeError("Readiness SQL: principal, membership ou tabelas ausentes.")
    if list(flags) != expected:
        raise RuntimeError("Readiness SQL: migrations 0067–0070 ou ACLs incompletas.")
    return {
        "ready": True,
        "database_role": db_user,
        "worker_capabilities": len(REQUIRED_FUNCTIONS),
        "status_capability_present": True,
        "key_versions": sorted(keyring),
        "active_key_version": active_version,
    }


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="executa somente readiness, sem consumir fila")
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    database_url = os.environ.get("DATABASE_URL", "").strip()
    if not database_url:
        LOGGER.error("sync_consumer readiness=failed reason=database_url_missing")
        return 2
    factory = lambda: connect_worker(database_url)
    try:
        report = readiness_report(factory)
    except Exception as error:
        LOGGER.error("sync_consumer readiness=failed error_type=%s", type(error).__name__)
        return 1
    LOGGER.info("sync_consumer readiness=ready details=%s", json.dumps(report, sort_keys=True))
    if args.check:
        return 0

    stop_event = threading.Event()
    def request_shutdown(signum, _frame):
        LOGGER.info("sync_consumer metric=shutdown_requested signal=%s", signum)
        stop_event.set()
    signal.signal(signal.SIGTERM, request_shutdown)
    signal.signal(signal.SIGINT, request_shutdown)
    try:
        run_forever(factory, stop_event=stop_event)
    except Exception as error:
        LOGGER.error("sync_consumer stopped error_type=%s", type(error).__name__)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
