"""PostgreSQL integration tests for the OTP worker SQL capabilities.

These tests intentionally install migrations 0032/0036 in public because the
functions are schema-qualified there. They run only in the disposable CI
PostgreSQL service when KAPPA_TEST_ALLOW_PUBLIC_MIGRATIONS=1 is explicitly set.
Never set that flag for Neon, staging, or production databases.
"""
import os
import unittest
import uuid
from pathlib import Path

import psycopg
from psycopg import sql

import otp_email_outbox_capabilities as capabilities
import otp_email_outbox_worker


DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
ALLOW_PUBLIC_MIGRATIONS = os.environ.get("KAPPA_TEST_ALLOW_PUBLIC_MIGRATIONS") == "1"
ROOT = Path(__file__).resolve().parents[1]
OWNER_ROLE = "kappa_otp_outbox_capability_owner"
EXECUTOR_ROLE = "kappa_otp_outbox_worker_executor"
RUNTIME_ROLE = "kappa_otp_worker_runtime_login"
RUNTIME_PASSWORD = "kappa-test-otp-runtime-only"
FUNCTIONS = (
    "public.kappa_otp_outbox_expire_due()",
    "public.kappa_otp_outbox_claim_one()",
    "public.kappa_otp_outbox_mark_dispatching(uuid,uuid,integer)",
    "public.kappa_otp_outbox_mark_sent(uuid,uuid,integer,text)",
    "public.kappa_otp_outbox_mark_failure(uuid,uuid,integer,boolean,text)",
    "public.kappa_otp_outbox_mark_uncertain(uuid,uuid,integer)",
)


@unittest.skipUnless(
    DATABASE_URL and ALLOW_PUBLIC_MIGRATIONS,
    "Requires disposable PostgreSQL and KAPPA_TEST_ALLOW_PUBLIC_MIGRATIONS=1",
)
class OtpOutboxCapabilityPostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.admin = psycopg.connect(DATABASE_URL, autocommit=True)
        existing = cls.admin.execute(
            """SELECT
                   pg_catalog.to_regclass('public.otp_challenges') IS NOT NULL,
                   pg_catalog.to_regclass('public.otp_email_outbox') IS NOT NULL,
                   EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = %s),
                   EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = %s),
                   EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = %s)""",
            (OWNER_ROLE, EXECUTOR_ROLE, RUNTIME_ROLE),
        ).fetchone()
        if any(existing):
            cls.admin.close()
            raise RuntimeError(
                "Refusing to overwrite pre-existing public OTP tables or capability roles"
            )

        cls.admin.execute(
            f"CREATE ROLE {OWNER_ROLE} NOLOGIN NOSUPERUSER NOCREATEDB "
            "NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"
        )
        cls.admin.execute(
            f"CREATE ROLE {EXECUTOR_ROLE} NOLOGIN NOSUPERUSER NOCREATEDB "
            "NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"
        )
        cls.admin.execute("""
            CREATE TABLE public.otp_challenges (
                id uuid PRIMARY KEY,
                expires_at timestamptz NOT NULL,
                consumed_at timestamptz,
                delivery_status varchar(20) NOT NULL DEFAULT 'pending'
                    CHECK (delivery_status IN ('pending','sent','failed','uncertain')),
                delivery_attempted_at timestamptz,
                sent_at timestamptz,
                provider_reference varchar(160),
                resend_after timestamptz
            )
        """)
        cls.admin.execute("""
            CREATE TABLE public.otp_email_outbox (
                id bigserial PRIMARY KEY,
                challenge_id uuid NOT NULL UNIQUE
                    REFERENCES public.otp_challenges(id) ON DELETE CASCADE,
                payload_ciphertext text,
                status varchar(20) NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending','processing','dispatching','sent','failed','uncertain')),
                attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 8),
                available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
                lease_token uuid,
                lease_expires_at timestamptz,
                last_error_code varchar(40),
                provider_reference varchar(160),
                created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
                updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
                sent_at timestamptz,
                CHECK (
                    (status IN ('processing','dispatching')
                     AND lease_token IS NOT NULL AND lease_expires_at IS NOT NULL)
                    OR (status NOT IN ('processing','dispatching')
                        AND lease_token IS NULL AND lease_expires_at IS NULL)
                ),
                CHECK (
                    (status = 'sent' AND sent_at IS NOT NULL AND payload_ciphertext IS NULL)
                    OR (status <> 'sent' AND sent_at IS NULL)
                ),
                CHECK (
                    (status IN ('pending','processing','dispatching')
                     AND payload_ciphertext IS NOT NULL)
                    OR status IN ('sent','failed','uncertain')
                )
            )
        """)

        for name in ("0032_otp_outbox_worker_capabilities.sql",
                     "0036_otp_consumed_challenge_outbox_cleanup.sql"):
            source = (ROOT / "migrations" / name).read_text(encoding="utf-8")
            cls.admin.execute(source, prepare=False)

        cls.admin.execute(
            sql.SQL(
                "CREATE ROLE {} LOGIN INHERIT NOSUPERUSER NOCREATEDB "
                "NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}"
            ).format(sql.Identifier(RUNTIME_ROLE), sql.Literal(RUNTIME_PASSWORD))
        )
        cls.admin.execute(
            sql.SQL(
                "GRANT {} TO {} WITH INHERIT TRUE, SET FALSE, ADMIN FALSE"
            ).format(sql.Identifier(EXECUTOR_ROLE), sql.Identifier(RUNTIME_ROLE))
        )
        cls.runtime_conninfo = psycopg.conninfo.make_conninfo(
            DATABASE_URL, user=RUNTIME_ROLE, password=RUNTIME_PASSWORD
        )

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "admin", None) is None or cls.admin.closed:
            return
        for function in FUNCTIONS:
            cls.admin.execute(f"DROP FUNCTION IF EXISTS {function} CASCADE")
        cls.admin.execute("DROP TABLE IF EXISTS public.otp_email_outbox CASCADE")
        cls.admin.execute(f"REVOKE USAGE ON SCHEMA public FROM {EXECUTOR_ROLE}, {OWNER_ROLE}")
        cls.admin.execute("DROP TABLE IF EXISTS public.otp_challenges CASCADE")
        cls.admin.execute(f"REVOKE {EXECUTOR_ROLE} FROM {RUNTIME_ROLE}")
        cls.admin.execute(f"DROP ROLE IF EXISTS {RUNTIME_ROLE}")
        cls.admin.execute(f"DROP ROLE IF EXISTS {EXECUTOR_ROLE}")
        cls.admin.execute(f"DROP ROLE IF EXISTS {OWNER_ROLE}")
        cls.admin.close()

    def setUp(self):
        # Each test starts with an empty public fixture so claim ordering cannot
        # accidentally lease another test's earlier pending delivery.
        with psycopg.connect(DATABASE_URL) as conn:
            conn.execute("DELETE FROM public.otp_email_outbox")
            conn.execute("DELETE FROM public.otp_challenges")

    def _create_job(self, status="pending", consumed=False, lease_expired=False):
        challenge_id = uuid.uuid4()
        lease_token = uuid.uuid4() if status in {"processing", "dispatching"} else None
        with psycopg.connect(DATABASE_URL) as conn:
            conn.execute(
                """INSERT INTO public.otp_challenges
                   (id, expires_at, consumed_at, delivery_status)
                   VALUES (%s, pg_catalog.now() + interval '10 minutes',
                           CASE WHEN %s THEN pg_catalog.now() ELSE NULL END, 'pending')""",
                (challenge_id, consumed),
            )
            conn.execute(
                """INSERT INTO public.otp_email_outbox
                   (challenge_id, payload_ciphertext, status, attempts,
                    lease_token, lease_expires_at)
                   VALUES (%s, 'ciphertext-fixture', %s, %s, %s,
                           CASE WHEN %s THEN pg_catalog.now() - interval '1 second'
                                WHEN %s THEN pg_catalog.now() + interval '4 minutes'
                                ELSE NULL END)""",
                (challenge_id, status, 1 if status != "pending" else 0,
                 lease_token, lease_expired, status in {"processing", "dispatching"}),
            )
        return challenge_id, lease_token

    def _as_executor(self):
        conn = psycopg.connect(DATABASE_URL)
        conn.execute(f"SET ROLE {EXECUTOR_ROLE}")
        return conn


    def test_real_runtime_login_inherits_only_the_otp_capability(self):
        with psycopg.connect(self.runtime_conninfo) as diagnostic_conn:
            diagnostic = diagnostic_conn.execute("""
                SELECT session_user, current_user,
                       r.rolcanlogin, r.rolsuper, r.rolcreatedb,
                       r.rolcreaterole, r.rolreplication, r.rolbypassrls,
                       r.rolinherit,
                       COALESCE((
                           SELECT pg_catalog.array_agg(
                               pg_catalog.format(
                                   '%s|inherit=%s|set=%s|admin=%s',
                                   granted.rolname, membership.inherit_option,
                                   membership.set_option, membership.admin_option
                               ) ORDER BY granted.rolname
                           )
                             FROM pg_catalog.pg_auth_members membership
                             JOIN pg_catalog.pg_roles granted
                               ON granted.oid = membership.roleid
                            WHERE membership.member = r.oid
                       ), ARRAY[]::text[]),
                       COALESCE((
                           SELECT NOT executor.rolcanlogin
                              AND NOT executor.rolsuper
                              AND NOT executor.rolcreatedb
                              AND NOT executor.rolcreaterole
                              AND NOT executor.rolreplication
                              AND NOT executor.rolbypassrls
                              AND NOT executor.rolinherit
                              AND NOT EXISTS (
                                  SELECT 1 FROM pg_catalog.pg_auth_members nested
                                   WHERE nested.member = executor.oid
                              )
                             FROM pg_catalog.pg_roles executor
                            WHERE executor.rolname = 'kappa_otp_outbox_worker_executor'
                       ), FALSE)
                  FROM pg_catalog.pg_roles r
                 WHERE r.rolname = session_user
            """).fetchone()
            self.assertEqual(
                diagnostic,
                (
                    RUNTIME_ROLE, RUNTIME_ROLE, True, False, False, False,
                    False, False, True,
                    ["kappa_otp_outbox_worker_executor|inherit=t|set=f|admin=f"],
                    True,
                ),
                f"runtime principal diagnostic: {diagnostic!r}",
            )
        with otp_email_outbox_worker.connect_worker(self.runtime_conninfo, require_tls=False) as conn:
            row = conn.execute("""
                SELECT session_user, current_user,
                       pg_catalog.has_function_privilege(
                           current_user,
                           'public.kappa_otp_outbox_claim_one()',
                           'EXECUTE'
                       ),
                       pg_catalog.has_table_privilege(
                           current_user, 'public.otp_email_outbox', 'UPDATE'
                       )
            """).fetchone()
        self.assertEqual(row, (RUNTIME_ROLE, RUNTIME_ROLE, True, False))

    def test_real_runtime_login_rejects_membership_with_set_role(self):
        self.admin.execute(
            f"GRANT {EXECUTOR_ROLE} TO {RUNTIME_ROLE} "
            "WITH INHERIT TRUE, SET TRUE, ADMIN FALSE"
        )
        try:
            with self.assertRaisesRegex(RuntimeError, "least-privilege"):
                otp_email_outbox_worker.connect_worker(self.runtime_conninfo, require_tls=False)
        finally:
            self.admin.execute(
                f"GRANT {EXECUTOR_ROLE} TO {RUNTIME_ROLE} "
                "WITH INHERIT TRUE, SET FALSE, ADMIN FALSE"
            )

    def test_real_runtime_login_rejects_nested_executor_membership(self):
        nested_role = "kappa_otp_nested_guard_role"
        self.admin.execute(
            f"CREATE ROLE {nested_role} NOLOGIN NOSUPERUSER NOCREATEDB "
            "NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"
        )
        self.admin.execute(
            f"GRANT {nested_role} TO {EXECUTOR_ROLE} "
            "WITH INHERIT FALSE, SET FALSE, ADMIN FALSE"
        )
        try:
            with self.assertRaisesRegex(RuntimeError, "least-privilege"):
                otp_email_outbox_worker.connect_worker(self.runtime_conninfo, require_tls=False)
        finally:
            self.admin.execute(f"REVOKE {nested_role} FROM {EXECUTOR_ROLE}")
            self.admin.execute(f"DROP ROLE {nested_role}")

    def test_capability_adapter_claim_dispatch_and_finalize_sent(self):
        challenge_id, _ = self._create_job()
        with self._as_executor() as conn:
            jobs = capabilities.claim_batch(conn, 1)
            self.assertEqual(len(jobs), 1)
            job = jobs[0]
            self.assertEqual(job["challenge_id"], str(challenge_id))
            self.assertEqual(job["attempts"], 1)
            conn.commit()

            self.assertTrue(capabilities.mark_dispatching(
                conn, job["challenge_id"], job["lease_token"], job["attempts"]
            ))
            conn.commit()

            self.assertTrue(capabilities.mark_sent(
                conn, job["challenge_id"], job["lease_token"], job["attempts"],
                "<accepted@example.test>",
            ))
            conn.commit()

        with psycopg.connect(DATABASE_URL) as conn:
            outbox = conn.execute(
                """SELECT status, payload_ciphertext, provider_reference
                   FROM public.otp_email_outbox WHERE challenge_id = %s""",
                (challenge_id,),
            ).fetchone()
            challenge = conn.execute(
                "SELECT delivery_status FROM public.otp_challenges WHERE id = %s",
                (challenge_id,),
            ).fetchone()
        self.assertEqual(outbox, ("sent", None, "<accepted@example.test>"))
        self.assertEqual(challenge[0], "sent")


    def test_two_sessions_consuming_after_claim_prevents_smtp_dispatch(self):
        challenge_id, _ = self._create_job()
        with self._as_executor() as worker_conn:
            jobs = capabilities.claim_batch(worker_conn, 1)
            self.assertEqual(len(jobs), 1)
            job = jobs[0]
            worker_conn.commit()
            with psycopg.connect(DATABASE_URL) as verify_lease:
                lease_state = verify_lease.execute(
                    """SELECT status, lease_token, attempts, lease_expires_at > pg_catalog.now()
                       FROM public.otp_email_outbox WHERE challenge_id = %s""",
                    (challenge_id,),
                ).fetchone()
            self.assertEqual(lease_state, ("processing", uuid.UUID(job["lease_token"]), 1, True))

            # A separate application transaction consumes/revokes the
            # challenge after claim but before dispatch authorization.
            with psycopg.connect(DATABASE_URL) as app_conn:
                cursor = app_conn.execute(
                    "UPDATE public.otp_challenges SET consumed_at = pg_catalog.now() WHERE id = %s",
                    (challenge_id,),
                )
                self.assertEqual(cursor.rowcount, 1)
                app_conn.commit()
            with psycopg.connect(DATABASE_URL) as verify_consumed:
                self.assertIsNotNone(verify_consumed.execute(
                    "SELECT consumed_at FROM public.otp_challenges WHERE id = %s",
                    (challenge_id,),
                ).fetchone()[0])

            with self.assertRaisesRegex(
                psycopg.errors.RaiseException, "no longer dispatchable"
            ):
                capabilities.mark_dispatching(
                    worker_conn, job["challenge_id"], job["lease_token"], job["attempts"]
                )
            worker_conn.rollback()

            # Recovery clears the still-processing payload and lease. No
            # SMTP call is possible because dispatch authorization failed.
            recovered = capabilities.expire_due(worker_conn)
            worker_conn.commit()

        self.assertEqual(recovered, {"uncertain": 0, "failed": 1})
        with psycopg.connect(DATABASE_URL) as verify_conn:
            outbox = verify_conn.execute(
                """SELECT status, payload_ciphertext, lease_token, last_error_code
                   FROM public.otp_email_outbox WHERE challenge_id = %s""",
                (challenge_id,),
            ).fetchone()
            challenge = verify_conn.execute(
                "SELECT delivery_status FROM public.otp_challenges WHERE id = %s",
                (challenge_id,),
            ).fetchone()
        self.assertEqual(outbox, ("failed", None, None, "challenge_consumed"))
        self.assertEqual(challenge[0], "failed")

    def test_executor_cannot_write_otp_tables_directly(self):
        self._create_job()
        with self._as_executor() as conn:
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                conn.execute(
                    "UPDATE public.otp_email_outbox SET last_error_code = 'tamper'"
                )
            conn.rollback()

    def test_consumed_pending_challenge_is_failed_and_ciphertext_erased(self):
        challenge_id, _ = self._create_job(consumed=True)
        with self._as_executor() as conn:
            result = capabilities.expire_due(conn)
            conn.commit()
        self.assertEqual(result, {"uncertain": 0, "failed": 1})
        with psycopg.connect(DATABASE_URL) as conn:
            outbox = conn.execute(
                """SELECT status, payload_ciphertext, lease_token, last_error_code
                   FROM public.otp_email_outbox WHERE challenge_id = %s""",
                (challenge_id,),
            ).fetchone()
            challenge = conn.execute(
                "SELECT delivery_status, consumed_at FROM public.otp_challenges WHERE id = %s",
                (challenge_id,),
            ).fetchone()
        self.assertEqual(outbox, ("failed", None, None, "challenge_consumed"))
        self.assertEqual(challenge[0], "failed")
        self.assertIsNotNone(challenge[1])


    def test_cleanup_counts_outbox_even_if_challenge_was_already_terminal(self):
        challenge_id = uuid.uuid4()
        with psycopg.connect(DATABASE_URL) as conn:
            conn.execute(
                """INSERT INTO public.otp_challenges
                   (id, expires_at, consumed_at, delivery_status)
                   VALUES (%s, pg_catalog.now() + interval '10 minutes',
                           pg_catalog.now(), 'failed')""",
                (challenge_id,),
            )
            conn.execute(
                """INSERT INTO public.otp_email_outbox
                   (challenge_id, payload_ciphertext, status, attempts)
                   VALUES (%s, 'ciphertext-fixture', 'pending', 0)""",
                (challenge_id,),
            )

        with self._as_executor() as conn:
            first = capabilities.expire_due(conn)
            conn.commit()
            second = capabilities.expire_due(conn)
            conn.commit()

        self.assertEqual(first, {"uncertain": 0, "failed": 1})
        self.assertEqual(second, {"uncertain": 0, "failed": 0})
        with psycopg.connect(DATABASE_URL) as conn:
            row = conn.execute(
                """SELECT status, payload_ciphertext, last_error_code
                   FROM public.otp_email_outbox WHERE challenge_id = %s""",
                (challenge_id,),
            ).fetchone()
        self.assertEqual(row, ("failed", None, "challenge_consumed"))

    def test_consumed_processing_challenge_releases_lease_and_is_not_claimable(self):
        challenge_id, _ = self._create_job(
            status="processing", consumed=True, lease_expired=False
        )
        with self._as_executor() as conn:
            result = capabilities.expire_due(conn)
            conn.commit()
            self.assertEqual(capabilities.claim_batch(conn, 1), [])
        self.assertEqual(result, {"uncertain": 0, "failed": 1})
        with psycopg.connect(DATABASE_URL) as conn:
            row = conn.execute(
                """SELECT status, payload_ciphertext, lease_token, lease_expires_at
                   FROM public.otp_email_outbox WHERE challenge_id = %s""",
                (challenge_id,),
            ).fetchone()
        self.assertEqual(row, ("failed", None, None, None))

    def test_consumed_dispatching_challenge_becomes_uncertain_not_retryable(self):
        challenge_id, _ = self._create_job(
            status="dispatching", consumed=True, lease_expired=True
        )
        with self._as_executor() as conn:
            result = capabilities.expire_due(conn)
            conn.commit()
        self.assertEqual(result, {"uncertain": 1, "failed": 0})
        with psycopg.connect(DATABASE_URL) as conn:
            outbox = conn.execute(
                """SELECT status, payload_ciphertext, last_error_code
                   FROM public.otp_email_outbox WHERE challenge_id = %s""",
                (challenge_id,),
            ).fetchone()
            challenge = conn.execute(
                "SELECT delivery_status FROM public.otp_challenges WHERE id = %s",
                (challenge_id,),
            ).fetchone()
        self.assertEqual(outbox, ("uncertain", None, "delivery_uncertain"))
        self.assertEqual(challenge[0], "uncertain")


if __name__ == "__main__":
    unittest.main()
