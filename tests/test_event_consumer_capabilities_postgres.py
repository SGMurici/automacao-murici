"""PostgreSQL integration tests for fixed-consumer event capabilities.

Runs only against the explicitly opted-in disposable CI PostgreSQL database.
The migration refuses missing/unsafe roles; the fixture refuses to overwrite
existing public event tables or role names.
"""
import os
import unittest
import uuid

import psycopg


DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
ALLOW_PUBLIC_MIGRATIONS = os.environ.get("KAPPA_TEST_ALLOW_PUBLIC_MIGRATIONS") == "1"
OWNER_ROLE = "kappa_event_capability_owner"
GENERIC_ROLE = "kappa_event_worker_executor"
CONSUMERS = (
    "push_notifications",
    "calendar_sync",
    "gmail_integrations",
    "analytics",
    "lyla_assistant",
)
ROLE_NAMES = tuple(f"kappa_event_{consumer}_executor" for consumer in CONSUMERS)


def _functions():
    names = [
        "public.kappa_event_delivery_matches_consumer(bigint,text)",
        "public.kappa_claim_event_delivery(text,integer)",
        "public.kappa_ack_event_delivery(bigint,uuid)",
        "public.kappa_retry_event_delivery(bigint,uuid,integer,text)",
        "public.kappa_recover_exhausted_event_leases(text)",
    ]
    for consumer in CONSUMERS:
        names.extend([
            f"public.kappa_claim_event_delivery_{consumer}(integer)",
            f"public.kappa_ack_event_delivery_{consumer}(bigint,uuid)",
            f"public.kappa_retry_event_delivery_{consumer}(bigint,uuid,integer,text)",
            f"public.kappa_recover_exhausted_event_leases_{consumer}()",
        ])
    return names


@unittest.skipUnless(
    DATABASE_URL and ALLOW_PUBLIC_MIGRATIONS,
    "Requires disposable PostgreSQL and KAPPA_TEST_ALLOW_PUBLIC_MIGRATIONS=1",
)
class EventConsumerCapabilityPostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.admin = psycopg.connect(DATABASE_URL, autocommit=True)
        role_names = (OWNER_ROLE, GENERIC_ROLE, *ROLE_NAMES)
        placeholders = ",".join("%s" for _ in role_names)
        existing_roles = cls.admin.execute(
            f"SELECT rolname FROM pg_catalog.pg_roles WHERE rolname IN ({placeholders})",
            role_names,
        ).fetchall()
        existing_tables = cls.admin.execute(
            """SELECT
                   pg_catalog.to_regclass('public.kappa_domain_events') IS NOT NULL,
                   pg_catalog.to_regclass('public.kappa_event_deliveries') IS NOT NULL"""
        ).fetchone()
        if existing_roles or any(existing_tables):
            cls.admin.close()
            raise RuntimeError(
                "Refusing to overwrite pre-existing public event tables or capability roles"
            )

        for role in role_names:
            cls.admin.execute(
                f"CREATE ROLE {role} NOLOGIN NOSUPERUSER NOCREATEDB "
                "NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"
            )

        cls.admin.execute("""
            CREATE TABLE public.kappa_domain_events (
                id uuid PRIMARY KEY,
                tenant_id uuid NOT NULL,
                event_type varchar(100) NOT NULL,
                payload jsonb NOT NULL
                    CHECK (pg_catalog.jsonb_typeof(payload) = 'object')
            )
        """)
        cls.admin.execute("""
            CREATE TABLE public.kappa_event_deliveries (
                id bigserial PRIMARY KEY,
                event_id uuid NOT NULL
                    REFERENCES public.kappa_domain_events(id) ON DELETE CASCADE,
                consumer_key varchar(40) NOT NULL CHECK (consumer_key IN (
                    'push_notifications','calendar_sync','gmail_integrations',
                    'analytics','lyla_assistant'
                )),
                status varchar(20) NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending','processing','delivered','dead_letter')),
                attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 8),
                available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
                lease_token uuid,
                lease_expires_at timestamptz,
                last_error_code varchar(60),
                created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
                updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
                delivered_at timestamptz,
                UNIQUE (event_id, consumer_key),
                CHECK (
                    (status = 'processing' AND lease_token IS NOT NULL AND lease_expires_at IS NOT NULL)
                    OR (status <> 'processing' AND lease_token IS NULL AND lease_expires_at IS NULL)
                ),
                CHECK (
                    (status = 'delivered' AND delivered_at IS NOT NULL)
                    OR (status <> 'delivered' AND delivered_at IS NULL)
                )
            )
        """)

        root = __import__("pathlib").Path(__file__).resolve().parents[1]
        for name in (
            "0031_event_bus_worker_capabilities.sql",
            "0037_event_consumer_fixed_capabilities.sql",
        ):
            cls.admin.execute(
                (root / "migrations" / name).read_text(encoding="utf-8"),
                prepare=False,
            )

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "admin", None) is None or cls.admin.closed:
            return
        for function in _functions():
            cls.admin.execute(f"DROP FUNCTION IF EXISTS {function} CASCADE")
        cls.admin.execute("DROP TABLE IF EXISTS public.kappa_event_deliveries CASCADE")
        cls.admin.execute(
            "REVOKE USAGE ON SCHEMA public FROM "
            + ", ".join((GENERIC_ROLE, OWNER_ROLE, *ROLE_NAMES))
        )
        cls.admin.execute("DROP TABLE IF EXISTS public.kappa_domain_events CASCADE")
        for role in (GENERIC_ROLE, OWNER_ROLE, *ROLE_NAMES):
            cls.admin.execute(f"DROP ROLE IF EXISTS {role}")
        cls.admin.close()

    def setUp(self):
        with psycopg.connect(DATABASE_URL) as conn:
            conn.execute("DELETE FROM public.kappa_event_deliveries")
            conn.execute("DELETE FROM public.kappa_domain_events")

    def _create_delivery(self, consumer, status="pending", attempts=0, expired=False):
        event_id = uuid.uuid4()
        with psycopg.connect(DATABASE_URL) as conn:
            conn.execute(
                """INSERT INTO public.kappa_domain_events
                   (id, tenant_id, event_type, payload)
                   VALUES (%s, %s, 'test.event', '{"fixture": true}'::jsonb)""",
                (event_id, uuid.uuid4()),
            )
            row = conn.execute(
                """INSERT INTO public.kappa_event_deliveries
                   (event_id, consumer_key, status, attempts, lease_token, lease_expires_at)
                   VALUES (%s, %s, %s, %s,
                       CASE WHEN %s = 'processing' THEN pg_catalog.gen_random_uuid() ELSE NULL END,
                       CASE WHEN %s = 'processing' AND %s
                            THEN pg_catalog.now() - interval '1 second'
                            WHEN %s = 'processing'
                            THEN pg_catalog.now() + interval '60 seconds'
                            ELSE NULL END)
                   RETURNING id, lease_token""",
                (event_id, consumer, status, attempts, status, status, expired, status),
            ).fetchone()
        return row[0], row[1], event_id

    def _as_consumer(self, consumer):
        conn = psycopg.connect(DATABASE_URL)
        conn.execute(f"SET ROLE kappa_event_{consumer}_executor")
        return conn

    def test_migration_owner_membership_is_granted_before_wrappers_and_revoked(self):
        root = __import__("pathlib").Path(__file__).resolve().parents[1]
        migration = (root / "migrations" / "0037_event_consumer_fixed_capabilities.sql").read_text(
            encoding="utf-8"
        )
        temporary_grant = migration.index(
            "GRANT %I TO %I WITH INHERIT TRUE, SET TRUE, ADMIN FALSE"
        )
        first_wrapper = migration.index(
            "CREATE OR REPLACE FUNCTION public.kappa_event_delivery_matches_consumer"
        )
        final_cleanup = migration.rindex("REVOKE %I FROM %I")
        self.assertLess(temporary_grant, first_wrapper)
        self.assertGreater(final_cleanup, first_wrapper)
        self.assertIn("REVOKE CREATE ON SCHEMA public", migration)

    def test_consumer_claim_is_fixed_and_generic_claim_is_denied(self):
        push_id, _, _ = self._create_delivery("push_notifications")
        analytics_id, _, _ = self._create_delivery("analytics")
        with self._as_consumer("push_notifications") as conn:
            jobs = conn.execute(
                "SELECT * FROM public.kappa_claim_event_delivery_push_notifications(1)"
            ).fetchall()
            self.assertEqual(len(jobs), 1)
            self.assertEqual(jobs[0][0], push_id)
            self.assertEqual(jobs[0][4], "push_notifications")
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                conn.execute(
                    "SELECT * FROM public.kappa_claim_event_delivery('analytics', 1)"
                )
            conn.rollback()
        with psycopg.connect(DATABASE_URL) as conn:
            analytics_status = conn.execute(
                "SELECT status FROM public.kappa_event_deliveries WHERE id = %s",
                (analytics_id,),
            ).fetchone()[0]
        self.assertEqual(analytics_status, "pending")

    def test_consumer_a_cannot_ack_or_retry_consumer_b_delivery(self):
        delivery_id, _, _ = self._create_delivery("analytics")
        with self._as_consumer("analytics") as conn:
            job = conn.execute(
                "SELECT * FROM public.kappa_claim_event_delivery_analytics(1)"
            ).fetchone()
            self.assertEqual(job[0], delivery_id)
            lease_token, attempts = job[2], job[3]
            conn.commit()

        with self._as_consumer("push_notifications") as conn:
            conn.execute("SAVEPOINT denied_cross_wrapper")
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                conn.execute(
                    "SELECT public.kappa_ack_event_delivery_analytics(%s, %s)",
                    (delivery_id, lease_token),
                )
            conn.execute("ROLLBACK TO SAVEPOINT denied_cross_wrapper")
            conn.execute("RELEASE SAVEPOINT denied_cross_wrapper")

            conn.execute("SAVEPOINT denied_internal_helper")
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                conn.execute(
                    "SELECT public.kappa_event_delivery_matches_consumer(%s, 'analytics')",
                    (delivery_id,),
                )
            conn.execute("ROLLBACK TO SAVEPOINT denied_internal_helper")
            conn.execute("RELEASE SAVEPOINT denied_internal_helper")
            self.assertFalse(conn.execute(
                "SELECT public.kappa_ack_event_delivery_push_notifications(%s, %s)",
                (delivery_id, lease_token),
            ).fetchone()[0])
            self.assertFalse(conn.execute(
                """SELECT public.kappa_retry_event_delivery_push_notifications(
                       %s, %s, %s, 'cross_consumer_probe')""",
                (delivery_id, lease_token, attempts),
            ).fetchone()[0])
            conn.commit()

        with psycopg.connect(DATABASE_URL) as conn:
            status = conn.execute(
                "SELECT status FROM public.kappa_event_deliveries WHERE id = %s",
                (delivery_id,),
            ).fetchone()[0]
        self.assertEqual(status, "processing")

        with self._as_consumer("analytics") as conn:
            self.assertTrue(conn.execute(
                "SELECT public.kappa_ack_event_delivery_analytics(%s, %s)",
                (delivery_id, lease_token),
            ).fetchone()[0])

    def test_recovery_is_scoped_to_one_consumer(self):
        push_id, _, _ = self._create_delivery(
            "push_notifications", status="processing", attempts=8, expired=True
        )
        analytics_id, _, _ = self._create_delivery(
            "analytics", status="processing", attempts=8, expired=True
        )
        with self._as_consumer("push_notifications") as conn:
            self.assertEqual(conn.execute(
                "SELECT public.kappa_recover_exhausted_event_leases_push_notifications()"
            ).fetchone()[0], 1)
        with psycopg.connect(DATABASE_URL) as conn:
            push_status = conn.execute(
                "SELECT status FROM public.kappa_event_deliveries WHERE id = %s",
                (push_id,),
            ).fetchone()[0]
            analytics_status = conn.execute(
                "SELECT status FROM public.kappa_event_deliveries WHERE id = %s",
                (analytics_id,),
            ).fetchone()[0]
        self.assertEqual(push_status, "dead_letter")
        self.assertEqual(analytics_status, "processing")

        with self._as_consumer("analytics") as conn:
            self.assertEqual(conn.execute(
                "SELECT public.kappa_recover_exhausted_event_leases_analytics()"
            ).fetchone()[0], 1)

    def test_consumer_executor_has_no_direct_table_dml(self):
        self._create_delivery("push_notifications")
        with self._as_consumer("push_notifications") as conn:
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                conn.execute(
                    "UPDATE public.kappa_event_deliveries SET last_error_code = 'tamper'"
                )
            conn.rollback()


if __name__ == "__main__":
    unittest.main()
