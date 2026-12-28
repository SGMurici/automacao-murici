import os
import unittest
import uuid
from pathlib import Path

import psycopg
from psycopg import sql


ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "migrations" / "0075_kappa_cost_telemetry.sql"
DATABASE_URL = os.environ.get("TEST_DATABASE_URL")


class CostTelemetryPostgresContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not DATABASE_URL:
            raise unittest.SkipTest("TEST_DATABASE_URL is required for disposable PostgreSQL contract tests")
        cls.schema = "kappa_cost_" + uuid.uuid4().hex[:16]
        cls.admin = psycopg.connect(DATABASE_URL, autocommit=True)
        required_roles = ("kappa_oauth_capability_owner", "kappa_api_oauth_executor",
                          "kappa_linkedin_publish_worker_executor")
        if not all(cls.admin.execute(
            "SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=%s", (role,)
        ).fetchone() for role in required_roles):
            cls.admin.close()
            raise unittest.SkipTest("Capability roles are provisioned by the disposable PostgreSQL harness")
        cls.admin.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(cls.schema)))
        cls.conn = psycopg.connect(DATABASE_URL, autocommit=True)
        cls.conn.execute(sql.SQL("SET search_path TO {}, pg_catalog").format(sql.Identifier(cls.schema)))
        cls.tenant_id = uuid.uuid4()
        cls.user_id = uuid.uuid4()
        cls.conn.execute(sql.SQL("CREATE TABLE {}.tenants (id uuid PRIMARY KEY)").format(sql.Identifier(cls.schema)))
        cls.conn.execute(sql.SQL("CREATE TABLE {}.app_users (id uuid PRIMARY KEY)").format(sql.Identifier(cls.schema)))
        cls.conn.execute(sql.SQL(
            "CREATE TABLE {}.kappa_ai_credit_balances (tenant_id uuid,user_id uuid,balance integer)"
        ).format(sql.Identifier(cls.schema)))
        cls.conn.execute(sql.SQL(
            "CREATE TABLE {}.kappa_ai_credit_ledger (tenant_id uuid,user_id uuid,entry_type text,credits integer)"
        ).format(sql.Identifier(cls.schema)))
        cls.conn.execute(
            sql.SQL("INSERT INTO {}.tenants VALUES (%s)").format(sql.Identifier(cls.schema)),
            (cls.tenant_id,),
        )
        cls.conn.execute(
            sql.SQL("INSERT INTO {}.app_users VALUES (%s)").format(sql.Identifier(cls.schema)),
            (cls.user_id,),
        )
        resolver = sql.SQL(f"""
            CREATE FUNCTION {{}}.kappa_resolve_session_tenant_context(text,uuid,boolean)
            RETURNS TABLE(user_id uuid,tenant_id uuid)
            LANGUAGE SQL AS $func$ SELECT '{cls.user_id}'::uuid,'{cls.tenant_id}'::uuid $func$
        """).format(sql.Identifier(cls.schema))
        cls.conn.execute(resolver)
        cls.conn.execute(sql.SQL("GRANT USAGE ON SCHEMA {} TO kappa_oauth_capability_owner,kappa_api_oauth_executor").format(sql.Identifier(cls.schema)))
        cls.conn.execute(sql.SQL("GRANT CREATE ON SCHEMA {} TO kappa_oauth_capability_owner").format(sql.Identifier(cls.schema)))
        cls.conn.execute(sql.SQL("GRANT SELECT ON {}.kappa_ai_credit_balances,{}.kappa_ai_credit_ledger TO kappa_oauth_capability_owner").format(sql.Identifier(cls.schema),sql.Identifier(cls.schema)))
        cls.conn.execute(sql.SQL("GRANT EXECUTE ON FUNCTION {}.kappa_resolve_session_tenant_context(text,uuid,boolean) TO kappa_oauth_capability_owner").format(sql.Identifier(cls.schema)))
        source = MIGRATION.read_text(encoding="utf-8")
        isolated = source.replace("public.", f'"{cls.schema}".').replace(
            "SCHEMA public", f'SCHEMA "{cls.schema}"'
        ).replace("'public'", f"'{cls.schema}'")
        cls.conn.execute(isolated, prepare=False)
        cls.conn.execute(
            sql.SQL("INSERT INTO {}.kappa_ai_credit_balances VALUES (%s,%s,7)").format(sql.Identifier(cls.schema)),
            (cls.tenant_id, cls.user_id),
        )
        cls.conn.execute(
            sql.SQL("INSERT INTO {}.kappa_ai_credit_ledger VALUES (%s,%s,'reward_credit',7)").format(sql.Identifier(cls.schema)),
            (cls.tenant_id, cls.user_id),
        )

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "conn"):
            cls.conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(cls.schema)))
            cls.conn.close()
            cls.admin.close()

    def test_session_capabilities_are_tenant_scoped(self):
        self.conn.execute("SET ROLE kappa_api_oauth_executor")
        try:
            self.conn.execute(
                sql.SQL("SELECT {}.kappa_record_ai_cost_event_for_session(%s,%s,%s,%s::integer,%s::integer,%s::integer,%s::numeric)").format(sql.Identifier(self.schema)),
                ("a" * 64, self.tenant_id, "paid_extraction", 123, 45, 0, 0.005),
            )
            summary = self.conn.execute(
                sql.SQL("SELECT * FROM {}.kappa_get_ai_cost_summary_for_session(%s,%s)").format(sql.Identifier(self.schema)),
                ("a" * 64, self.tenant_id),
            ).fetchone()
            self.assertEqual(summary[:4], ("paid_extraction", 123, 45, 0))
            self.assertEqual(summary[5], 1)
            credits = self.conn.execute(
                sql.SQL("SELECT * FROM {}.kappa_get_ai_cost_credit_summary_for_session(%s,%s)").format(sql.Identifier(self.schema)),
                ("a" * 64, self.tenant_id),
            ).fetchone()
            self.assertEqual(credits, (7, 7))
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                self.conn.execute(sql.SQL("SELECT * FROM {}.kappa_ai_cost_events").format(sql.Identifier(self.schema)))
        finally:
            self.conn.execute("RESET ROLE")

    def test_publisher_worker_has_no_telemetry_read_access(self):
        worker_allowed = self.conn.execute(
            "SELECT pg_catalog.has_table_privilege('kappa_linkedin_publish_worker_executor', %s, 'SELECT')",
            (f'"{self.schema}".kappa_ai_cost_events',),
        ).fetchone()[0]
        api_allowed = self.conn.execute(
            "SELECT pg_catalog.has_table_privilege('kappa_api_oauth_executor', %s, 'SELECT')",
            (f'"{self.schema}".kappa_ai_cost_events',),
        ).fetchone()[0]
        self.assertFalse(worker_allowed)
        self.assertFalse(api_allowed)

    def test_telemetry_table_rejects_negative_counters(self):
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.conn.execute(
                sql.SQL("""INSERT INTO {}.kappa_ai_cost_events
                    (tenant_id,session_hash,operation,input_tokens)
                    VALUES (%s,%s,'paid_extraction',-1)""").format(sql.Identifier(self.schema)),
                (self.tenant_id, "a" * 64),
            )
