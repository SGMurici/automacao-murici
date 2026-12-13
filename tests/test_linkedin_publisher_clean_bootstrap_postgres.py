"""Empty-schema PostgreSQL bootstrap tests for the LinkedIn publisher profile.

Set TEST_DATABASE_URL and KAPPA_LINKEDIN_CLEAN_BOOTSTRAP=1 to enable.
The test provisions only NOLOGIN roles and an empty isolated schema; all
application tables, indexes, constraints and functions must come from the
declared migration manifest.
"""
import json
import os
import unittest
import uuid
from pathlib import Path

import psycopg
from psycopg import sql


DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
ENABLED = os.environ.get("KAPPA_LINKEDIN_CLEAN_BOOTSTRAP") == "1"
ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "migrations" / "profiles" / "linkedin_publisher" / "manifest.json"
ROLE_NAMES = (
    "kappa_oauth_capability_owner",
    "kappa_api_oauth_executor",
    "kappa_linkedin_publish_worker_executor",
)


@unittest.skipUnless(DATABASE_URL and ENABLED, "Enable the disposable LinkedIn clean-bootstrap PostgreSQL harness")
class LinkedInPublisherCleanBootstrapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        cls.schema_name = "linkedin_profile_" + uuid.uuid4().hex
        cls.admin = psycopg.connect(DATABASE_URL, autocommit=True)

        for role in ROLE_NAMES:
            cls.admin.execute(
                sql.SQL(
                    "CREATE ROLE {} NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB "
                    "NOCREATEROLE NOREPLICATION NOBYPASSRLS"
                ).format(sql.Identifier(role))
            )

        cls.admin.execute(
            sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(cls.schema_name))
        )
        cls.conn = psycopg.connect(DATABASE_URL, autocommit=True)
        cls.conn.execute(
            sql.SQL("SET search_path TO {}, pg_catalog").format(
                sql.Identifier(cls.schema_name)
            )
        )

        try:
            ordered_paths = (
                cls.manifest["identity_migrations"]
                + cls.manifest["profile_foundation_migrations"]
                + cls.manifest["linkedin_capability_migrations"]
            )
            for relative_path in ordered_paths:
                source = (ROOT / relative_path).read_text(encoding="utf-8")
                if relative_path in cls.manifest["identity_migrations"]:
                    for statement in source.split(";"):
                        if statement.strip():
                            cls.conn.execute(statement, prepare=False)
                else:
                    # Capability SQL is deliberately schema-qualified to public.
                    # Rewrite only the schema qualifier for this isolated test.
                    isolated_source = source.replace(
                        "public.", f'"{cls.schema_name}".'
                    ).replace(
                        "SCHEMA public", f'SCHEMA "{cls.schema_name}"'
                    )
                    cls.conn.execute(isolated_source, prepare=False)
        except Exception:
            cls.conn.close()
            cls.admin.execute(
                sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(
                    sql.Identifier(cls.schema_name)
                )
            )
            for role in reversed(ROLE_NAMES):
                cls.admin.execute(
                    sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role))
                )
            cls.admin.close()
            raise

    @classmethod
    def tearDownClass(cls):
        try:
            cls.conn.close()
            cls.admin.execute(
                sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(
                    sql.Identifier(cls.schema_name)
                )
            )
            for role in reversed(ROLE_NAMES):
                cls.admin.execute(
                    sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role))
                )
        finally:
            cls.admin.close()

    def setUp(self):
        self.conn = psycopg.connect(DATABASE_URL)
        self.conn.execute(
            sql.SQL("SET search_path TO {}, pg_catalog").format(
                sql.Identifier(self.schema_name)
            )
        )

    def tearDown(self):
        self.conn.rollback()
        self.conn.close()

    def test_manifest_bootstraps_publisher_without_legacy_or_analytics_schema(self):
        expected_present = (
            "app_users",
            "tenants",
            "tenant_memberships",
            "auth_sessions",
            "external_connections",
            "client_linkedin_oauth_states",
            "client_linkedin_oauth_tickets",
            "linkedin_publish_queue",
            "linkedin_publication_approvals",
        )
        for table in expected_present:
            with self.subTest(table=table):
                self.assertIsNotNone(
                    self.conn.execute("SELECT to_regclass(%s)", (table,)).fetchone()[0]
                )

        deliberately_absent = (
            "editorial_posts",
            "linkedin_post_metrics",
            "linkedin_post_analytics_snapshots",
            "linkedin_metrics_collection_runs",
            "client_google_oauth_states",
            "client_google_oauth_tickets",
            "client_microsoft_oauth_states",
            "client_microsoft_oauth_tickets",
        )
        for table in deliberately_absent:
            with self.subTest(table=table):
                self.assertIsNone(
                    self.conn.execute("SELECT to_regclass(%s)", (table,)).fetchone()[0]
                )

        queue_columns = {
            row[0]
            for row in self.conn.execute(
                """
                SELECT column_name FROM information_schema.columns
                 WHERE table_schema=%s AND table_name='linkedin_publish_queue'
                """,
                (self.schema_name,),
            ).fetchall()
        }
        self.assertIn("requested_by_user_id", queue_columns)
        self.assertIn("approval_id", queue_columns)
        self.assertNotIn("editorial_post_id", queue_columns)

    def test_session_resolver_derives_active_tenant_from_database_session(self):
        user_id = uuid.uuid4()
        tenant_id = uuid.uuid4()
        token_hash = "a" * 64
        self.conn.execute(
            "INSERT INTO app_users(id,status) VALUES (%s,'active')", (user_id,)
        )
        self.conn.execute("INSERT INTO tenants(id) VALUES (%s)", (tenant_id,))
        self.conn.execute(
            """
            INSERT INTO tenant_memberships(tenant_id,user_id,role,status)
            VALUES (%s,%s,'owner','active')
            """,
            (tenant_id, user_id),
        )
        self.conn.execute(
            """
            INSERT INTO auth_sessions(token_hash,user_id,authenticated_at,expires_at)
            VALUES (%s,%s,now(),now()+interval '1 hour')
            """,
            (token_hash, user_id),
        )

        resolved = self.conn.execute(
            "SELECT user_id,tenant_id,actor_role FROM kappa_resolve_session_tenant_context(%s,%s,true)",
            (token_hash, tenant_id),
        ).fetchone()
        self.assertEqual(resolved, (user_id, tenant_id, "owner"))

        self.conn.execute(
            "UPDATE auth_sessions SET revoked_at=now() WHERE token_hash=%s",
            (token_hash,),
        )
        rejected = self.conn.execute(
            "SELECT user_id FROM kappa_resolve_session_tenant_context(%s,%s,false)",
            (token_hash, tenant_id),
        ).fetchone()
        self.assertIsNone(rejected)

    def test_runtime_roles_have_no_direct_queue_or_connection_dml(self):
        queue = f"{self.schema_name}.linkedin_publish_queue"
        connections = f"{self.schema_name}.external_connections"
        for role in (
            "kappa_api_oauth_executor",
            "kappa_linkedin_publish_worker_executor",
        ):
            for table in (queue, connections):
                for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                    with self.subTest(role=role, table=table, privilege=privilege):
                        self.assertFalse(
                            self.conn.execute(
                                "SELECT has_table_privilege(%s,%s,%s)",
                                (role, table, privilege),
                            ).fetchone()[0]
                        )

    def test_capability_owner_queue_updates_remain_column_scoped(self):
        queue = f"{self.schema_name}.linkedin_publish_queue"
        self.assertTrue(
            self.conn.execute(
                "SELECT has_column_privilege(%s,%s,%s,'UPDATE')",
                ("kappa_oauth_capability_owner", queue, "status"),
            ).fetchone()[0]
        )
        for denied_column in ("tenant_id", "requested_by_user_id", "content", "approval_id"):
            with self.subTest(column=denied_column):
                self.assertFalse(
                    self.conn.execute(
                        "SELECT has_column_privilege(%s,%s,%s,'UPDATE')",
                        ("kappa_oauth_capability_owner", queue, denied_column),
                    ).fetchone()[0]
                )


if __name__ == "__main__":
    unittest.main()
