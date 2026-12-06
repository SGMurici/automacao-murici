""""PostgreSQL integration tests for the append-only consent ledger guard."""
import os
import unittest
import uuid
from pathlib import Path

import psycopg
from psycopg import sql


DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(DATABASE_URL, "TEST_DATABASE_URL não configurado")
class ConsentEventAppendOnlyPostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = "consent_append_only_" + uuid.uuid4().hex
        cls.runtime_role = "consent_runtime_" + uuid.uuid4().hex[:16]
        cls.admin = psycopg.connect(DATABASE_URL, autocommit=True)
        cls.admin.execute(
            sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(cls.schema))
        )
        cls.conn = psycopg.connect(DATABASE_URL, autocommit=True)
        cls.conn.execute(
            sql.SQL("SET search_path TO {}").format(sql.Identifier(cls.schema))
        )
        try:
            identity_schema = (
                ROOT / "migrations" / "0002_identity_core.sql"
            ).read_text(encoding="utf-8")
            for statement in identity_schema.split(";"):
                if statement.strip():
                    cls.conn.execute(statement, prepare=False)

            append_only = (
                ROOT / "migrations" / "0045_consent_events_append_only.sql"
            ).read_text(encoding="utf-8")
            append_only = append_only.replace(
                "public.", f'"{cls.schema}".'
            )
            cls.conn.execute(append_only, prepare=False)

            cls.admin.execute(
                sql.SQL("CREATE ROLE {} NOLOGIN").format(
                    sql.Identifier(cls.runtime_role)
                )
            )
            cls.admin.execute(
                sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(
                    sql.Identifier(cls.schema),
                    sql.Identifier(cls.runtime_role),
                )
            )
            cls.admin.execute(
                sql.SQL("""
                    GRANT SELECT,INSERT,UPDATE,DELETE,TRUNCATE
                    ON {}.consent_events TO {}
                """).format(
                    sql.Identifier(cls.schema),
                    sql.Identifier(cls.runtime_role),
                )
            )
        except Exception:
            cls.admin.execute(
                sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(
                    sql.Identifier(cls.schema)
                )
            )
            cls.conn.close()
            cls.admin.close()
            raise
        cls.conn.close()

    @classmethod
    def tearDownClass(cls):
        cls.admin.execute(
            sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(
                sql.Identifier(cls.schema)
            )
        )
        cls.admin.execute(
            sql.SQL("DROP ROLE IF EXISTS {}").format(
                sql.Identifier(cls.runtime_role)
            )
        )
        cls.admin.close()

    def setUp(self):
        self.conn = psycopg.connect(DATABASE_URL)
        self.conn.execute(
            sql.SQL("SET search_path TO {}").format(sql.Identifier(self.schema))
        )
        self.user_id = uuid.uuid4()
        self.tenant_id = uuid.uuid4()
        self.conn.execute(
            "INSERT INTO app_users (id,status) VALUES (%s,'active')",
            (self.user_id,),
        )
        self.conn.execute(
            "INSERT INTO tenants (id,tenant_type) VALUES (%s,'personal')",
            (self.tenant_id,),
        )

    def tearDown(self):
        self.conn.rollback()
        self.conn.close()

    def _assert_rejected(self, statement, params=()):
        self.conn.execute("SAVEPOINT denied_consent_mutation")
        with self.assertRaises(psycopg.Error):
            self.conn.execute(statement, params)
        self.conn.execute("ROLLBACK TO SAVEPOINT denied_consent_mutation")
        self.conn.execute("RELEASE SAVEPOINT denied_consent_mutation")

    def test_runtime_can_append_but_cannot_update_delete_or_truncate(self):
        schema = sql.Identifier(self.schema)
        self.conn.execute(f"SET ROLE {self.runtime_role}")
        self.conn.execute(
            sql.SQL("""
                INSERT INTO {}.consent_events
                    (id,user_id,tenant_id,purpose,policy_version,decision,source)
                VALUES (%s,%s,%s,'career_data_processing','v1','granted','android')
            """).format(schema),
            (uuid.uuid4(),self.user_id,self.tenant_id),
        )

        self._assert_rejected(
            sql.SQL("UPDATE {}.consent_events SET decision='revoked'").format(schema)
        )
        self._assert_rejected(
            sql.SQL("DELETE FROM {}.consent_events WHERE user_id=%s").format(schema),
            (self.user_id,),
        )
        self._assert_rejected(
            sql.SQL("TRUNCATE TABLE {}.consent_events").format(schema)
        )

        # A changed decision is represented by a new row, not an UPDATE.
        self.conn.execute(
            sql.SQL("""
                INSERT INTO {}.consent_events
                    (id,user_id,tenant_id,purpose,policy_version,decision,source)
                VALUES (%s,%s,%s,'career_data_processing','v1','revoked','android_settings')
            """).format(schema),
            (uuid.uuid4(),self.user_id,self.tenant_id),
        )
        self.conn.execute("RESET ROLE")
        decisions = self.conn.execute(
            sql.SQL("""
                SELECT decision FROM {}.consent_events
                WHERE user_id=%s
            """).format(schema),
            (self.user_id,),
        ).fetchall()
        # Both append-only decisions must be present. Their decided_at values
        # may be identical within one transaction, so row order is undefined.
        self.assertCountEqual([row[0] for row in decisions],["granted","revoked"])

    def test_user_deletion_can_cascade_cleanup_consent_personal_data(self):
        self.conn.execute(
            """
            INSERT INTO consent_events
                (id,user_id,tenant_id,purpose,policy_version,decision,source)
            VALUES (%s,%s,%s,'career_data_processing','v1','granted','android')
            """,
            (uuid.uuid4(),self.user_id,self.tenant_id),
        )
        self.conn.commit()
        self.conn.execute("DELETE FROM app_users WHERE id=%s",(self.user_id,))
        remaining = self.conn.execute(
            "SELECT count(*) FROM consent_events WHERE user_id=%s",
            (self.user_id,),
        ).fetchone()[0]
        self.assertEqual(remaining,0)


if __name__ == "__main__":
    unittest.main()
