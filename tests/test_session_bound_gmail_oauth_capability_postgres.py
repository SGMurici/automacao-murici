"""Real-role PostgreSQL tests for the session-bound Gmail OAuth capability.

The migration is applied in a disposable schema inside one transaction. The
runtime executor is SET ROLE'd and receives EXECUTE only on the fixed-purpose
wrapper; it cannot call the internal resolver or read/write protected tables.
"""
import hashlib
import os
import unittest
import uuid
from pathlib import Path

import psycopg
from psycopg import sql


DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "migrations" / "0038_google_gmail_session_bound_oauth_capability.sql"


@unittest.skipUnless(DATABASE_URL, "TEST_DATABASE_URL não configurado")
class SessionBoundGmailOAuthCapabilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = "gmail_capability_" + uuid.uuid4().hex
        cls.conn = psycopg.connect(DATABASE_URL)
        cls.owner_role = "kappa_oauth_capability_owner"
        cls.executor_role = "kappa_api_oauth_executor"

        cls.conn.execute(
            f"CREATE ROLE {cls.owner_role} NOLOGIN NOSUPERUSER NOCREATEDB "
            "NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"
        )
        cls.conn.execute(
            f"CREATE ROLE {cls.executor_role} NOLOGIN NOSUPERUSER NOCREATEDB "
            "NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"
        )
        cls.conn.execute(
            sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(cls.schema))
        )
        cls.conn.execute(
            sql.SQL("GRANT USAGE ON SCHEMA {} TO {}, {}").format(
                sql.Identifier(cls.schema),
                sql.Identifier(cls.owner_role),
                sql.Identifier(cls.executor_role),
            )
        )

        schema = sql.Identifier(cls.schema)
        cls.conn.execute(sql.SQL("""
            CREATE TABLE {}.app_users (
                id uuid PRIMARY KEY,
                status text NOT NULL,
                deleted_at timestamptz
            )
        """).format(schema))
        cls.conn.execute(sql.SQL("""
            CREATE TABLE {}.auth_sessions (
                token_hash char(64) PRIMARY KEY,
                user_id uuid NOT NULL,
                authenticated_at timestamptz NOT NULL,
                expires_at timestamptz NOT NULL,
                revoked_at timestamptz
            )
        """).format(schema))
        cls.conn.execute(sql.SQL("""
            CREATE TABLE {}.tenants (
                id uuid PRIMARY KEY
            )
        """).format(schema))
        cls.conn.execute(sql.SQL("""
            CREATE TABLE {}.tenant_memberships (
                tenant_id uuid NOT NULL REFERENCES {}.tenants(id) ON DELETE CASCADE,
                user_id uuid NOT NULL REFERENCES {}.app_users(id) ON DELETE CASCADE,
                role varchar(20) NOT NULL,
                status text NOT NULL,
                PRIMARY KEY (tenant_id, user_id)
            )
        """).format(schema, schema, schema))
        cls.conn.execute(sql.SQL("""
            CREATE TABLE {}.client_google_oauth_states (
                state_hash char(64) PRIMARY KEY,
                user_id uuid NOT NULL REFERENCES {}.app_users(id) ON DELETE CASCADE,
                tenant_id uuid NOT NULL REFERENCES {}.tenants(id) ON DELETE CASCADE,
                purpose varchar(24) NOT NULL CHECK (purpose IN ('gmail_read','gmail_send')),
                pkce_verifier_ciphertext bytea,
                created_at timestamptz NOT NULL DEFAULT NOW(),
                expires_at timestamptz NOT NULL,
                consumed_at timestamptz,
                CONSTRAINT client_google_oauth_state_expiry CHECK (expires_at > created_at),
                CONSTRAINT client_google_oauth_state_membership
                    FOREIGN KEY (tenant_id,user_id)
                    REFERENCES {}.tenant_memberships(tenant_id,user_id) ON DELETE CASCADE
            )
        """).format(schema, schema, schema, schema))
        cls.conn.execute(sql.SQL("""
            CREATE INDEX idx_client_google_oauth_state_expiry
                ON {}.client_google_oauth_states (expires_at)
        """).format(schema))

        # Model the legacy GUC-based function so the migration must revoke it.
        cls.conn.execute(sql.SQL("""
            CREATE FUNCTION {}.kappa_create_google_oauth_state(
                text, uuid, uuid, text, bytea, integer
            ) RETURNS boolean LANGUAGE sql AS 'SELECT false'
        """).format(schema))
        cls.conn.execute(sql.SQL(
            "GRANT EXECUTE ON FUNCTION {}.kappa_create_google_oauth_state(text,uuid,uuid,text,bytea,integer) TO {}"
        ).format(schema, sql.Identifier(cls.executor_role)))

        source = MIGRATION.read_text(encoding="utf-8")
        source = source.replace("public.", f'"{cls.schema}".')
        source = source.replace("SCHEMA public", f'SCHEMA "{cls.schema}"')
        cls.conn.execute(source, prepare=False)

    @classmethod
    def tearDownClass(cls):
        cls.conn.rollback()
        cls.conn.close()

    def setUp(self):
        self.conn.execute("SAVEPOINT test_case")
        self.user_id = uuid.uuid4()
        self.tenant_id = uuid.uuid4()
        self.other_user_id = uuid.uuid4()
        self.other_tenant_id = uuid.uuid4()
        self.raw_token = "bearer-session-" + uuid.uuid4().hex + uuid.uuid4().hex
        self.token_hash = hashlib.sha256(self.raw_token.encode("utf-8")).hexdigest()
        self.conn.execute(
            sql.SQL("INSERT INTO {}.app_users (id,status) VALUES (%s,'active')").format(
                sql.Identifier(self.schema)
            ),
            (self.user_id,),
        )
        self.conn.execute(
            sql.SQL("INSERT INTO {}.app_users (id,status) VALUES (%s,'active')").format(
                sql.Identifier(self.schema)
            ),
            (self.other_user_id,),
        )
        self.conn.execute(
            sql.SQL("INSERT INTO {}.tenants (id) VALUES (%s),(%s)").format(
                sql.Identifier(self.schema)
            ),
            (self.tenant_id, self.other_tenant_id),
        )
        self.conn.execute(
            sql.SQL("""
                INSERT INTO {}.tenant_memberships (tenant_id,user_id,role,status)
                VALUES (%s,%s,'owner','active'), (%s,%s,'owner','active')
            """).format(sql.Identifier(self.schema)),
            (self.tenant_id, self.user_id, self.other_tenant_id, self.other_user_id),
        )
        self.conn.execute(
            sql.SQL("""
                INSERT INTO {}.auth_sessions
                    (token_hash,user_id,authenticated_at,expires_at)
                VALUES (%s,%s,NOW(),NOW() + INTERVAL '1 hour')
            """).format(sql.Identifier(self.schema)),
            (self.token_hash, self.user_id),
        )

    def tearDown(self):
        self.conn.execute("ROLLBACK TO SAVEPOINT test_case")
        self.conn.execute("RELEASE SAVEPOINT test_case")

    def _call_as_executor(self, state_hash, tenant_id=None):
        self.conn.execute(f"SET ROLE {self.executor_role}")
        self.conn.execute(
            "SELECT set_config('app.user_id', %s, true), "
            "set_config('app.tenant_id', %s, true), "
            "set_config('app.actor_role', 'owner', true)",
            (str(self.other_user_id), str(self.other_tenant_id)),
        )
        return self.conn.execute(
            sql.SQL("""
                SELECT {}.kappa_create_google_gmail_oauth_state_for_session(
                    %s,%s,%s,%s,600
                )
            """).format(sql.Identifier(self.schema)),
            (
                self.token_hash,
                tenant_id or self.tenant_id,
                state_hash,
                b"encrypted-pkce-verifier",
            ),
        ).fetchone()[0]

    def test_valid_session_creates_gmail_read_state_despite_forged_gucs(self):
        state_hash = hashlib.sha256(b"state-one").hexdigest()
        self.assertTrue(self._call_as_executor(state_hash))
        self.conn.execute("RESET ROLE")
        row = self.conn.execute(
            sql.SQL("""
                SELECT user_id,tenant_id,purpose,pkce_verifier_ciphertext
                FROM {}.client_google_oauth_states WHERE state_hash=%s
            """).format(sql.Identifier(self.schema)),
            (state_hash,),
        ).fetchone()
        self.assertEqual(row, (
            self.user_id, self.tenant_id, "gmail_read", b"encrypted-pkce-verifier"
        ))

    def test_cross_tenant_session_is_denied_even_when_gucs_claim_other_user(self):
        self.conn.execute("SAVEPOINT denied")
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.RaiseException):
            self.conn.execute(
                sql.SQL("""
                    SELECT {}.kappa_create_google_gmail_oauth_state_for_session(
                        %s,%s,%s,%s,600
                    )
                """).format(sql.Identifier(self.schema)),
                (
                    self.token_hash,
                    self.other_tenant_id,
                    hashlib.sha256(b"cross-tenant").hexdigest(),
                    b"encrypted-pkce-verifier",
                ),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT denied")
        self.conn.execute("RELEASE SAVEPOINT denied")

    def test_stale_revoked_and_expired_sessions_are_denied(self):
        self.conn.execute(
            sql.SQL("UPDATE {}.auth_sessions SET authenticated_at=NOW()-INTERVAL '16 minutes' WHERE token_hash=%s").format(
                sql.Identifier(self.schema)
            ),
            (self.token_hash,),
        )
        self.conn.execute("SAVEPOINT stale")
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.RaiseException):
            self.conn.execute(
                sql.SQL("""
                    SELECT {}.kappa_create_google_gmail_oauth_state_for_session(
                        %s,%s,%s,%s,600
                    )
                """).format(sql.Identifier(self.schema)),
                (self.token_hash,self.tenant_id,hashlib.sha256(b"stale").hexdigest(),b"pkce"),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT stale")
        self.conn.execute("RELEASE SAVEPOINT stale")

        self.conn.execute(
            sql.SQL("UPDATE {}.auth_sessions SET authenticated_at=NOW(), revoked_at=NOW() WHERE token_hash=%s").format(
                sql.Identifier(self.schema)
            ),
            (self.token_hash,),
        )
        self.conn.execute("SAVEPOINT revoked")
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.RaiseException):
            self.conn.execute(
                sql.SQL("""
                    SELECT {}.kappa_create_google_gmail_oauth_state_for_session(
                        %s,%s,%s,%s,600
                    )
                """).format(sql.Identifier(self.schema)),
                (self.token_hash,self.tenant_id,hashlib.sha256(b"revoked").hexdigest(),b"pkce"),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT revoked")
        self.conn.execute("RELEASE SAVEPOINT revoked")

    def test_expired_session_is_denied(self):
        self.conn.execute(
            sql.SQL("UPDATE {}.auth_sessions SET expires_at=NOW()-INTERVAL '1 second' WHERE token_hash=%s").format(
                sql.Identifier(self.schema)
            ),
            (self.token_hash,),
        )
        self.conn.execute("SAVEPOINT expired")
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.RaiseException):
            self.conn.execute(
                sql.SQL("""
                    SELECT {}.kappa_create_google_gmail_oauth_state_for_session(
                        %s,%s,%s,%s,600
                    )
                """).format(sql.Identifier(self.schema)),
                (self.token_hash,self.tenant_id,hashlib.sha256(b"expired").hexdigest(),b"pkce"),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT expired")
        self.conn.execute("RELEASE SAVEPOINT expired")

    def test_executor_cannot_call_internal_helper_or_access_tables(self):
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            self.conn.execute(
                sql.SQL("SELECT * FROM {}.kappa_resolve_session_tenant_context(%s,%s,true)").format(
                    sql.Identifier(self.schema)
                ),
                (self.token_hash,self.tenant_id),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT test_case")
        self.conn.execute("SAVEPOINT after_helper_denial")
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            self.conn.execute(
                sql.SQL("SELECT token_hash FROM {}.auth_sessions LIMIT 1").format(
                    sql.Identifier(self.schema)
                )
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT after_helper_denial")
        self.conn.execute("SAVEPOINT after_select_denial")
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            self.conn.execute(
                sql.SQL("""
                    INSERT INTO {}.client_google_oauth_states
                        (state_hash,user_id,tenant_id,purpose,pkce_verifier_ciphertext,expires_at)
                    VALUES (%s,%s,%s,'gmail_read',%s,NOW()+INTERVAL '5 minutes')
                """).format(sql.Identifier(self.schema)),
                (hashlib.sha256(b"direct").hexdigest(),self.user_id,self.tenant_id,b"pkce"),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT after_select_denial")

    def test_legacy_guc_state_creator_is_revoked_for_executor(self):
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            self.conn.execute(
                sql.SQL("""
                    SELECT {}.kappa_create_google_oauth_state(
                        %s,%s,%s,%s,%s,600
                    )
                """).format(sql.Identifier(self.schema)),
                (
                    hashlib.sha256(b"legacy").hexdigest(),
                    self.user_id,
                    self.tenant_id,
                    "gmail_read",
                    b"pkce",
                ),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT test_case")


if __name__ == "__main__":
    unittest.main()
