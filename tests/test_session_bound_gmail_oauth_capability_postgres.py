def _ensure_role(conn, name, attributes):
    exists = conn.execute(
        "SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=%s", (name,)
    ).fetchone()
    if exists:
        return False
    conn.execute(
        sql.SQL("CREATE ROLE {} " + attributes).format(sql.Identifier(name))
    )
    return True


"""Real-role PostgreSQL tests for the session-bound Gmail OAuth capability.

The migration is applied in a disposable schema inside one transaction. The
runtime executor is SET ROLE'd and receives EXECUTE only on the fixed-purpose
wrapper; it cannot call the internal resolver or read/write protected tables.
"""
import hashlib
import os
import unittest
import threading
import uuid
from pathlib import Path

import psycopg
from psycopg import sql


DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS = (
    ROOT / "migrations" / "0038_google_gmail_session_bound_oauth_capability.sql",
    ROOT / "migrations" / "0039_google_gmail_session_bound_ticket_consumption.sql",
    ROOT / "migrations" / "0040_google_gmail_oauth_callback_completion.sql",
    ROOT / "migrations" / "0041_google_gmail_session_bound_connection_management.sql",
    ROOT / "migrations" / "0042_google_gmail_worker_lease_token_capability.sql",
    ROOT / "migrations" / "0043_google_gmail_refresh_lease_capability.sql",
    ROOT / "migrations" / "0044_google_gmail_oauth_completion_event_outbox.sql",
    ROOT / "migrations" / "0045_consent_events_append_only.sql",
    ROOT / "migrations" / "0046_gmail_processing_consent_gate.sql",
    ROOT / "migrations" / "0047_gmail_aggregate_sync_summary.sql",
    ROOT / "migrations" / "0048_gmail_summary_retention_and_legacy_oauth_acl_hardening.sql",
    ROOT / "migrations" / "0049_gmail_oauth_consent_atomicity.sql",
)


@unittest.skipUnless(DATABASE_URL, "TEST_DATABASE_URL não configurado")
class SessionBoundGmailOAuthCapabilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = "gmail_capability_" + uuid.uuid4().hex
        cls.conn = psycopg.connect(
            DATABASE_URL, application_name="kappa_gmail_oauth_capability_setup"
        )
        # Keep role-catalog setup fail-fast in CI and expose lock contention.
        cls.conn.execute("SET statement_timeout = '30s'")
        cls.conn.execute("SET lock_timeout = '10s'")
        cls.owner_role = "kappa_oauth_capability_owner"
        cls.executor_role = "kappa_api_oauth_executor"
        cls.created_roles = []
        for role in (
            cls.owner_role, cls.executor_role,
            "kappa_event_worker_executor",
            "kappa_event_gmail_integrations_executor",
        ):
            if _ensure_role(
                cls.conn, role,
                "NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS",
            ):
                cls.created_roles.append(role)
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
            CREATE TABLE {}.consent_events (
                id uuid PRIMARY KEY,
                user_id uuid NOT NULL REFERENCES {}.app_users(id) ON DELETE CASCADE,
                tenant_id uuid REFERENCES {}.tenants(id) ON DELETE SET NULL,
                purpose varchar(80) NOT NULL,
                policy_version varchar(40) NOT NULL,
                decision varchar(12) NOT NULL CHECK (decision IN ('granted','denied','revoked')),
                source varchar(30) NOT NULL,
                decided_at timestamptz NOT NULL DEFAULT NOW(),
                metadata jsonb NOT NULL DEFAULT '{{}}'::jsonb
            )
        """).format(schema, schema, schema))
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

        cls.conn.execute(sql.SQL("""
            CREATE TABLE {}.external_connections (
                id uuid PRIMARY KEY,
                user_id uuid NOT NULL REFERENCES {}.app_users(id) ON DELETE CASCADE,
                tenant_id uuid NOT NULL REFERENCES {}.tenants(id) ON DELETE CASCADE,
                provider varchar(30) NOT NULL,
                external_account_id varchar(255) NOT NULL,
                account_label varchar(160),
                granted_scopes text[] NOT NULL DEFAULT ARRAY[]::text[],
                access_token_ciphertext bytea,
                refresh_token_ciphertext bytea,
                token_expires_at timestamptz,
                status varchar(40) NOT NULL DEFAULT 'active'
                    CHECK (status IN ('active','expired','revoked','reauthorization_required')),
                created_at timestamptz NOT NULL DEFAULT NOW(),
                updated_at timestamptz NOT NULL DEFAULT NOW(),
                revoked_at timestamptz,
                connection_purpose varchar(24),
                CONSTRAINT external_connections_connection_purpose_scope CHECK (
                    (provider='google_gmail' AND connection_purpose IN ('gmail_read','gmail_send'))
                    OR (provider<>'google_gmail' AND connection_purpose IS NULL)
                ),
                CONSTRAINT external_connections_owner_membership
                    FOREIGN KEY (tenant_id,user_id)
                    REFERENCES {}.tenant_memberships(tenant_id,user_id) ON DELETE CASCADE
            )
        """).format(schema, schema, schema, schema))
        cls.conn.execute(sql.SQL("""
            CREATE UNIQUE INDEX uq_external_connections_gmail_purpose
                ON {}.external_connections(tenant_id,provider,external_account_id,connection_purpose)
                WHERE provider='google_gmail'
        """).format(schema))
        cls.conn.execute(sql.SQL("""
            CREATE UNIQUE INDEX uq_external_connections_id_tenant_user_provider_purpose
                ON {}.external_connections(id,tenant_id,user_id,provider,connection_purpose)
        """).format(schema))
        cls.conn.execute(sql.SQL("""
            CREATE TABLE {}.kappa_domain_events (
                id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
                tenant_id uuid NOT NULL,
                event_type varchar(100) NOT NULL,
                payload jsonb NOT NULL,
                idempotency_key varchar(160) NOT NULL,
                occurred_at timestamptz NOT NULL DEFAULT NOW(),
                created_at timestamptz NOT NULL DEFAULT NOW(),
                CONSTRAINT kappa_domain_events_idempotency_unique
                    UNIQUE (tenant_id,idempotency_key)
            )
        """).format(schema))
        cls.conn.execute(sql.SQL("""
            CREATE TABLE {}.kappa_event_deliveries (
                id bigserial PRIMARY KEY,
                event_id uuid NOT NULL REFERENCES {}.kappa_domain_events(id) ON DELETE CASCADE,
                consumer_key varchar(40) NOT NULL,
                status varchar(20) NOT NULL DEFAULT 'pending',
                attempts integer NOT NULL DEFAULT 0,
                available_at timestamptz NOT NULL DEFAULT NOW(),
                lease_token uuid,
                lease_expires_at timestamptz,
                last_error_code varchar(60),
                created_at timestamptz NOT NULL DEFAULT NOW(),
                updated_at timestamptz NOT NULL DEFAULT NOW(),
                delivered_at timestamptz,
                CONSTRAINT kappa_event_deliveries_consumer_unique
                    UNIQUE (event_id,consumer_key)
            )
        """).format(schema, schema))
        cls.conn.execute(sql.SQL("""
            GRANT USAGE ON SCHEMA {} TO kappa_event_worker_executor,
                kappa_event_gmail_integrations_executor
        """).format(schema))

        cls.conn.execute(sql.SQL("""
            CREATE TABLE {}.client_google_oauth_tickets (
                ticket_hash char(64) PRIMARY KEY,
                user_id uuid NOT NULL REFERENCES {}.app_users(id) ON DELETE CASCADE,
                tenant_id uuid NOT NULL REFERENCES {}.tenants(id) ON DELETE CASCADE,
                purpose varchar(24) NOT NULL CHECK (purpose IN ('gmail_read','gmail_send')),
                created_at timestamptz NOT NULL DEFAULT NOW(),
                expires_at timestamptz NOT NULL,
                consumed_at timestamptz,
                external_connection_id uuid,
                external_provider varchar(30) NOT NULL DEFAULT 'google_gmail',
                CONSTRAINT client_google_oauth_ticket_expiry CHECK (expires_at > created_at),
                CONSTRAINT client_google_oauth_ticket_provider_check CHECK (external_provider='google_gmail'),
                CONSTRAINT client_google_oauth_ticket_membership
                    FOREIGN KEY (tenant_id,user_id)
                    REFERENCES {}.tenant_memberships(tenant_id,user_id) ON DELETE CASCADE,
                CONSTRAINT client_google_oauth_ticket_connection_owner_provider_purpose_fk
                    FOREIGN KEY (external_connection_id,tenant_id,user_id,external_provider,purpose)
                    REFERENCES {}.external_connections(id,tenant_id,user_id,provider,connection_purpose)
                    ON DELETE CASCADE
            )
        """).format(schema, schema, schema, schema, schema))
        cls.conn.execute(sql.SQL("""
            CREATE INDEX idx_client_google_oauth_ticket_expiry
                ON {}.client_google_oauth_tickets(expires_at)
        """).format(schema))

        # Model the legacy GUC-based function so the migration must revoke it.
        cls.conn.execute(sql.SQL("""
            CREATE FUNCTION {}.kappa_create_google_oauth_state(
                text, uuid, uuid, text, bytea, integer
            ) RETURNS boolean LANGUAGE sql AS 'SELECT false'
        """).format(schema))
        cls.conn.execute(sql.SQL("""
            CREATE FUNCTION {}.kappa_consume_google_oauth_ticket(
                text, uuid, uuid
            ) RETURNS TABLE(purpose varchar(24), external_connection_id uuid)
            LANGUAGE sql AS 'SELECT NULL::varchar(24), NULL::uuid WHERE false'
        """).format(schema))
        cls.conn.execute(sql.SQL("""
            CREATE FUNCTION {}.kappa_consume_google_oauth_state(text)
            RETURNS TABLE(
                user_id uuid, tenant_id uuid, purpose varchar(24),
                pkce_verifier_ciphertext bytea
            )
            LANGUAGE sql AS
                'SELECT NULL::uuid,NULL::uuid,NULL::varchar(24),NULL::bytea WHERE false'
        """).format(schema))
        cls.conn.execute(sql.SQL(
            "GRANT EXECUTE ON FUNCTION {}.kappa_create_google_oauth_state(text,uuid,uuid,text,bytea,integer) TO {}"
        ).format(schema, sql.Identifier(cls.executor_role)))
        cls.conn.execute(sql.SQL(
            "GRANT EXECUTE ON FUNCTION {}.kappa_consume_google_oauth_ticket(text,uuid,uuid) TO {}"
        ).format(schema, sql.Identifier(cls.executor_role)))
        cls.conn.execute(sql.SQL(
            "GRANT EXECUTE ON FUNCTION {}.kappa_consume_google_oauth_state(text) TO {}"
        ).format(schema, sql.Identifier(cls.executor_role)))

        for migration in MIGRATIONS:
            source = migration.read_text(encoding="utf-8")
            source = source.replace("public.", f'"{cls.schema}".')
            source = source.replace("SCHEMA public", f'SCHEMA "{cls.schema}"')
            cls.conn.execute(source, prepare=False)

        cls.gmail_runtime_role = "kappa_gmail_integrations_runtime_login"
        cls.gmail_runtime_password = "kappa-test-gmail-runtime-only"
        if _ensure_role(
            cls.conn, cls.gmail_runtime_role,
            "LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS",
        ):
            cls.created_roles.append(cls.gmail_runtime_role)
        cls.conn.execute(
            sql.SQL(
                "ALTER ROLE {} LOGIN INHERIT NOSUPERUSER NOCREATEDB "
                "NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}"
            ).format(
                sql.Identifier(cls.gmail_runtime_role),
                sql.Literal(cls.gmail_runtime_password),
            )
        )
        # The shared disposable database may already contain this canonical role.
        # Reset its memberships so this test validates one exact capability contract.
        granted_roles = cls.conn.execute(
            """
            SELECT granted.rolname
              FROM pg_catalog.pg_auth_members membership
              JOIN pg_catalog.pg_roles granted ON granted.oid=membership.roleid
              JOIN pg_catalog.pg_roles member ON member.oid=membership.member
             WHERE member.rolname=%s
            """,
            (cls.gmail_runtime_role,),
        ).fetchall()
        for (granted_role,) in granted_roles:
            cls.conn.execute(
                sql.SQL("REVOKE {} FROM {}").format(
                    sql.Identifier(granted_role), sql.Identifier(cls.gmail_runtime_role)
                )
            )
        runtime_members = cls.conn.execute(
            """
            SELECT member.rolname
              FROM pg_catalog.pg_auth_members membership
              JOIN pg_catalog.pg_roles granted ON granted.oid=membership.roleid
              JOIN pg_catalog.pg_roles member ON member.oid=membership.member
             WHERE granted.rolname=%s
            """,
            (cls.gmail_runtime_role,),
        ).fetchall()
        for (member_role,) in runtime_members:
            cls.conn.execute(
                sql.SQL("REVOKE {} FROM {}").format(
                    sql.Identifier(cls.gmail_runtime_role), sql.Identifier(member_role)
                )
            )
        cls.conn.execute(
            sql.SQL(
                "GRANT kappa_event_gmail_integrations_executor TO {} "
                "WITH INHERIT TRUE, SET FALSE, ADMIN FALSE"
            ).format(sql.Identifier(cls.gmail_runtime_role))
        )
        # Neon grants its administrative owner role to LOGIN roles with
        # ADMIN OPTION but without INHERIT/SET. The worker must allow only
        # this exact platform-managed membership, not arbitrary members.
        if _ensure_role(cls.conn, "neondb_owner", "NOLOGIN"):
            cls.created_roles.append("neondb_owner")
        cls.conn.execute(
            sql.SQL(
                "GRANT {} TO neondb_owner WITH INHERIT FALSE, SET FALSE, ADMIN TRUE"
            ).format(sql.Identifier(cls.gmail_runtime_role))
        )
        cls.conn.commit()
        cls.gmail_runtime_conninfo = psycopg.conninfo.make_conninfo(
            DATABASE_URL,
            user=cls.gmail_runtime_role,
            password=cls.gmail_runtime_password,
        )

    @classmethod
    def tearDownClass(cls):
        try:
            cls.conn.execute(
                sql.SQL("REVOKE kappa_event_gmail_integrations_executor FROM {}").format(
                    sql.Identifier(cls.gmail_runtime_role)
                )
            )
            cls.conn.execute(
                sql.SQL("REVOKE {} FROM neondb_owner").format(
                    sql.Identifier(cls.gmail_runtime_role)
                )
            )
            cls.conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(
                sql.Identifier(cls.schema)
            ))
            for role in reversed(cls.created_roles):
                cls.conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(
                    sql.Identifier(role)
                ))
            cls.conn.commit()
        finally:
            cls.conn.close()

    def setUp(self):
        self._committed_for_concurrency = False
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

        self.connection_id = uuid.uuid4()
        self.ticket_hash = hashlib.sha256(
            ("gmail-ticket-" + uuid.uuid4().hex).encode("utf-8")
        ).hexdigest()
        self.conn.execute(
            sql.SQL("""
                INSERT INTO {}.external_connections
                    (id,user_id,tenant_id,provider,external_account_id,account_label,
                     granted_scopes,access_token_ciphertext,refresh_token_ciphertext,
                     token_expires_at,status,connection_purpose)
                VALUES (%s,%s,%s,'google_gmail','google-subject-1','Murici Gmail',
                        ARRAY['https://www.googleapis.com/auth/gmail.readonly']::text[],
                        %s,%s,NOW()+INTERVAL '1 hour','active','gmail_read')
            """).format(sql.Identifier(self.schema)),
            (self.connection_id,self.user_id,self.tenant_id,b"access-cipher",b"refresh-cipher"),
        )
        self.conn.execute(
            sql.SQL("""
                INSERT INTO {}.client_google_oauth_tickets
                    (ticket_hash,user_id,tenant_id,purpose,external_connection_id,expires_at)
                VALUES (%s,%s,%s,'gmail_read',%s,NOW()+INTERVAL '10 minutes')
            """).format(sql.Identifier(self.schema)),
            (self.ticket_hash,self.user_id,self.tenant_id,self.connection_id),
        )

    def tearDown(self):
        self.conn.execute("ROLLBACK TO SAVEPOINT test_case")
        self.conn.execute("RELEASE SAVEPOINT test_case")
        if self._committed_for_concurrency:
            # The concurrency test commits its fixtures so independent sessions
            # can observe them. Remove all event/OAuth dependents before deleting
            # the fixture users and tenants; the rest of the suite assumes an
            # empty event bus at the start of each savepoint.
            self.conn.execute(
                sql.SQL("""
                    DELETE FROM {}.kappa_event_deliveries AS d
                     USING {}.kappa_domain_events AS e
                     WHERE d.event_id=e.id AND e.tenant_id=%s
                """).format(sql.Identifier(self.schema),sql.Identifier(self.schema)),
                (self.tenant_id,),
            )
            self.conn.execute(
                sql.SQL("DELETE FROM {}.kappa_domain_events WHERE tenant_id=%s").format(
                    sql.Identifier(self.schema)
                ),
                (self.tenant_id,),
            )
            self.conn.execute(
                sql.SQL("DELETE FROM {}.client_google_oauth_tickets WHERE user_id=%s").format(
                    sql.Identifier(self.schema)
                ),
                (self.user_id,),
            )
            self.conn.execute(
                sql.SQL("""
                    DELETE FROM {}.gmail_sync_summaries
                     WHERE external_connection_id IN (
                         SELECT id FROM {}.external_connections WHERE user_id=%s
                     )
                """).format(sql.Identifier(self.schema),sql.Identifier(self.schema)),
                (self.user_id,),
            )
            self.conn.execute(
                sql.SQL("DELETE FROM {}.external_connections WHERE user_id=%s").format(
                    sql.Identifier(self.schema)
                ),
                (self.user_id,),
            )
            self.conn.execute(
                sql.SQL("DELETE FROM {}.client_google_oauth_states WHERE user_id=%s").format(
                    sql.Identifier(self.schema)
                ),
                (self.user_id,),
            )
            self.conn.execute(
                sql.SQL("DELETE FROM {}.app_users WHERE id IN (%s,%s)").format(
                    sql.Identifier(self.schema)
                ),
                (self.user_id,self.other_user_id),
            )
            self.conn.execute(
                sql.SQL("DELETE FROM {}.tenants WHERE id IN (%s,%s)").format(
                    sql.Identifier(self.schema)
                ),
                (self.tenant_id,self.other_tenant_id),
            )
            self.conn.commit()

    def _grant_gmail_processing_consent(self):
        self.consent_sequence = self.conn.execute(
            sql.SQL("""
                INSERT INTO {}.consent_events
                    (id,user_id,tenant_id,purpose,policy_version,decision,source,decided_at,metadata)
                VALUES (%s,%s,%s,'gmail_message_processing',
                        'gmail-message-processing-v1','granted','test_fixture',NOW(),'{{}}'::jsonb)
                RETURNING event_sequence
            """).format(sql.Identifier(self.schema)),
            (uuid.uuid4(), self.user_id, self.tenant_id),
        ).fetchone()[0]
        return self.consent_sequence

    def _store_test_gmail_summary(self, delivery_id, lease_token):
        summary = {
            "total": 1,
            "categories": {"entrevista": 1},
            "priorities": {"alta": 1},
            "unclassified_signals": {},
        }
        self.conn.execute("SET ROLE kappa_event_gmail_integrations_executor")
        stored = self.conn.execute(
            sql.SQL("""
                SELECT {}.kappa_store_gmail_sync_summary_for_delivery(
                    %s,%s,%s,%s,%s::jsonb
                )
            """).format(sql.Identifier(self.schema)),
            (delivery_id, lease_token, self.connection_id, 1, __import__("json").dumps(summary)),
        ).fetchone()[0]
        self.conn.execute("RESET ROLE")
        return stored, summary

    def _create_gmail_processing_delivery(self):
        consent = self._call_as_api_executor(
            "kappa_record_gmail_processing_consent_for_session",
            (self.token_hash, self.tenant_id, "granted"),
        )
        delivery_id = self.conn.execute(
            sql.SQL("SELECT id FROM {}.kappa_event_deliveries").format(
                sql.Identifier(self.schema)
            )
        ).fetchone()[0]
        lease_token = uuid.uuid4()
        self.conn.execute(
            sql.SQL("""
                UPDATE {}.kappa_event_deliveries
                   SET status='processing',attempts=1,lease_token=%s,
                       lease_expires_at=NOW()+INTERVAL '5 minutes'
                 WHERE id=%s
            """).format(sql.Identifier(self.schema)),
            (lease_token, delivery_id),
        )
        return delivery_id, lease_token, consent[2]

    def _call_as_api_executor(self, function_name, params):
        self.conn.execute(f"SET ROLE {self.executor_role}")
        row = self.conn.execute(
            sql.SQL("SELECT * FROM {}." + function_name + "(%s,%s" +
                    (",%s" if len(params) == 3 else "") + ")").format(
                sql.Identifier(self.schema)
            ),
            params,
        ).fetchone()
        self.conn.execute("RESET ROLE")
        return row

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


    def test_gmail_processing_consent_defaults_to_denied(self):
        row = self._call_as_api_executor(
            "kappa_read_gmail_processing_consent_for_session",
            (self.token_hash, self.tenant_id),
        )
        self.assertEqual(row[0:2], (True, False))
        self.assertIsNone(row[2])
        self.assertIsNone(row[3])
        self.assertIsNone(row[4])

    def test_explicit_gmail_consent_grant_appends_and_enqueues(self):
        row = self._call_as_api_executor(
            "kappa_record_gmail_processing_consent_for_session",
            (self.token_hash, self.tenant_id, "granted"),
        )
        self.assertEqual(row[0:2], ("granted", "gmail-message-processing-v1"))
        self.assertEqual(row[4], 1)
        self.assertIsNotNone(row[2])

        status = self._call_as_api_executor(
            "kappa_read_gmail_processing_consent_for_session",
            (self.token_hash, self.tenant_id),
        )
        self.assertTrue(status[1])
        self.assertEqual(status[2], "granted")
        event = self.conn.execute(
            sql.SQL("SELECT event_type,payload,idempotency_key FROM {}.kappa_domain_events").format(
                sql.Identifier(self.schema)
            )
        ).fetchone()
        self.assertEqual(event[0], "gmail.connection.sync.requested")
        self.assertEqual(
            event[1],
            {"schema_version": 1, "external_connection_id": str(self.connection_id)},
        )
        self.assertEqual(
            event[2],
            "gmail-sync:" + str(self.connection_id) + ":" + str(row[2]),
        )

    def test_gmail_consent_revocation_appends_and_cancels_pending_delivery(self):
        granted = self._call_as_api_executor(
            "kappa_record_gmail_processing_consent_for_session",
            (self.token_hash, self.tenant_id, "granted"),
        )
        revoked = self._call_as_api_executor(
            "kappa_record_gmail_processing_consent_for_session",
            (self.token_hash, self.tenant_id, "revoked"),
        )
        self.assertGreater(revoked[2], granted[2])
        self.assertEqual(revoked[4], 1)
        status = self._call_as_api_executor(
            "kappa_read_gmail_processing_consent_for_session",
            (self.token_hash, self.tenant_id),
        )
        self.assertFalse(status[1])
        self.assertEqual(status[2], "revoked")
        delivery = self.conn.execute(
            sql.SQL("SELECT status,lease_token,lease_expires_at,last_error_code FROM {}.kappa_event_deliveries").format(
                sql.Identifier(self.schema)
            )
        ).fetchone()
        self.assertEqual(delivery, ("dead_letter", None, None, "consent_revoked"))

    def test_gmail_consent_cannot_be_recorded_for_another_tenant(self):
        self.conn.execute("SAVEPOINT cross_tenant_consent")
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.RaiseException):
            self.conn.execute(
                sql.SQL("""
                    SELECT * FROM {}.kappa_record_gmail_processing_consent_for_session(
                        %s,%s,'granted'
                    )
                """).format(sql.Identifier(self.schema)),
                (self.token_hash, self.other_tenant_id),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT cross_tenant_consent")
        self.conn.execute("RELEASE SAVEPOINT cross_tenant_consent")
        self.assertEqual(
            self.conn.execute(
                sql.SQL("SELECT count(*) FROM {}.consent_events").format(
                    sql.Identifier(self.schema)
                )
            ).fetchone()[0],
            0,
        )

    def test_oauth_ticket_completion_fails_closed_without_processing_consent(self):
        self.conn.execute("SAVEPOINT missing_gmail_consent")
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.RaiseException):
            self.conn.execute(
                sql.SQL("""
                    SELECT external_connection_id
                    FROM {}.kappa_consume_google_gmail_oauth_ticket_for_session(%s,%s,%s)
                """).format(sql.Identifier(self.schema)),
                (self.token_hash, self.tenant_id, self.ticket_hash),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT missing_gmail_consent")
        self.conn.execute("RELEASE SAVEPOINT missing_gmail_consent")
        self.assertIsNone(self.conn.execute(
            sql.SQL("SELECT consumed_at FROM {}.client_google_oauth_tickets WHERE ticket_hash=%s").format(
                sql.Identifier(self.schema)
            ),
            (self.ticket_hash,),
        ).fetchone()[0])
        self.assertEqual(self.conn.execute(
            sql.SQL("SELECT count(*) FROM {}.kappa_domain_events").format(
                sql.Identifier(self.schema)
            )
        ).fetchone()[0], 0)


    def test_gmail_worker_runtime_login_is_exact_restricted_principal(self):
        from gmail_event_worker_service import connect_worker

        neon_admin_membership = self.conn.execute("""
            SELECT member_role.rolname,m.inherit_option,m.set_option,m.admin_option
              FROM pg_catalog.pg_auth_members m
              JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member
              JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=m.roleid
             WHERE member_role.rolname='neondb_owner'
               AND granted_role.rolname=%s
        """, (self.gmail_runtime_role,)).fetchall()
        self.assertEqual(
            neon_admin_membership,
            [("neondb_owner",False,False,True)],
        )
        with connect_worker(self.gmail_runtime_conninfo, require_tls=False) as conn:
            row = conn.execute("SELECT session_user,current_user").fetchone()
        self.assertEqual(
            row,
            ("kappa_gmail_integrations_runtime_login",
             "kappa_gmail_integrations_runtime_login"),
        )

    def test_gmail_worker_rejects_escalating_neon_owner_membership_options(self):
        from gmail_event_worker_service import connect_worker

        with psycopg.connect(DATABASE_URL) as grant_conn:
            grant_conn.execute(
                sql.SQL(
                    "GRANT {} TO neondb_owner WITH INHERIT TRUE, SET TRUE, ADMIN TRUE"
                ).format(sql.Identifier(self.gmail_runtime_role))
            )
        try:
            with self.assertRaisesRegex(RuntimeError, "least-privilege"):
                connect_worker(self.gmail_runtime_conninfo, require_tls=False)
        finally:
            with psycopg.connect(DATABASE_URL) as grant_conn:
                grant_conn.execute(
                    sql.SQL(
                        "GRANT {} TO neondb_owner WITH INHERIT FALSE, SET FALSE, ADMIN TRUE"
                    ).format(sql.Identifier(self.gmail_runtime_role))
                )

    def test_gmail_worker_executor_stores_only_aggregate_summary_under_live_lease(self):
        delivery_id, lease_token, _ = self._create_gmail_processing_delivery()
        summary = {
            "total": 1,
            "categories": {"entrevista": 1},
            "priorities": {"alta": 1},
            "unclassified_signals": {},
        }
        self.conn.execute(f"SET ROLE kappa_event_gmail_integrations_executor")
        stored = self.conn.execute(
            sql.SQL("""
                SELECT {}.kappa_store_gmail_sync_summary_for_delivery(
                    %s,%s,%s,%s,%s::jsonb
                )
            """).format(sql.Identifier(self.schema)),
            (delivery_id, lease_token, self.connection_id, 1, __import__("json").dumps(summary)),
        ).fetchone()[0]
        self.conn.execute("RESET ROLE")
        self.assertTrue(stored)
        row = self.conn.execute(
            sql.SQL("""
                SELECT messages_scanned,summary,last_event_id
                  FROM {}.gmail_sync_summaries
                 WHERE external_connection_id=%s
            """).format(sql.Identifier(self.schema)),
            (self.connection_id,),
        ).fetchone()
        self.assertEqual(row[0], 1)
        self.assertEqual(row[1], summary)
        self.assertIsNotNone(row[2])

    def test_gmail_worker_rejects_summary_containing_message_content(self):
        delivery_id, lease_token, _ = self._create_gmail_processing_delivery()
        unsafe_summary = {
            "total": 1,
            "categories": {"entrevista": 1},
            "priorities": {"alta": 1},
            "unclassified_signals": {},
            "message_body": "private email body",
        }
        self.conn.execute("SET ROLE kappa_event_gmail_integrations_executor")
        stored = self.conn.execute(
            sql.SQL("""
                SELECT {}.kappa_store_gmail_sync_summary_for_delivery(
                    %s,%s,%s,%s,%s::jsonb
                )
            """).format(sql.Identifier(self.schema)),
            (delivery_id, lease_token, self.connection_id, 1, __import__("json").dumps(unsafe_summary)),
        ).fetchone()[0]
        self.conn.execute("RESET ROLE")
        self.assertFalse(stored)
        self.assertEqual(
            self.conn.execute(
                sql.SQL("SELECT count(*) FROM {}.gmail_sync_summaries").format(
                    sql.Identifier(self.schema)
                )
            ).fetchone()[0],
            0,
        )

    def test_api_reads_only_aggregate_summary_for_own_tenant(self):
        delivery_id, lease_token, _ = self._create_gmail_processing_delivery()
        summary = {
            "total": 1,
            "categories": {"entrevista": 1},
            "priorities": {"alta": 1},
            "unclassified_signals": {},
        }
        self.conn.execute("SET ROLE kappa_event_gmail_integrations_executor")
        self.conn.execute(
            sql.SQL("""
                SELECT {}.kappa_store_gmail_sync_summary_for_delivery(
                    %s,%s,%s,%s,%s::jsonb
                )
            """).format(sql.Identifier(self.schema)),
            (delivery_id, lease_token, self.connection_id, 1, __import__("json").dumps(summary)),
        )
        self.conn.execute("RESET ROLE")
        row = self._call_as_api_executor(
            "kappa_read_gmail_sync_summary_for_session",
            (self.token_hash, self.tenant_id, self.connection_id),
        )
        self.assertEqual(row[0], self.connection_id)
        self.assertEqual(row[1], 1)
        self.assertEqual(row[2], summary)

    def test_gmail_consent_revocation_purges_existing_summary(self):
        delivery_id, lease_token, _ = self._create_gmail_processing_delivery()
        summary = {
            "total": 1,
            "categories": {"entrevista": 1},
            "priorities": {"alta": 1},
            "unclassified_signals": {},
        }
        self.conn.execute("SET ROLE kappa_event_gmail_integrations_executor")
        self.conn.execute(
            sql.SQL("""
                SELECT {}.kappa_store_gmail_sync_summary_for_delivery(
                    %s,%s,%s,%s,%s::jsonb
                )
            """).format(sql.Identifier(self.schema)),
            (delivery_id, lease_token, self.connection_id, 1, __import__("json").dumps(summary)),
        )
        self.conn.execute("RESET ROLE")
        self._call_as_api_executor(
            "kappa_record_gmail_processing_consent_for_session",
            (self.token_hash, self.tenant_id, "revoked"),
        )
        self.assertEqual(
            self.conn.execute(
                sql.SQL("SELECT count(*) FROM {}.gmail_sync_summaries").format(
                    sql.Identifier(self.schema)
                )
            ).fetchone()[0],
            0,
        )


    def test_membership_deactivation_revokes_consent_and_purges_summary(self):
        delivery_id, lease_token, _ = self._create_gmail_processing_delivery()
        stored, _ = self._store_test_gmail_summary(delivery_id, lease_token)
        self.assertTrue(stored)
        self.conn.execute(
            sql.SQL("""
                UPDATE {}.tenant_memberships
                   SET status='inactive'
                 WHERE user_id=%s AND tenant_id=%s
            """).format(sql.Identifier(self.schema)),
            (self.user_id, self.tenant_id),
        )
        latest = self.conn.execute(
            sql.SQL("""
                SELECT decision,source FROM {}.consent_events
                 WHERE user_id=%s AND tenant_id=%s
                   AND purpose='gmail_message_processing'
                 ORDER BY event_sequence DESC LIMIT 1
            """).format(sql.Identifier(self.schema)),
            (self.user_id, self.tenant_id),
        ).fetchone()
        self.assertEqual(latest, ("revoked", "membership_revocation"))
        self.assertEqual(
            self.conn.execute(
                sql.SQL("SELECT count(*) FROM {}.gmail_sync_summaries").format(
                    sql.Identifier(self.schema)
                )
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.conn.execute(
                sql.SQL("SELECT status FROM {}.kappa_event_deliveries WHERE id=%s").format(
                    sql.Identifier(self.schema)
                ),
                (delivery_id,),
            ).fetchone()[0],
            "dead_letter",
        )

    def test_account_inactivation_revokes_consent_and_purges_summary(self):
        delivery_id, lease_token, _ = self._create_gmail_processing_delivery()
        stored, _ = self._store_test_gmail_summary(delivery_id, lease_token)
        self.assertTrue(stored)
        self.conn.execute(
            sql.SQL("UPDATE {}.app_users SET status='deletion_pending' WHERE id=%s").format(
                sql.Identifier(self.schema)
            ),
            (self.user_id,),
        )
        latest = self.conn.execute(
            sql.SQL("""
                SELECT decision,source FROM {}.consent_events
                 WHERE user_id=%s AND tenant_id=%s
                   AND purpose='gmail_message_processing'
                 ORDER BY event_sequence DESC LIMIT 1
            """).format(sql.Identifier(self.schema)),
            (self.user_id, self.tenant_id),
        ).fetchone()
        self.assertEqual(latest, ("revoked", "account_inactive"))
        self.assertEqual(
            self.conn.execute(
                sql.SQL("SELECT count(*) FROM {}.gmail_sync_summaries").format(
                    sql.Identifier(self.schema)
                )
            ).fetchone()[0],
            0,
        )

    def test_connection_deactivation_purges_aggregate_summary(self):
        delivery_id, lease_token, _ = self._create_gmail_processing_delivery()
        stored, _ = self._store_test_gmail_summary(delivery_id, lease_token)
        self.assertTrue(stored)
        self.conn.execute(
            sql.SQL("UPDATE {}.external_connections SET status='revoked' WHERE id=%s").format(
                sql.Identifier(self.schema)
            ),
            (self.connection_id,),
        )
        self.assertEqual(
            self.conn.execute(
                sql.SQL("SELECT count(*) FROM {}.gmail_sync_summaries").format(
                    sql.Identifier(self.schema)
                )
            ).fetchone()[0],
            0,
        )

    def test_google_disconnect_revokes_processing_consent_and_purges_summary(self):
        delivery_id, lease_token, _ = self._create_gmail_processing_delivery()
        stored, _ = self._store_test_gmail_summary(delivery_id, lease_token)
        self.assertTrue(stored)

        revoked = self._call_as_api_executor(
            "kappa_revoke_google_gmail_connection_for_session",
            (self.token_hash, self.tenant_id, self.connection_id),
        )
        self.assertTrue(revoked[0])
        latest = self.conn.execute(
            sql.SQL("""
                SELECT decision,source FROM {}.consent_events
                 WHERE user_id=%s AND tenant_id=%s
                   AND purpose='gmail_message_processing'
                 ORDER BY event_sequence DESC LIMIT 1
            """).format(sql.Identifier(self.schema)),
            (self.user_id,self.tenant_id),
        ).fetchone()
        self.assertEqual(latest,("revoked","google_disconnect"))
        self.assertEqual(
            self.conn.execute(
                sql.SQL("SELECT count(*) FROM {}.gmail_sync_summaries").format(
                    sql.Identifier(self.schema)
                )
            ).fetchone()[0],
            0,
        )
        connection = self.conn.execute(
            sql.SQL("SELECT status,access_token_ciphertext,refresh_token_ciphertext FROM {}.external_connections WHERE id=%s").format(
                sql.Identifier(self.schema)
            ),
            (self.connection_id,),
        ).fetchone()
        self.assertEqual(connection,("revoked",None,None))

    def test_summary_retention_is_90_days_and_manual_delete_is_session_bound(self):
        delivery_id, lease_token, _ = self._create_gmail_processing_delivery()
        stored, _ = self._store_test_gmail_summary(delivery_id, lease_token)
        self.assertTrue(stored)
        expiry = self.conn.execute(
            sql.SQL("SELECT expires_at-synced_at FROM {}.gmail_sync_summaries WHERE external_connection_id=%s").format(
                sql.Identifier(self.schema)
            ),
            (self.connection_id,),
        ).fetchone()[0]
        self.assertEqual(expiry.total_seconds(),90*24*60*60)

        deleted = self._call_as_api_executor(
            "kappa_delete_gmail_sync_summary_for_session",
            (self.token_hash,self.tenant_id,self.connection_id),
        )
        self.assertTrue(deleted[0])
        self.assertEqual(
            self.conn.execute(
                sql.SQL("SELECT count(*) FROM {}.gmail_sync_summaries").format(
                    sql.Identifier(self.schema)
                )
            ).fetchone()[0],
            0,
        )

    def test_worker_purges_expired_aggregate_summaries(self):
        delivery_id, lease_token, _ = self._create_gmail_processing_delivery()
        stored, _ = self._store_test_gmail_summary(delivery_id, lease_token)
        self.assertTrue(stored)
        self.conn.execute(
            sql.SQL("UPDATE {}.gmail_sync_summaries SET expires_at=NOW()-INTERVAL '1 second' WHERE external_connection_id=%s").format(
                sql.Identifier(self.schema)
            ),
            (self.connection_id,),
        )
        self.conn.execute("SET ROLE kappa_event_gmail_integrations_executor")
        deleted = self.conn.execute(
            sql.SQL("SELECT {}.kappa_purge_expired_gmail_sync_summaries()").format(
                sql.Identifier(self.schema)
            )
        ).fetchone()[0]
        self.conn.execute("RESET ROLE")
        self.assertEqual(deleted,1)
        self.assertEqual(
            self.conn.execute(
                sql.SQL("SELECT count(*) FROM {}.gmail_sync_summaries").format(
                    sql.Identifier(self.schema)
                )
            ).fetchone()[0],
            0,
        )

    def test_legacy_guc_oauth_capabilities_are_revoked_but_session_bound_remain(self):
        legacy_signatures = (
            f"{self.schema}.kappa_create_google_oauth_state(text,uuid,uuid,text,bytea,integer)",
            f"{self.schema}.kappa_consume_google_oauth_ticket(text,uuid,uuid)",
            f"{self.schema}.kappa_consume_google_oauth_state(text)",
        )
        for signature in legacy_signatures:
            allowed = self.conn.execute(
                "SELECT has_function_privilege(%s,%s,'EXECUTE')",
                (self.executor_role,signature),
            ).fetchone()[0]
            self.assertFalse(allowed,signature)

        secure_signature = (
            f"{self.schema}.kappa_create_google_gmail_oauth_state_for_session"
            "(text,uuid,text,bytea,integer)"
        )
        self.assertTrue(self.conn.execute(
            "SELECT has_function_privilege(%s,%s,'EXECUTE')",
            (self.executor_role,secure_signature),
        ).fetchone()[0])

    def test_worker_and_api_roles_have_no_direct_summary_table_access(self):
        self.conn.execute("SAVEPOINT summary_direct_access")
        for role in ("kappa_api_oauth_executor", "kappa_event_gmail_integrations_executor"):
            self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(role)))
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                self.conn.execute(
                    sql.SQL("SELECT count(*) FROM {}.gmail_sync_summaries").format(
                        sql.Identifier(self.schema)
                    )
                )
            self.conn.execute("ROLLBACK TO SAVEPOINT summary_direct_access")
            self.conn.execute("RELEASE SAVEPOINT summary_direct_access")
            self.conn.execute("SAVEPOINT summary_direct_access")
        self.conn.execute("ROLLBACK TO SAVEPOINT summary_direct_access")
        self.conn.execute("RELEASE SAVEPOINT summary_direct_access")

    def test_summary_store_denies_missing_consent(self):
        event_id = uuid.uuid4()
        lease_token = uuid.uuid4()
        delivery_id = self.conn.execute(
            sql.SQL("""
                INSERT INTO {}.kappa_domain_events
                    (id,tenant_id,event_type,payload,idempotency_key)
                VALUES (%s,%s,'gmail.connection.sync.requested',
                        %s::jsonb,%s)
                RETURNING id
            """).format(sql.Identifier(self.schema)),
            (
                event_id, self.tenant_id,
                __import__("json").dumps({
                    "schema_version": 1,
                    "external_connection_id": str(self.connection_id),
                }),
                "no-consent-summary:" + str(event_id),
            ),
        ).fetchone()[0]
        delivery_id = self.conn.execute(
            sql.SQL("""
                INSERT INTO {}.kappa_event_deliveries
                    (event_id,consumer_key,status,attempts,lease_token,lease_expires_at)
                VALUES (%s,'gmail_integrations','processing',1,%s,NOW()+INTERVAL '5 minutes')
                RETURNING id
            """).format(sql.Identifier(self.schema)),
            (delivery_id, lease_token),
        ).fetchone()[0]
        summary = {
            "total": 1,
            "categories": {"entrevista": 1},
            "priorities": {"alta": 1},
            "unclassified_signals": {},
        }
        self.conn.execute("SET ROLE kappa_event_gmail_integrations_executor")
        stored = self.conn.execute(
            sql.SQL("""
                SELECT {}.kappa_store_gmail_sync_summary_for_delivery(
                    %s,%s,%s,%s,%s::jsonb
                )
            """).format(sql.Identifier(self.schema)),
            (delivery_id, lease_token, self.connection_id, 1, __import__("json").dumps(summary)),
        ).fetchone()[0]
        self.conn.execute("RESET ROLE")
        self.assertFalse(stored)

    def test_oauth_start_requires_explicit_processing_consent(self):
        state_hash = hashlib.sha256(b"state-without-consent").hexdigest()
        self.assertFalse(self._call_as_executor(state_hash))
        self.conn.execute("RESET ROLE")
        self.assertEqual(
            self.conn.execute(
                sql.SQL("SELECT count(*) FROM {}.client_google_oauth_states WHERE state_hash=%s").format(
                    sql.Identifier(self.schema)
                ),
                (state_hash,),
            ).fetchone()[0],
            0,
        )

    def test_callback_after_revocation_consumes_state_without_persisting_connection_or_ticket(self):
        self._grant_gmail_processing_consent()
        state_hash = hashlib.sha256(b"callback-revoked-consent-state").hexdigest()
        self.assertTrue(self._call_as_executor(state_hash))
        self.conn.execute("RESET ROLE")
        self._call_as_api_executor(
            "kappa_record_gmail_processing_consent_for_session",
            (self.token_hash, self.tenant_id, "revoked"),
        )

        ticket_hash = hashlib.sha256(b"callback-revoked-consent-ticket").hexdigest()
        connection_id = uuid.uuid4()
        self.conn.execute(f"SET ROLE {self.executor_role}")
        completed = self.conn.execute(
            sql.SQL("""
                SELECT {}.kappa_complete_google_gmail_oauth_for_state(
                    %s,%s,%s,%s,%s,%s,%s,%s,NOW()+INTERVAL '1 hour',600
                )
            """).format(sql.Identifier(self.schema)),
            (
                state_hash,ticket_hash,connection_id,"google-subject-revoked",
                "revoked@gmail.com",
                ["https://www.googleapis.com/auth/gmail.readonly"],
                b"revoked-access-cipher",b"revoked-refresh-cipher",
            ),
        ).fetchone()[0]
        self.conn.execute("RESET ROLE")

        self.assertFalse(completed)
        state = self.conn.execute(
            sql.SQL("SELECT consumed_at IS NOT NULL FROM {}.client_google_oauth_states WHERE state_hash=%s").format(
                sql.Identifier(self.schema)
            ),
            (state_hash,),
        ).fetchone()[0]
        self.assertTrue(state)
        self.assertEqual(
            self.conn.execute(
                sql.SQL("SELECT count(*) FROM {}.external_connections WHERE external_account_id='google-subject-revoked'").format(
                    sql.Identifier(self.schema)
                )
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.conn.execute(
                sql.SQL("SELECT count(*) FROM {}.client_google_oauth_tickets WHERE ticket_hash=%s").format(
                    sql.Identifier(self.schema)
                ),
                (ticket_hash,),
            ).fetchone()[0],
            0,
        )

    def test_oauth_callback_and_revocation_share_serialization_lock(self):
        # Commit fixture rows so two independent PostgreSQL sessions can race.
        self._grant_gmail_processing_consent()
        first_state = hashlib.sha256(b"race-callback-first-state").hexdigest()
        self.assertTrue(self._call_as_executor(first_state))
        self.conn.execute("RESET ROLE")
        self.conn.execute("RELEASE SAVEPOINT test_case")
        self.conn.commit()
        self.conn.execute("SAVEPOINT test_case")
        self._committed_for_concurrency = True

        first_started = threading.Event()
        first_result = []
        first_errors = []

        def revoke_after_callback():
            conn = psycopg.connect(DATABASE_URL)
            try:
                conn.execute(f"SET ROLE {self.executor_role}")
                first_started.set()
                row = conn.execute(
                    sql.SQL("""
                        SELECT * FROM {}.kappa_record_gmail_processing_consent_for_session(
                            %s,%s,'revoked'
                        )
                    """).format(sql.Identifier(self.schema)),
                    (self.token_hash,self.tenant_id),
                ).fetchone()
                conn.commit()
                first_result.append(row)
            except Exception as exc:
                first_errors.append(exc)
                conn.rollback()
            finally:
                conn.close()

        # Hold the same per-user lock. Callback completes while holding it;
        # revocation must serialize after the callback transaction commits.
        self.conn.execute(
            "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(%s,0))",
            (str(self.user_id),),
        )
        revoke_thread = threading.Thread(target=revoke_after_callback,daemon=True)
        revoke_thread.start()
        self.assertTrue(first_started.wait(5))

        self.conn.execute(f"SET ROLE {self.executor_role}")
        first_completed = self.conn.execute(
            sql.SQL("""
                SELECT {}.kappa_complete_google_gmail_oauth_for_state(
                    %s,%s,%s,%s,%s,%s,%s,%s,NOW()+INTERVAL '1 hour',600
                )
            """).format(sql.Identifier(self.schema)),
            (
                first_state,
                hashlib.sha256(b"race-callback-first-ticket").hexdigest(),
                uuid.uuid4(),
                "google-subject-race-first",
                "race-first@gmail.com",
                ["https://www.googleapis.com/auth/gmail.readonly"],
                b"race-first-access-cipher",
                b"race-first-refresh-cipher",
            ),
        ).fetchone()[0]
        self.conn.execute("RESET ROLE")
        self.assertTrue(first_completed)
        self.conn.commit()
        self.conn.execute("SAVEPOINT test_case")
        revoke_thread.join(10)
        self.assertFalse(revoke_thread.is_alive())
        self.assertEqual(first_errors,[])
        self.assertEqual(first_result[0][0],"revoked")

        # Re-grant and create another state. This time revocation commits while
        # holding the lock; callback must wait, observe revoked, and invalidate
        # the state without creating a connection or ticket.
        self._call_as_api_executor(
            "kappa_record_gmail_processing_consent_for_session",
            (self.token_hash,self.tenant_id,"granted"),
        )
        second_state = hashlib.sha256(b"race-revoke-first-state").hexdigest()
        self.assertTrue(self._call_as_executor(second_state))
        self.conn.execute("RESET ROLE")
        self.conn.commit()
        self.conn.execute("SAVEPOINT test_case")

        second_started = threading.Event()
        second_result = []
        second_errors = []

        def complete_after_revocation():
            conn = psycopg.connect(DATABASE_URL)
            try:
                conn.execute(f"SET ROLE {self.executor_role}")
                second_started.set()
                completed = conn.execute(
                    sql.SQL("""
                        SELECT {}.kappa_complete_google_gmail_oauth_for_state(
                            %s,%s,%s,%s,%s,%s,%s,%s,NOW()+INTERVAL '1 hour',600
                        )
                    """).format(sql.Identifier(self.schema)),
                    (
                        second_state,
                        hashlib.sha256(b"race-revoke-first-ticket").hexdigest(),
                        uuid.uuid4(),
                        "google-subject-race-second",
                        "race-second@gmail.com",
                        ["https://www.googleapis.com/auth/gmail.readonly"],
                        b"race-second-access-cipher",
                        b"race-second-refresh-cipher",
                    ),
                ).fetchone()[0]
                conn.commit()
                second_result.append(completed)
            except Exception as exc:
                second_errors.append(exc)
                conn.rollback()
            finally:
                conn.close()

        self.conn.execute(
            "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(%s,0))",
            (str(self.user_id),),
        )
        callback_thread = threading.Thread(target=complete_after_revocation,daemon=True)
        callback_thread.start()
        self.assertTrue(second_started.wait(5))
        self._call_as_api_executor(
            "kappa_record_gmail_processing_consent_for_session",
            (self.token_hash,self.tenant_id,"revoked"),
        )
        self.conn.commit()
        self.conn.execute("SAVEPOINT test_case")
        callback_thread.join(10)
        self.assertFalse(callback_thread.is_alive())
        self.assertEqual(second_errors,[])
        self.assertEqual(second_result,[False])

        consumed = self.conn.execute(
            sql.SQL("SELECT consumed_at IS NOT NULL FROM {}.client_google_oauth_states WHERE state_hash=%s").format(
                sql.Identifier(self.schema)
            ),
            (second_state,),
        ).fetchone()[0]
        self.assertTrue(consumed)
        self.assertEqual(
            self.conn.execute(
                sql.SQL("SELECT count(*) FROM {}.external_connections WHERE external_account_id='google-subject-race-second'").format(
                    sql.Identifier(self.schema)
                )
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.conn.execute(
                sql.SQL("SELECT count(*) FROM {}.client_google_oauth_tickets WHERE ticket_hash=%s").format(
                    sql.Identifier(self.schema)
                ),
                (hashlib.sha256(b"race-revoke-first-ticket").hexdigest(),),
            ).fetchone()[0],
            0,
        )

    def test_valid_session_creates_gmail_read_state_despite_forged_gucs(self):
        self._grant_gmail_processing_consent()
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

    def test_session_bound_ticket_returns_owned_active_connection_and_is_single_use(self):
        self._grant_gmail_processing_consent()
        self.conn.execute(f"SET ROLE {self.executor_role}")
        self.conn.execute(
            "SELECT set_config('app.user_id', %s, true), "
            "set_config('app.tenant_id', %s, true), "
            "set_config('app.actor_role', 'owner', true)",
            (str(self.other_user_id), str(self.other_tenant_id)),
        )
        result = self.conn.execute(
            sql.SQL("""
                SELECT external_connection_id
                FROM {}.kappa_consume_google_gmail_oauth_ticket_for_session(%s,%s,%s)
            """).format(sql.Identifier(self.schema)),
            (self.token_hash,self.tenant_id,self.ticket_hash),
        ).fetchone()[0]
        self.conn.execute("RESET ROLE")
        self.assertEqual(result,self.connection_id)
        consumed_at = self.conn.execute(
            sql.SQL("SELECT consumed_at FROM {}.client_google_oauth_tickets WHERE ticket_hash=%s").format(
                sql.Identifier(self.schema)
            ),
            (self.ticket_hash,),
        ).fetchone()[0]
        self.assertIsNotNone(consumed_at)

        event = self.conn.execute(
            sql.SQL("""
                SELECT tenant_id,event_type,payload,idempotency_key
                FROM {}.kappa_domain_events
            """).format(sql.Identifier(self.schema))
        ).fetchone()
        self.assertEqual(event[0],self.tenant_id)
        self.assertEqual(event[1],"gmail.connection.sync.requested")
        self.assertEqual(event[2],{
            "schema_version": 1,
            "external_connection_id": str(self.connection_id),
        })
        self.assertEqual(
            event[3],
            "gmail-sync:" + str(self.connection_id) + ":" + str(self.consent_sequence),
        )
        delivery = self.conn.execute(
            sql.SQL("""
                SELECT consumer_key,status,attempts
                FROM {}.kappa_event_deliveries
            """).format(sql.Identifier(self.schema))
        ).fetchone()
        self.assertEqual(delivery,("gmail_integrations","pending",0))

        self.conn.execute("SAVEPOINT replay")
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.RaiseException):
            self.conn.execute(
                sql.SQL("""
                    SELECT external_connection_id
                    FROM {}.kappa_consume_google_gmail_oauth_ticket_for_session(%s,%s,%s)
                """).format(sql.Identifier(self.schema)),
                (self.token_hash,self.tenant_id,self.ticket_hash),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT replay")
        self.conn.execute("RELEASE SAVEPOINT replay")
        self.conn.execute("RESET ROLE")
        event_count = self.conn.execute(
            sql.SQL("SELECT count(*) FROM {}.kappa_domain_events").format(
                sql.Identifier(self.schema)
            )
        ).fetchone()[0]
        delivery_count = self.conn.execute(
            sql.SQL("SELECT count(*) FROM {}.kappa_event_deliveries").format(
                sql.Identifier(self.schema)
            )
        ).fetchone()[0]
        self.assertEqual(event_count,1)
        self.assertEqual(delivery_count,1)

    def test_gmail_oauth_event_enqueue_is_atomic_with_ticket_consumption(self):
        self._grant_gmail_processing_consent()
        schema = sql.Identifier(self.schema)
        self.conn.execute(sql.SQL("""
            CREATE FUNCTION {}.raise_on_gmail_delivery_insert()
            RETURNS trigger LANGUAGE plpgsql AS $body$
            BEGIN
                RAISE EXCEPTION 'forced Gmail delivery insert failure';
            END;
            $body$
        """).format(schema))
        self.conn.execute(sql.SQL("""
            CREATE TRIGGER fail_gmail_delivery_insert
            BEFORE INSERT ON {}.kappa_event_deliveries
            FOR EACH ROW EXECUTE FUNCTION {}.raise_on_gmail_delivery_insert()
        """).format(schema,schema))
        self.conn.execute("SAVEPOINT failed_event_enqueue")
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.RaiseException):
            self.conn.execute(
                sql.SQL("""
                    SELECT external_connection_id
                    FROM {}.kappa_consume_google_gmail_oauth_ticket_for_session(%s,%s,%s)
                """).format(schema),
                (self.token_hash,self.tenant_id,self.ticket_hash),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT failed_event_enqueue")
        self.conn.execute("RESET ROLE")
        consumed_at = self.conn.execute(
            sql.SQL("SELECT consumed_at FROM {}.client_google_oauth_tickets WHERE ticket_hash=%s").format(schema),
            (self.ticket_hash,),
        ).fetchone()[0]
        self.assertIsNone(consumed_at)
        self.assertEqual(self.conn.execute(
            sql.SQL("SELECT count(*) FROM {}.kappa_domain_events").format(schema)
        ).fetchone()[0],0)
        self.assertEqual(self.conn.execute(
            sql.SQL("SELECT count(*) FROM {}.kappa_event_deliveries").format(schema)
        ).fetchone()[0],0)

    def test_gmail_oauth_event_idempotency_reuses_only_exact_existing_event(self):
        self._grant_gmail_processing_consent()
        idempotency_key = "gmail-sync:" + str(self.connection_id) + ":" + str(self.consent_sequence)
        payload = {
            "schema_version": 1,
            "external_connection_id": str(self.connection_id),
        }
        event_id = uuid.uuid4()
        self.conn.execute(
            sql.SQL("""
                INSERT INTO {}.kappa_domain_events
                    (id,tenant_id,event_type,payload,idempotency_key)
                VALUES (%s,%s,'gmail.connection.sync.requested',%s::jsonb,%s)
            """).format(sql.Identifier(self.schema)),
            (event_id,self.tenant_id,__import__("json").dumps(payload),idempotency_key),
        )
        self.conn.execute(
            sql.SQL("""
                INSERT INTO {}.kappa_event_deliveries
                    (event_id,consumer_key,status,attempts,available_at)
                VALUES (%s,'gmail_integrations','pending',0,NOW())
            """).format(sql.Identifier(self.schema)),
            (event_id,),
        )
        self.conn.execute(f"SET ROLE {self.executor_role}")
        result = self.conn.execute(
            sql.SQL("""
                SELECT external_connection_id
                FROM {}.kappa_consume_google_gmail_oauth_ticket_for_session(%s,%s,%s)
            """).format(sql.Identifier(self.schema)),
            (self.token_hash,self.tenant_id,self.ticket_hash),
        ).fetchone()[0]
        self.conn.execute("RESET ROLE")
        self.assertEqual(result,self.connection_id)
        self.assertEqual(self.conn.execute(
            sql.SQL("SELECT count(*) FROM {}.kappa_domain_events").format(
                sql.Identifier(self.schema)
            )
        ).fetchone()[0],1)
        self.assertEqual(self.conn.execute(
            sql.SQL("SELECT count(*) FROM {}.kappa_event_deliveries").format(
                sql.Identifier(self.schema)
            )
        ).fetchone()[0],1)

    def test_gmail_oauth_event_idempotency_conflict_rolls_back_ticket_consumption(self):
        self._grant_gmail_processing_consent()
        idempotency_key = "gmail-sync:" + str(self.connection_id) + ":" + str(self.consent_sequence)
        self.conn.execute(
            sql.SQL("""
                INSERT INTO {}.kappa_domain_events
                    (tenant_id,event_type,payload,idempotency_key)
                VALUES (%s,'gmail.connection.delete.requested',%s::jsonb,%s)
            """).format(sql.Identifier(self.schema)),
            (self.tenant_id,'{"schema_version":1}',idempotency_key),
        )
        self.conn.execute("SAVEPOINT conflicting_event")
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.RaiseException):
            self.conn.execute(
                sql.SQL("""
                    SELECT external_connection_id
                    FROM {}.kappa_consume_google_gmail_oauth_ticket_for_session(%s,%s,%s)
                """).format(sql.Identifier(self.schema)),
                (self.token_hash,self.tenant_id,self.ticket_hash),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT conflicting_event")
        self.conn.execute("RELEASE SAVEPOINT conflicting_event")
        self.conn.execute("RESET ROLE")
        consumed_at = self.conn.execute(
            sql.SQL("SELECT consumed_at FROM {}.client_google_oauth_tickets WHERE ticket_hash=%s").format(
                sql.Identifier(self.schema)
            ),
            (self.ticket_hash,),
        ).fetchone()[0]
        self.assertIsNone(consumed_at)
        self.assertEqual(self.conn.execute(
            sql.SQL("SELECT count(*) FROM {}.kappa_event_deliveries").format(
                sql.Identifier(self.schema)
            )
        ).fetchone()[0],0)

    def test_gmail_oauth_event_requires_exact_readonly_scope_and_refresh_token(self):
        self._grant_gmail_processing_consent()
        for savepoint, statement, params in (
            (
                "wrong_scope",
                "UPDATE {}.external_connections SET granted_scopes=%s WHERE id=%s",
                (["https://www.googleapis.com/auth/gmail.readonly",
                  "https://www.googleapis.com/auth/gmail.modify"],self.connection_id),
            ),
            (
                "missing_refresh",
                "UPDATE {}.external_connections SET refresh_token_ciphertext=NULL WHERE id=%s",
                (self.connection_id,),
            ),
        ):
            self.conn.execute("SAVEPOINT " + savepoint)
            self.conn.execute(
                sql.SQL(statement).format(sql.Identifier(self.schema)),
                params,
            )
            self.conn.execute(f"SET ROLE {self.executor_role}")
            with self.assertRaises(psycopg.errors.RaiseException):
                self.conn.execute(
                    sql.SQL("""
                        SELECT external_connection_id
                        FROM {}.kappa_consume_google_gmail_oauth_ticket_for_session(%s,%s,%s)
                    """).format(sql.Identifier(self.schema)),
                    (self.token_hash,self.tenant_id,self.ticket_hash),
                )
            self.conn.execute("ROLLBACK TO SAVEPOINT " + savepoint)
            self.conn.execute("RELEASE SAVEPOINT " + savepoint)
            self.conn.execute("RESET ROLE")

        self.assertIsNone(self.conn.execute(
            sql.SQL("SELECT consumed_at FROM {}.client_google_oauth_tickets WHERE ticket_hash=%s").format(
                sql.Identifier(self.schema)
            ),
            (self.ticket_hash,),
        ).fetchone()[0])
        self.assertEqual(self.conn.execute(
            sql.SQL("SELECT count(*) FROM {}.kappa_domain_events").format(
                sql.Identifier(self.schema)
            )
        ).fetchone()[0],0)

    def test_api_executor_cannot_write_event_tables_directly(self):
        schema = sql.Identifier(self.schema)
        self.conn.execute("SAVEPOINT deny_event_insert")
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            self.conn.execute(
                sql.SQL("""
                    INSERT INTO {}.kappa_domain_events
                        (tenant_id,event_type,payload,idempotency_key)
                    VALUES (%s,'gmail.connection.sync.requested',%s::jsonb,'forged')
                """).format(schema),
                (self.tenant_id,"{}"),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT deny_event_insert")
        self.conn.execute("RELEASE SAVEPOINT deny_event_insert")
        self.conn.execute("SAVEPOINT deny_delivery_insert")
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            self.conn.execute(
                sql.SQL("""
                    INSERT INTO {}.kappa_event_deliveries
                        (event_id,consumer_key,status,attempts,available_at)
                    VALUES (%s,'gmail_integrations','pending',0,NOW())
                """).format(schema),
                (uuid.uuid4(),),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT deny_delivery_insert")
        self.conn.execute("RELEASE SAVEPOINT deny_delivery_insert")
        self.conn.execute("RESET ROLE")

    def test_ticket_cannot_be_consumed_for_another_tenant_or_inactive_connection(self):
        self._grant_gmail_processing_consent()
        self.conn.execute("SAVEPOINT wrong_tenant")
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.RaiseException):
            self.conn.execute(
                sql.SQL("""
                    SELECT external_connection_id
                    FROM {}.kappa_consume_google_gmail_oauth_ticket_for_session(%s,%s,%s)
                """).format(sql.Identifier(self.schema)),
                (self.token_hash,self.other_tenant_id,self.ticket_hash),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT wrong_tenant")
        self.conn.execute("RELEASE SAVEPOINT wrong_tenant")

        self.conn.execute(
            sql.SQL("UPDATE {}.external_connections SET status='revoked' WHERE id=%s").format(
                sql.Identifier(self.schema)
            ),
            (self.connection_id,),
        )
        self.conn.execute("SAVEPOINT inactive_connection")
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.RaiseException):
            self.conn.execute(
                sql.SQL("""
                    SELECT external_connection_id
                    FROM {}.kappa_consume_google_gmail_oauth_ticket_for_session(%s,%s,%s)
                """).format(sql.Identifier(self.schema)),
                (self.token_hash,self.tenant_id,self.ticket_hash),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT inactive_connection")
        self.conn.execute("RELEASE SAVEPOINT inactive_connection")

    def test_expired_ticket_is_denied_without_consumption(self):
        self._grant_gmail_processing_consent()
        self.conn.execute(
            sql.SQL("UPDATE {}.client_google_oauth_tickets SET created_at=NOW()-INTERVAL '2 minutes', expires_at=NOW()-INTERVAL '1 minute' WHERE ticket_hash=%s").format(
                sql.Identifier(self.schema)
            ),
            (self.ticket_hash,),
        )
        self.conn.execute("SAVEPOINT expired_ticket")
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.RaiseException):
            self.conn.execute(
                sql.SQL("""
                    SELECT external_connection_id
                    FROM {}.kappa_consume_google_gmail_oauth_ticket_for_session(%s,%s,%s)
                """).format(sql.Identifier(self.schema)),
                (self.token_hash,self.tenant_id,self.ticket_hash),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT expired_ticket")
        self.conn.execute("RELEASE SAVEPOINT expired_ticket")
        self.assertIsNone(
            self.conn.execute(
                sql.SQL("SELECT consumed_at FROM {}.client_google_oauth_tickets WHERE ticket_hash=%s").format(
                    sql.Identifier(self.schema)
                ),
                (self.ticket_hash,),
            ).fetchone()[0]
        )

    def test_callback_pkce_read_exposes_only_ciphertext_and_state_is_consumed_on_completion(self):
        self._grant_gmail_processing_consent()
        state_hash = hashlib.sha256(b"callback-state").hexdigest()
        self.assertTrue(self._call_as_executor(state_hash))
        self.conn.execute("RESET ROLE")

        self.conn.execute(f"SET ROLE {self.executor_role}")
        pkce = self.conn.execute(
            sql.SQL("""
                SELECT pkce_verifier_ciphertext
                FROM {}.kappa_read_google_gmail_pkce_for_callback(%s)
            """).format(sql.Identifier(self.schema)),
            (state_hash,),
        ).fetchone()[0]
        self.assertEqual(pkce,b"encrypted-pkce-verifier")

        ticket_hash = hashlib.sha256(b"callback-ticket").hexdigest()
        new_connection_id = uuid.uuid4()
        self.conn.execute(
            sql.SQL("""
                SELECT {}.kappa_complete_google_gmail_oauth_for_state(
                    %s,%s,%s,%s,%s,%s,%s,%s,NOW()+INTERVAL '1 hour',600
                )
            """).format(sql.Identifier(self.schema)),
            (
                state_hash,ticket_hash,new_connection_id,"google-subject-2",
                "customer@gmail.com",
                ["https://www.googleapis.com/auth/gmail.readonly"],
                b"new-access-cipher",b"new-refresh-cipher",
            ),
        )
        self.conn.execute("RESET ROLE")

        state_consumed = self.conn.execute(
            sql.SQL("SELECT consumed_at IS NOT NULL FROM {}.client_google_oauth_states WHERE state_hash=%s").format(
                sql.Identifier(self.schema)
            ),
            (state_hash,),
        ).fetchone()[0]
        connection = self.conn.execute(
            sql.SQL("""
                SELECT id,user_id,tenant_id,provider,connection_purpose,status
                FROM {}.external_connections WHERE external_account_id='google-subject-2'
            """).format(sql.Identifier(self.schema))
        ).fetchone()
        ticket = self.conn.execute(
            sql.SQL("""
                SELECT user_id,tenant_id,purpose,external_connection_id,external_provider
                FROM {}.client_google_oauth_tickets WHERE ticket_hash=%s
            """).format(sql.Identifier(self.schema)),
            (ticket_hash,),
        ).fetchone()
        self.assertTrue(state_consumed)
        self.assertEqual(connection,(
            new_connection_id,self.user_id,self.tenant_id,"google_gmail","gmail_read","active"
        ))
        self.assertEqual(ticket,(
            self.user_id,self.tenant_id,"gmail_read",new_connection_id,"google_gmail"
        ))

        self.conn.execute(f"SET ROLE {self.executor_role}")
        self.assertIsNone(
            self.conn.execute(
                sql.SQL("SELECT * FROM {}.kappa_read_google_gmail_pkce_for_callback(%s)").format(
                    sql.Identifier(self.schema)
                ),
                (state_hash,),
            ).fetchone()
        )
        consumed_connection = self.conn.execute(
            sql.SQL("""
                SELECT external_connection_id
                FROM {}.kappa_consume_google_gmail_oauth_ticket_for_session(%s,%s,%s)
            """).format(sql.Identifier(self.schema)),
            (self.token_hash,self.tenant_id,ticket_hash),
        ).fetchone()[0]
        self.conn.execute("RESET ROLE")
        self.assertEqual(consumed_connection,new_connection_id)

    def test_callback_completion_replay_is_denied_and_invalid_scope_does_not_consume_state(self):
        self._grant_gmail_processing_consent()
        state_hash = hashlib.sha256(b"callback-replay-state").hexdigest()
        self.assertTrue(self._call_as_executor(state_hash))
        self.conn.execute("RESET ROLE")
        ticket_hash = hashlib.sha256(b"callback-replay-ticket").hexdigest()
        connection_id = uuid.uuid4()
        args = (
            state_hash,ticket_hash,connection_id,"google-subject-3","customer2@gmail.com",
            ["https://www.googleapis.com/auth/gmail.readonly"],
            b"access-cipher",b"refresh-cipher",
        )
        self.conn.execute(f"SET ROLE {self.executor_role}")
        self.conn.execute(
            sql.SQL("""
                SELECT {}.kappa_complete_google_gmail_oauth_for_state(
                    %s,%s,%s,%s,%s,%s,%s,%s,NOW()+INTERVAL '1 hour',600
                )
            """).format(sql.Identifier(self.schema)),
            args,
        )
        self.conn.execute("SAVEPOINT callback_replay")
        with self.assertRaises(psycopg.errors.RaiseException):
            self.conn.execute(
                sql.SQL("""
                    SELECT {}.kappa_complete_google_gmail_oauth_for_state(
                        %s,%s,%s,%s,%s,%s,%s,%s,NOW()+INTERVAL '1 hour',600
                    )
                """).format(sql.Identifier(self.schema)),
                args,
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT callback_replay")
        self.conn.execute("RELEASE SAVEPOINT callback_replay")
        self.conn.execute("RESET ROLE")

        invalid_state = hashlib.sha256(b"invalid-scope-state").hexdigest()
        self.assertTrue(self._call_as_executor(invalid_state))
        self.conn.execute("RESET ROLE")
        self.conn.execute("SAVEPOINT invalid_scope")
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.RaiseException):
            self.conn.execute(
                sql.SQL("""
                    SELECT {}.kappa_complete_google_gmail_oauth_for_state(
                        %s,%s,%s,%s,%s,%s,%s,%s,NOW()+INTERVAL '1 hour',600
                    )
                """).format(sql.Identifier(self.schema)),
                (
                    invalid_state,hashlib.sha256(b"invalid-ticket").hexdigest(),uuid.uuid4(),
                    "google-subject-4","customer3@gmail.com",
                    ["https://www.googleapis.com/auth/gmail.send"],
                    b"access-cipher",b"refresh-cipher",
                ),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT invalid_scope")
        self.conn.execute("RELEASE SAVEPOINT invalid_scope")
        self.conn.execute("RESET ROLE")
        self.assertIsNone(
            self.conn.execute(
                sql.SQL("SELECT consumed_at FROM {}.client_google_oauth_states WHERE state_hash=%s").format(
                    sql.Identifier(self.schema)
                ),
                (invalid_state,),
            ).fetchone()[0]
        )

    def test_legacy_state_consumer_is_revoked_for_executor(self):
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            self.conn.execute(
                sql.SQL("SELECT * FROM {}.kappa_consume_google_oauth_state(%s)").format(
                    sql.Identifier(self.schema)
                ),
                (hashlib.sha256(b"legacy-state").hexdigest(),),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT test_case")

    def test_legacy_ticket_consumer_is_revoked_for_executor(self):
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            self.conn.execute(
                sql.SQL("""
                    SELECT * FROM {}.kappa_consume_google_oauth_ticket(%s,%s,%s)
                """).format(sql.Identifier(self.schema)),
                (self.ticket_hash,self.user_id,self.tenant_id),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT test_case")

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


    def test_connection_status_is_session_and_tenant_scoped_and_excludes_tokens(self):
        self.conn.execute(f"SET ROLE {self.executor_role}")
        status_cursor = self.conn.execute(
            sql.SQL("""
                SELECT external_connection_id,external_account_id,account_label,
                       granted_scopes,connection_status,token_expires_at,revoked_at,updated_at
                FROM {}.kappa_read_google_gmail_connection_status_for_session(%s,%s)
            """).format(sql.Identifier(self.schema)),
            (self.token_hash,self.tenant_id),
        )
        rows = status_cursor.fetchall()
        returned_columns = [column.name for column in status_cursor.description]
        self.assertNotIn("access_token_ciphertext",returned_columns)
        self.assertNotIn("refresh_token_ciphertext",returned_columns)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0][0],self.connection_id)
        self.assertEqual(rows[0][1],"google-subject-1")
        self.assertEqual(rows[0][4],"active")
        self.conn.execute("SAVEPOINT cross_tenant_status")
        with self.assertRaises(psycopg.errors.RaiseException):
            self.conn.execute(
                sql.SQL("""
                    SELECT * FROM {}.kappa_read_google_gmail_connection_status_for_session(%s,%s)
                """).format(sql.Identifier(self.schema)),
                (self.token_hash,self.other_tenant_id),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT cross_tenant_status")
        self.conn.execute("RELEASE SAVEPOINT cross_tenant_status")
        self.conn.execute("RESET ROLE")

    def test_session_bound_revocation_clears_tokens_and_is_idempotent(self):
        self.conn.execute(f"SET ROLE {self.executor_role}")
        revoked = self.conn.execute(
            sql.SQL("""
                SELECT {}.kappa_revoke_google_gmail_connection_for_session(%s,%s,%s)
            """).format(sql.Identifier(self.schema)),
            (self.token_hash,self.tenant_id,self.connection_id),
        ).fetchone()[0]
        self.assertTrue(revoked)
        self.conn.execute("RESET ROLE")
        row = self.conn.execute(
            sql.SQL("""
                SELECT status,revoked_at,access_token_ciphertext,refresh_token_ciphertext
                FROM {}.external_connections WHERE id=%s
            """).format(sql.Identifier(self.schema)),
            (self.connection_id,),
        ).fetchone()
        self.assertEqual(row[0],"revoked")
        self.assertIsNotNone(row[1])
        self.assertIsNone(row[2])
        self.assertIsNone(row[3])

        self.conn.execute(f"SET ROLE {self.executor_role}")
        second = self.conn.execute(
            sql.SQL("""
                SELECT {}.kappa_revoke_google_gmail_connection_for_session(%s,%s,%s)
            """).format(sql.Identifier(self.schema)),
            (self.token_hash,self.tenant_id,self.connection_id),
        ).fetchone()[0]
        self.conn.execute("RESET ROLE")
        self.assertFalse(second)

    def test_session_bound_revocation_cannot_revoke_another_users_connection(self):
        self.conn.execute(f"SET ROLE {self.executor_role}")
        result = self.conn.execute(
            sql.SQL("""
                SELECT {}.kappa_revoke_google_gmail_connection_for_session(%s,%s,%s)
            """).format(sql.Identifier(self.schema)),
            (self.token_hash,self.tenant_id,uuid.uuid4()),
        ).fetchone()[0]
        self.conn.execute("RESET ROLE")
        self.assertFalse(result)
        row = self.conn.execute(
            sql.SQL("SELECT status FROM {}.external_connections WHERE id=%s").format(
                sql.Identifier(self.schema)
            ),
            (self.connection_id,),
        ).fetchone()
        self.assertEqual(row[0],"active")



    def test_reauthorization_without_new_refresh_token_preserves_existing_ciphertext(self):
        self._grant_gmail_processing_consent()
        state_hash = hashlib.sha256(b"reauth-no-refresh-state").hexdigest()
        self.assertTrue(self._call_as_executor(state_hash))
        self.conn.execute("RESET ROLE")
        ticket_hash = hashlib.sha256(b"reauth-no-refresh-ticket").hexdigest()

        self.conn.execute(f"SET ROLE {self.executor_role}")
        self.conn.execute(
            sql.SQL("""
                SELECT {}.kappa_complete_google_gmail_oauth_for_state(
                    %s,%s,%s,%s,%s,%s,%s,%s,NOW()+INTERVAL '1 hour',600
                )
            """).format(sql.Identifier(self.schema)),
            (
                state_hash,ticket_hash,uuid.uuid4(),"google-subject-1","Updated Gmail label",
                ["https://www.googleapis.com/auth/gmail.readonly"],
                b"new-access-ciphertext",None,
            ),
        )
        self.conn.execute("RESET ROLE")
        row = self.conn.execute(
            sql.SQL("""
                SELECT id,status,access_token_ciphertext,refresh_token_ciphertext
                FROM {}.external_connections WHERE id=%s
            """).format(sql.Identifier(self.schema)),
            (self.connection_id,),
        ).fetchone()
        self.assertEqual(row[0],self.connection_id)
        self.assertEqual(row[1],"active")
        self.assertEqual(row[2],b"new-access-ciphertext")
        self.assertEqual(row[3],b"refresh-cipher")

    def test_new_connection_without_refresh_token_is_rejected_atomically(self):
        self._grant_gmail_processing_consent()
        state_hash = hashlib.sha256(b"new-no-refresh-state").hexdigest()
        self.assertTrue(self._call_as_executor(state_hash))
        self.conn.execute("RESET ROLE")
        ticket_hash = hashlib.sha256(b"new-no-refresh-ticket").hexdigest()
        self.conn.execute("SAVEPOINT missing_refresh_token")
        self.conn.execute(f"SET ROLE {self.executor_role}")
        with self.assertRaises(psycopg.errors.RaiseException):
            self.conn.execute(
                sql.SQL("""
                    SELECT {}.kappa_complete_google_gmail_oauth_for_state(
                        %s,%s,%s,%s,%s,%s,%s,%s,NOW()+INTERVAL '1 hour',600
                    )
                """).format(sql.Identifier(self.schema)),
                (
                    state_hash,ticket_hash,uuid.uuid4(),"new-google-subject","New Gmail",
                    ["https://www.googleapis.com/auth/gmail.readonly"],
                    b"new-access-ciphertext",None,
                ),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT missing_refresh_token")
        self.conn.execute("RELEASE SAVEPOINT missing_refresh_token")
        self.conn.execute("RESET ROLE")
        self.assertIsNone(self.conn.execute(
            sql.SQL("SELECT 1 FROM {}.external_connections WHERE external_account_id=%s").format(
                sql.Identifier(self.schema)
            ),
            ("new-google-subject",),
        ).fetchone())


    def _create_gmail_event_delivery(
        self, connection_id=None, consumer="gmail_integrations",
        event_type="gmail.connection.sync.requested", expired=False,
        tenant_id=None, payload_connection_id=None,
    ):
        event_id = uuid.uuid4()
        connection_id = connection_id or self.connection_id
        tenant_id = tenant_id or self.tenant_id
        payload_connection_id = payload_connection_id or connection_id
        lease_token = uuid.uuid4()
        self.conn.execute(
            sql.SQL("""
                INSERT INTO {}.kappa_domain_events
                    (id,tenant_id,event_type,payload,idempotency_key)
                VALUES (%s,%s,%s,
                    jsonb_build_object('external_connection_id',CAST(%s AS text)),%s)
            """).format(sql.Identifier(self.schema)),
            (event_id,tenant_id,event_type,str(payload_connection_id),
             "worker-test:" + uuid.uuid4().hex),
        )
        delivery_id = self.conn.execute(
            sql.SQL("""
                INSERT INTO {}.kappa_event_deliveries
                    (event_id,consumer_key,status,lease_token,lease_expires_at)
                VALUES (%s,%s,'processing',%s,
                    CASE WHEN %s THEN NOW()-INTERVAL '1 second'
                         ELSE NOW()+INTERVAL '60 seconds' END)
                RETURNING id
            """).format(sql.Identifier(self.schema)),
            (event_id,consumer,lease_token,expired),
        ).fetchone()[0]
        return delivery_id, lease_token

    def test_gmail_worker_token_read_requires_live_gmail_delivery_lease(self):
        self._grant_gmail_processing_consent()
        delivery_id, lease_token = self._create_gmail_event_delivery()
        self.conn.execute("SAVEPOINT valid_gmail_worker_read")
        self.conn.execute("SET ROLE kappa_event_gmail_integrations_executor")
        rows = self.conn.execute(
            sql.SQL("""
                SELECT * FROM {}.kappa_read_google_gmail_tokens_for_delivery(%s,%s,%s)
            """).format(sql.Identifier(self.schema)),
            (delivery_id,lease_token,self.connection_id),
        ).fetchall()
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0][0],self.connection_id)
        self.assertEqual(rows[0][1],self.tenant_id)
        self.assertEqual(rows[0][6],b"access-cipher")
        self.assertEqual(rows[0][7],b"refresh-cipher")
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            self.conn.execute(
                sql.SQL("SELECT * FROM {}.external_connections").format(
                    sql.Identifier(self.schema)
                )
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT valid_gmail_worker_read")
        self.conn.execute("RELEASE SAVEPOINT valid_gmail_worker_read")
        self.conn.execute("RESET ROLE")

    def test_gmail_worker_token_read_rejects_expired_wrong_consumer_and_wrong_payload(self):
        self._grant_gmail_processing_consent()
        expired_id, expired_token = self._create_gmail_event_delivery(expired=True)
        wrong_consumer_id, wrong_consumer_token = self._create_gmail_event_delivery(
            consumer="analytics"
        )
        wrong_payload_id, wrong_payload_token = self._create_gmail_event_delivery(
            payload_connection_id=uuid.uuid4()
        )
        wrong_type_id, wrong_type_token = self._create_gmail_event_delivery(
            event_type="gmail.connection.delete.requested"
        )
        self.conn.execute("SET ROLE kappa_event_gmail_integrations_executor")
        for delivery_id, lease_token in (
            (expired_id,expired_token),
            (wrong_consumer_id,wrong_consumer_token),
            (wrong_payload_id,wrong_payload_token),
            (wrong_type_id,wrong_type_token),
        ):
            rows = self.conn.execute(
                sql.SQL("""
                    SELECT * FROM {}.kappa_read_google_gmail_tokens_for_delivery(%s,%s,%s)
                """).format(sql.Identifier(self.schema)),
                (delivery_id,lease_token,self.connection_id),
            ).fetchall()
            self.assertEqual(rows,[])
        self.conn.execute("RESET ROLE")

    def test_gmail_worker_token_read_rejects_cross_tenant_and_wrong_lease(self):
        self._grant_gmail_processing_consent()
        other_tenant_id = uuid.uuid4()
        delivery_id, lease_token = self._create_gmail_event_delivery(tenant_id=other_tenant_id)
        self.conn.execute("SET ROLE kappa_event_gmail_integrations_executor")
        self.assertEqual(self.conn.execute(
            sql.SQL("""
                SELECT * FROM {}.kappa_read_google_gmail_tokens_for_delivery(%s,%s,%s)
            """).format(sql.Identifier(self.schema)),
            (delivery_id,lease_token,self.connection_id),
        ).fetchall(),[])
        self.assertEqual(self.conn.execute(
            sql.SQL("""
                SELECT * FROM {}.kappa_read_google_gmail_tokens_for_delivery(%s,%s,%s)
            """).format(sql.Identifier(self.schema)),
            (delivery_id,uuid.uuid4(),self.connection_id),
        ).fetchall(),[])
        self.conn.execute("RESET ROLE")

    def test_gmail_worker_token_read_is_not_granted_to_api_or_generic_worker(self):
        for role in (self.executor_role,"kappa_event_worker_executor"):
            self.conn.execute(f"SET ROLE {role}")
            self.conn.execute("SAVEPOINT denied_gmail_token_read")
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                self.conn.execute(
                    sql.SQL("""
                        SELECT * FROM {}.kappa_read_google_gmail_tokens_for_delivery(%s,%s,%s)
                    """).format(sql.Identifier(self.schema)),
                    (1,uuid.uuid4(),self.connection_id),
                )
            self.conn.execute("ROLLBACK TO SAVEPOINT denied_gmail_token_read")
            self.conn.execute("RELEASE SAVEPOINT denied_gmail_token_read")
            self.conn.execute("RESET ROLE")


    def test_refresh_lease_is_exclusive_and_completion_preserves_refresh_token(self):
        self._grant_gmail_processing_consent()
        # Make the access token eligible for refresh.
        self.conn.execute(
            sql.SQL("UPDATE {}.external_connections SET token_expires_at=NOW()+INTERVAL '2 minutes' WHERE id=%s").format(
                sql.Identifier(self.schema)
            ), (self.connection_id,)
        )
        delivery_id, delivery_token = self._create_gmail_event_delivery()
        refresh_token = uuid.uuid4()
        self.conn.execute("SET ROLE kappa_event_gmail_integrations_executor")
        acquire = sql.SQL("""
            SELECT * FROM {}.kappa_acquire_google_gmail_refresh_lease(%s,%s,%s,%s)
        """).format(sql.Identifier(self.schema))
        first = self.conn.execute(
            acquire,(delivery_id,delivery_token,self.connection_id,refresh_token)
        ).fetchone()
        self.assertIsNotNone(first)
        self.assertEqual(first[2],b"refresh-cipher")
        second = self.conn.execute(
            acquire,(delivery_id,delivery_token,self.connection_id,uuid.uuid4())
        ).fetchone()
        self.assertIsNone(second)

        complete = sql.SQL("""
            SELECT {}.kappa_complete_google_gmail_refresh(
                %s,%s,%s,%s,%s,%s,NULL,NOW()+INTERVAL '1 hour'
            )
        """).format(sql.Identifier(self.schema))
        ok = self.conn.execute(
            complete,(delivery_id,delivery_token,self.connection_id,refresh_token,
                      first[1],b"refreshed-access-cipher")
        ).fetchone()[0]
        self.assertTrue(ok)
        self.conn.execute("RESET ROLE")
        row = self.conn.execute(
            sql.SQL("SELECT access_token_ciphertext,refresh_token_ciphertext FROM {}.external_connections WHERE id=%s").format(
                sql.Identifier(self.schema)
            ),(self.connection_id,)
        ).fetchone()
        self.assertEqual(row,(b"refreshed-access-cipher",b"refresh-cipher"))

    def test_refresh_completion_rejects_stale_delivery_lease_and_wrong_provider_error(self):
        self._grant_gmail_processing_consent()
        self.conn.execute(
            sql.SQL("UPDATE {}.external_connections SET token_expires_at=NOW()+INTERVAL '2 minutes' WHERE id=%s").format(
                sql.Identifier(self.schema)
            ), (self.connection_id,)
        )
        delivery_id, delivery_token = self._create_gmail_event_delivery()
        refresh_token = uuid.uuid4()
        self.conn.execute("SET ROLE kappa_event_gmail_integrations_executor")
        acquire = sql.SQL("""
            SELECT * FROM {}.kappa_acquire_google_gmail_refresh_lease(%s,%s,%s,%s)
        """).format(sql.Identifier(self.schema))
        lease = self.conn.execute(
            acquire,(delivery_id,delivery_token,self.connection_id,refresh_token)
        ).fetchone()
        self.assertIsNotNone(lease)

        mark = sql.SQL("""
            SELECT {}.kappa_mark_google_gmail_reauthorization_required(
                %s,%s,%s,%s,%s,%s
            )
        """).format(sql.Identifier(self.schema))
        self.assertFalse(self.conn.execute(
            mark,(delivery_id,delivery_token,self.connection_id,refresh_token,
                  lease[1],"temporarily_unavailable")
        ).fetchone()[0])
        self.conn.execute("RESET ROLE")
        self.conn.execute(
            sql.SQL("UPDATE {}.kappa_event_deliveries SET lease_expires_at=NOW()-INTERVAL '1 second' WHERE id=%s").format(
                sql.Identifier(self.schema)
            ),(delivery_id,)
        )
        self.conn.execute("SET ROLE kappa_event_gmail_integrations_executor")
        self.assertFalse(self.conn.execute(
            mark,(delivery_id,delivery_token,self.connection_id,refresh_token,
                  lease[1],"invalid_grant")
        ).fetchone()[0])
        self.conn.execute("RESET ROLE")
        row=self.conn.execute(
            sql.SQL("SELECT status,refresh_token_ciphertext FROM {}.external_connections WHERE id=%s").format(
                sql.Identifier(self.schema)
            ),(self.connection_id,)
        ).fetchone()
        self.assertEqual(row,("active",b"refresh-cipher"))

    def test_invalid_grant_marks_only_the_leased_connection_for_reauthorization(self):
        self._grant_gmail_processing_consent()
        self.conn.execute(
            sql.SQL("UPDATE {}.external_connections SET token_expires_at=NOW()+INTERVAL '2 minutes' WHERE id=%s").format(
                sql.Identifier(self.schema)
            ), (self.connection_id,)
        )
        delivery_id, delivery_token = self._create_gmail_event_delivery()
        refresh_token = uuid.uuid4()
        self.conn.execute("SET ROLE kappa_event_gmail_integrations_executor")
        lease = self.conn.execute(
            sql.SQL("""
                SELECT * FROM {}.kappa_acquire_google_gmail_refresh_lease(%s,%s,%s,%s)
            """).format(sql.Identifier(self.schema)),
            (delivery_id,delivery_token,self.connection_id,refresh_token),
        ).fetchone()
        self.assertIsNotNone(lease)
        result = self.conn.execute(
            sql.SQL("""
                SELECT {}.kappa_mark_google_gmail_reauthorization_required(
                    %s,%s,%s,%s,%s,'invalid_grant'
                )
            """).format(sql.Identifier(self.schema)),
            (delivery_id,delivery_token,self.connection_id,refresh_token,lease[1]),
        ).fetchone()[0]
        self.assertTrue(result)
        self.conn.execute("RESET ROLE")
        row = self.conn.execute(
            sql.SQL("""
                SELECT status,access_token_ciphertext,refresh_token_ciphertext
                FROM {}.external_connections WHERE id=%s
            """).format(sql.Identifier(self.schema)),(self.connection_id,)
        ).fetchone()
        self.assertEqual(row,("reauthorization_required",None,None))

    def test_refresh_capability_is_not_granted_to_api_or_generic_worker(self):
        for role in (self.executor_role,"kappa_event_worker_executor"):
            self.conn.execute(f"SET ROLE {role}")
            self.conn.execute("SAVEPOINT denied_refresh_capability")
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                self.conn.execute(
                    sql.SQL("""
                        SELECT * FROM {}.kappa_acquire_google_gmail_refresh_lease(%s,%s,%s,%s)
                    """).format(sql.Identifier(self.schema)),
                    (1,uuid.uuid4(),self.connection_id,uuid.uuid4()),
                )
            self.conn.execute("ROLLBACK TO SAVEPOINT denied_refresh_capability")
            self.conn.execute("RELEASE SAVEPOINT denied_refresh_capability")
            self.conn.execute("RESET ROLE")


if __name__ == "__main__":
    unittest.main()
