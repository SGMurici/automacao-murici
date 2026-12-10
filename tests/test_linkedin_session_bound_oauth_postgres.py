"""Disposable PostgreSQL integration tests for LinkedIn session-bound OAuth SQL."""
import hashlib
import os
import threading
import time
import unittest
import uuid
from pathlib import Path

import psycopg
from psycopg import sql


DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "migrations" / "0050_linkedin_session_bound_oauth_capabilities.sql"
WORKER_MIGRATION = ROOT / "migrations" / "0051_linkedin_tenant_publication_worker.sql"
PUBLICATION_API_MIGRATION = ROOT / "migrations" / "0052_linkedin_publication_api_capabilities.sql"
DISPATCH_INTENT_MIGRATION = ROOT / "migrations" / "0053_linkedin_dispatch_intent_revocation_serialization.sql"
RECONCILIATION_MIGRATION = ROOT / "migrations" / "0054_linkedin_publication_uncertain_reconciliation.sql"
LEASE_RECOVERY_MIGRATION = ROOT / "migrations" / "0055_linkedin_pre_dispatch_lease_recovery.sql"
UNCERTAIN_INTENT_MIGRATION = ROOT / "migrations" / "0056_linkedin_uncertain_requires_dispatch_intent.sql"
APPROVAL_MIGRATION = ROOT / "migrations" / "0057_linkedin_server_side_editorial_approval.sql"
WORKER_APPROVAL_MIGRATION = ROOT / "migrations" / "0058_linkedin_worker_requires_server_approval.sql"


@unittest.skipUnless(DATABASE_URL and os.environ.get("KAPPA_LINKEDIN_PG_TESTS") == "1", "Defina KAPPA_LINKEDIN_PG_TESTS=1 para executar o harness PostgreSQL isolado do LinkedIn")
class LinkedInSessionBoundOAuthPostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema_name = "linkedin_oauth_" + uuid.uuid4().hex
        cls.schema = sql.Identifier(cls.schema_name)
        cls.owner = "kappa_oauth_capability_owner"
        cls.executor = "kappa_api_oauth_executor"
        cls.conn = psycopg.connect(DATABASE_URL)
        # Keep the integration harness fail-fast if a DDL lock or SQL statement
        # unexpectedly blocks in CI; this is a disposable test database only.
        cls.conn.execute("SET statement_timeout = '20s'")
        cls.conn.execute("SET lock_timeout = '5s'")
        cls.conn.execute(
            f"CREATE ROLE {cls.owner} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
            "NOINHERIT NOREPLICATION NOBYPASSRLS"
        )
        cls.conn.execute(
            f"CREATE ROLE {cls.executor} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
            "NOINHERIT NOREPLICATION NOBYPASSRLS"
        )
        cls.worker = "kappa_linkedin_publish_worker_executor"
        cls.conn.execute(
            f"CREATE ROLE {cls.worker} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
            "NOINHERIT NOREPLICATION NOBYPASSRLS"
        )
        cls.worker_login = "kappa_linkedin_publish_worker_runtime_login"
        cls.conn.execute(
            f"CREATE ROLE {cls.worker_login} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE "
            "NOREPLICATION NOBYPASSRLS"
        )
        cls.conn.execute(
            sql.SQL("GRANT {} TO {} WITH INHERIT FALSE, SET TRUE, ADMIN FALSE").format(
                sql.Identifier(cls.worker), sql.Identifier(cls.worker_login)
            )
        )
        cls.conn.execute(sql.SQL("CREATE SCHEMA {}").format(cls.schema))
        cls.conn.execute(
            sql.SQL("GRANT USAGE ON SCHEMA {} TO {}, {}, {}").format(
                cls.schema, sql.Identifier(cls.owner), sql.Identifier(cls.executor), sql.Identifier(cls.worker)
            )
        )

        s = cls.schema
        cls.conn.execute(sql.SQL("""
            CREATE TABLE {}.app_users (
                id uuid PRIMARY KEY, status text NOT NULL, deleted_at timestamptz
            );
            CREATE TABLE {}.tenants (id uuid PRIMARY KEY);
            CREATE TABLE {}.tenant_memberships (
                tenant_id uuid NOT NULL REFERENCES {}.tenants(id) ON DELETE CASCADE,
                user_id uuid NOT NULL REFERENCES {}.app_users(id) ON DELETE CASCADE,
                role varchar(20) NOT NULL, status text NOT NULL,
                PRIMARY KEY (tenant_id,user_id)
            );
            CREATE TABLE {}.auth_sessions (
                token_hash char(64) PRIMARY KEY,
                user_id uuid NOT NULL REFERENCES {}.app_users(id) ON DELETE CASCADE,
                authenticated_at timestamptz NOT NULL,
                expires_at timestamptz NOT NULL, revoked_at timestamptz
            );
            CREATE TABLE {}.client_linkedin_oauth_states (
                state_hash char(64) PRIMARY KEY,
                user_id uuid NOT NULL REFERENCES {}.app_users(id) ON DELETE CASCADE,
                tenant_id uuid NOT NULL REFERENCES {}.tenants(id) ON DELETE CASCADE,
                created_at timestamptz NOT NULL DEFAULT NOW(),
                expires_at timestamptz NOT NULL, consumed_at timestamptz,
                CHECK (expires_at > created_at),
                FOREIGN KEY (tenant_id,user_id)
                    REFERENCES {}.tenant_memberships(tenant_id,user_id) ON DELETE CASCADE
            );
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
                revoked_at timestamptz, connection_purpose varchar(24),
                FOREIGN KEY (tenant_id,user_id)
                    REFERENCES {}.tenant_memberships(tenant_id,user_id) ON DELETE CASCADE,
                UNIQUE (id,tenant_id,user_id,provider)
            );
            CREATE UNIQUE INDEX linkedin_connection_identity_unique
                ON {}.external_connections(tenant_id,provider,external_account_id)
                WHERE provider <> 'google_gmail';
            CREATE TABLE {}.linkedin_publish_queue (
                id bigserial PRIMARY KEY,
                tenant_id uuid,
                client_post_id uuid,
                content_hash char(64),
                post_number integer,
                external_connection_id uuid,
                title text,
                content text NOT NULL,
                scheduled_for timestamptz NOT NULL,
                status varchar(30) NOT NULL DEFAULT 'agendado',
                attempts integer NOT NULL DEFAULT 0,
                locked_at timestamptz,
                reconciliation_required_at timestamptz,
                published_at timestamptz,
                linkedin_post_id text,
                linkedin_post_url text,
                error_message text,
                created_at timestamptz NOT NULL DEFAULT NOW(),
                updated_at timestamptz NOT NULL DEFAULT NOW()
            );
            CREATE UNIQUE INDEX linkedin_queue_client_post_unique
                ON {}.linkedin_publish_queue(tenant_id,client_post_id)
                WHERE tenant_id IS NOT NULL AND client_post_id IS NOT NULL;
            CREATE UNIQUE INDEX linkedin_queue_tenant_post_number_unique
                ON {}.linkedin_publish_queue(tenant_id,post_number)
                WHERE tenant_id IS NOT NULL AND post_number IS NOT NULL
                  AND status IN ('aguardando_conexao','agendado','processando','publicado','incerto');
            CREATE TABLE {}.client_linkedin_oauth_tickets (
                ticket_hash char(64) PRIMARY KEY,
                user_id uuid NOT NULL REFERENCES {}.app_users(id) ON DELETE CASCADE,
                tenant_id uuid NOT NULL REFERENCES {}.tenants(id) ON DELETE CASCADE,
                external_connection_id uuid NOT NULL,
                created_at timestamptz NOT NULL DEFAULT NOW(),
                expires_at timestamptz NOT NULL, consumed_at timestamptz,
                external_provider varchar(30) NOT NULL DEFAULT 'linkedin'
                    CHECK (external_provider='linkedin'),
                CHECK (expires_at > created_at),
                FOREIGN KEY (tenant_id,user_id)
                    REFERENCES {}.tenant_memberships(tenant_id,user_id) ON DELETE CASCADE,
                FOREIGN KEY (external_connection_id,tenant_id,user_id,external_provider)
                    REFERENCES {}.external_connections(id,tenant_id,user_id,provider)
                    ON DELETE CASCADE
            );
        """).format(
            s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s, s
        ))

        cls.conn.execute(sql.SQL("""
            CREATE FUNCTION {}.kappa_resolve_session_tenant_context(
                p_session_token_hash text,p_tenant_id uuid,p_require_recent_auth boolean DEFAULT false
            ) RETURNS TABLE(user_id uuid,tenant_id uuid,actor_role varchar(20))
            LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
            BEGIN
                IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{{64}}                   OR p_tenant_id IS NULL THEN RETURN; END IF;
                RETURN QUERY
                SELECT a.user_id,m.tenant_id,m.role
                  FROM {}.auth_sessions a
                  JOIN {}.app_users u ON u.id=a.user_id
                  JOIN {}.tenant_memberships m ON m.user_id=a.user_id
                 WHERE a.token_hash=p_session_token_hash::char(64)
                   AND a.revoked_at IS NULL AND a.expires_at>pg_catalog.now()
                   AND u.status='active' AND u.deleted_at IS NULL
                   AND m.tenant_id=p_tenant_id AND m.status='active'
                   AND (NOT p_require_recent_auth OR
                        a.authenticated_at>=pg_catalog.now()-INTERVAL '15 minutes');
            END;
            $fn$;
        """).format(s, s, s, s))
        cls.conn.execute(sql.SQL("""
            GRANT SELECT (token_hash,user_id,authenticated_at,expires_at,revoked_at)
                ON {}.auth_sessions TO {};
            GRANT SELECT (id,status,deleted_at) ON {}.app_users TO {};
            GRANT SELECT (tenant_id,user_id,role,status) ON {}.tenant_memberships TO {};
            ALTER FUNCTION {}.kappa_resolve_session_tenant_context(text,uuid,boolean)
                OWNER TO {};
        """).format(
            s, sql.Identifier(cls.owner), s, sql.Identifier(cls.owner),
            s, sql.Identifier(cls.owner), s, sql.Identifier(cls.owner)
        ))
        migration = MIGRATION.read_text(encoding="utf-8")
        migration = migration.replace("public.", f'"{cls.schema_name}".')
        migration = migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(migration, prepare=False)
        worker_migration = WORKER_MIGRATION.read_text(encoding="utf-8")
        worker_migration = worker_migration.replace("public.", f'"{cls.schema_name}".')
        worker_migration = worker_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(worker_migration, prepare=False)
        api_migration = PUBLICATION_API_MIGRATION.read_text(encoding="utf-8")
        api_migration = api_migration.replace("public.", f'"{cls.schema_name}".')
        api_migration = api_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(api_migration, prepare=False)
        dispatch_intent_migration = DISPATCH_INTENT_MIGRATION.read_text(encoding="utf-8")
        dispatch_intent_migration = dispatch_intent_migration.replace("public.", f'"{cls.schema_name}".')
        dispatch_intent_migration = dispatch_intent_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(dispatch_intent_migration, prepare=False)
        reconciliation_migration = RECONCILIATION_MIGRATION.read_text(encoding="utf-8")
        reconciliation_migration = reconciliation_migration.replace("public.", f'"{cls.schema_name}".')
        reconciliation_migration = reconciliation_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(reconciliation_migration, prepare=False)
        lease_recovery_migration = LEASE_RECOVERY_MIGRATION.read_text(encoding="utf-8")
        lease_recovery_migration = lease_recovery_migration.replace("public.", f'"{cls.schema_name}".')
        lease_recovery_migration = lease_recovery_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(lease_recovery_migration, prepare=False)
        uncertain_intent_migration = UNCERTAIN_INTENT_MIGRATION.read_text(encoding="utf-8")
        uncertain_intent_migration = uncertain_intent_migration.replace("public.", f'"{cls.schema_name}".')
        uncertain_intent_migration = uncertain_intent_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(uncertain_intent_migration, prepare=False)
        approval_migration = APPROVAL_MIGRATION.read_text(encoding="utf-8")
        approval_migration = approval_migration.replace("public.", f'"{cls.schema_name}".')
        approval_migration = approval_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(approval_migration, prepare=False)
        worker_approval_migration = WORKER_APPROVAL_MIGRATION.read_text(encoding="utf-8")
        worker_approval_migration = worker_approval_migration.replace("public.", f'"{cls.schema_name}".')
        worker_approval_migration = worker_approval_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(worker_approval_migration, prepare=False)
        # Existing worker tests insert queue rows directly. This fixture trigger
        # marks those rows as synthetic, already-approved test data. Individual
        # legacy/bypass tests set the explicit skip flag to preserve NULL tickets.
        cls.conn.execute(sql.SQL("""
            CREATE FUNCTION {}.test_auto_approve_linkedin_queue_row()
            RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $fn$
            DECLARE v_hash char(64);
            BEGIN
                IF NEW.tenant_id IS NOT NULL AND NEW.requested_by_user_id IS NOT NULL
                   AND NEW.approval_id IS NULL
                   AND pg_catalog.current_setting('kappa.test_legacy_approval',true) IS DISTINCT FROM 'on'
                THEN
                    IF NEW.client_post_id IS NULL THEN NEW.client_post_id := pg_catalog.gen_random_uuid(); END IF;
                    IF NEW.content_hash IS NULL THEN NEW.content_hash := pg_catalog.repeat(pg_catalog.md5(NEW.id::text),2); END IF;
                    INSERT INTO {}.linkedin_publication_approvals(
                        tenant_id,user_id,client_post_id,content_hash,expires_at,consumed_at
                    ) VALUES (
                        NEW.tenant_id,NEW.requested_by_user_id,NEW.client_post_id,NEW.content_hash,
                        pg_catalog.clock_timestamp()+INTERVAL '15 minutes',pg_catalog.clock_timestamp()
                    ) RETURNING approval_id INTO NEW.approval_id;
                END IF;
                RETURN NEW;
            END;
            $fn$;
            CREATE TRIGGER test_auto_approve_linkedin_queue_row
            BEFORE INSERT ON {}.linkedin_publish_queue
            FOR EACH ROW EXECUTE FUNCTION {}.test_auto_approve_linkedin_queue_row();
        """).format(s,s,s,s))
        cls.conn.commit()

    @classmethod
    def tearDownClass(cls):
        try:
            cls.conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(cls.schema))
            cls.conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(cls.worker_login)))
            cls.conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(cls.worker)))
            cls.conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(cls.executor)))
            cls.conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(cls.owner)))
            cls.conn.commit()
        finally:
            cls.conn.close()

    def setUp(self):
        self.user = uuid.uuid4()
        self.tenant = uuid.uuid4()
        self.other_user = uuid.uuid4()
        self.other_tenant = uuid.uuid4()
        self.raw_session = "linkedin-session-" + uuid.uuid4().hex
        self.session_hash = hashlib.sha256(self.raw_session.encode()).hexdigest()
        self.state_hash = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        self.ticket_hash = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        s = self.schema
        self.conn.execute(sql.SQL(
            "INSERT INTO {}.app_users(id,status) VALUES (%s,'active'),(%s,'active')"
        ).format(s), (self.user,self.other_user))
        self.conn.execute(sql.SQL("INSERT INTO {}.tenants(id) VALUES (%s),(%s)").format(s),
                          (self.tenant,self.other_tenant))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.tenant_memberships(tenant_id,user_id,role,status)
            VALUES (%s,%s,'owner','active'),(%s,%s,'owner','active')
        """).format(s), (self.tenant,self.user,self.other_tenant,self.other_user))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.auth_sessions(token_hash,user_id,authenticated_at,expires_at)
            VALUES (%s,%s,NOW(),NOW()+INTERVAL '1 hour')
        """).format(s), (self.session_hash,self.user))

    def tearDown(self):
        self.conn.rollback()

    def _as_executor(self, query, params):
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        try:
            return self.conn.execute(query, params).fetchone()
        finally:
            self.conn.execute("RESET ROLE")

    def _issue_approval_ticket(self, session_hash, tenant_id, post_id, content_hash):
        result = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_create_linkedin_publication_approval_for_session(%s,%s,%s,%s)").format(self.schema),
            (session_hash,tenant_id,post_id,content_hash),
        )
        self.assertTrue(result[0], "session must be authorized to issue this approval ticket")
        self.assertIsNotNone(result[1])
        self.assertIsNotNone(result[2])
        return result[1]

    def _as_worker(self, query, params):
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.worker)))
        try:
            return self.conn.execute(query, params).fetchone()
        finally:
            self.conn.execute("RESET ROLE")

    def test_runtime_roles_have_only_capability_execution_not_direct_table_access(self):
        s = self.schema
        protected_tables = ("linkedin_publish_queue", "external_connections", "linkedin_publication_approvals")
        for table in protected_tables:
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                direct_access = self.conn.execute(
                    "SELECT has_table_privilege(%s, %s, %s)",
                    (self.worker, f"{self.schema_name}.{table}", privilege),
                ).fetchone()[0]
                self.assertFalse(direct_access, f"worker unexpectedly has direct {privilege} on {table}")

        self.assertTrue(self.conn.execute(
            "SELECT has_schema_privilege(%s,%s,'USAGE')",
            (self.worker,self.schema_name),
        ).fetchone()[0])
        self.assertFalse(self.conn.execute(
            "SELECT has_schema_privilege(%s,%s,'CREATE')",
            (self.worker,self.schema_name),
        ).fetchone()[0], "worker must not create objects in the application schema")
        sequence_access = self.conn.execute("""
            SELECT EXISTS (
                SELECT 1 FROM pg_catalog.pg_class seq
                JOIN pg_catalog.pg_namespace ns ON ns.oid=seq.relnamespace
                WHERE ns.nspname=%s AND seq.relkind='S'
                  AND (has_sequence_privilege(%s,seq.oid,'USAGE')
                       OR has_sequence_privilege(%s,seq.oid,'SELECT')
                       OR has_sequence_privilege(%s,seq.oid,'UPDATE'))
            )
        """,(self.schema_name,self.worker,self.worker,self.worker)).fetchone()[0]
        self.assertFalse(sequence_access,"worker must not access sequences directly")

        worker_functions = (
            ("kappa_claim_linkedin_publication_for_worker", "uuid,integer"),
            ("kappa_read_linkedin_token_for_publication", "bigint,uuid"),
            ("kappa_finalize_linkedin_publication_success", "bigint,uuid,text,text"),
            ("kappa_mark_linkedin_publication_uncertain", "bigint,uuid,text"),
            ("kappa_retry_linkedin_publication", "bigint,uuid,text,integer"),
            ("kappa_fail_linkedin_publication", "bigint,uuid,text"),
            ("kappa_mark_linkedin_reauthorization_required_for_publication", "bigint,uuid"),
            ("kappa_recover_expired_linkedin_publication_leases", ""),
        )
        for name, signature in worker_functions:
            function_name = f"{self.schema_name}.{name}({signature})"
            self.assertTrue(self.conn.execute(
                "SELECT has_function_privilege(%s, %s, 'EXECUTE')",
                (self.worker, function_name),
            ).fetchone()[0], f"worker cannot execute {name}")
            self.assertFalse(self.conn.execute(
                "SELECT has_function_privilege(%s, %s, 'EXECUTE')",
                (self.executor, function_name),
            ).fetchone()[0], f"API executor unexpectedly can execute {name}")
            public_execute = self.conn.execute("""
                SELECT EXISTS (
                    SELECT 1
                      FROM pg_proc p
                      CROSS JOIN LATERAL aclexplode(
                          COALESCE(p.proacl,acldefault('f'::pg_catalog."char",p.proowner))
                      ) acl
                     WHERE p.oid=%s::regprocedure
                       AND acl.grantee=0
                       AND acl.privilege_type='EXECUTE'
                )
            """, (function_name,)).fetchone()[0]
            self.assertFalse(public_execute, f"PUBLIC unexpectedly can execute {name}")
            function_security = self.conn.execute("""
                SELECT pg_get_userbyid(p.proowner),p.prosecdef,
                       COALESCE(p.proconfig,ARRAY[]::text[])
                  FROM pg_proc p
                 WHERE p.oid=%s::regprocedure
            """, (function_name,)).fetchone()
            self.assertEqual(function_security[0],self.owner,
                             f"{name} must be owned by the non-login capability owner")
            self.assertTrue(function_security[1],f"{name} must be SECURITY DEFINER")
            self.assertIn("search_path=pg_catalog",function_security[2],
                          f"{name} must pin search_path to pg_catalog")

        for role in (self.owner, self.worker):
            flags = self.conn.execute("""
                SELECT rolsuper,rolcanlogin,rolcreatedb,rolcreaterole,
                       rolreplication,rolinherit,rolbypassrls
                  FROM pg_roles WHERE rolname=%s
            """, (role,)).fetchone()
            self.assertEqual(flags,(False,False,False,False,False,False,False))
        self.assertFalse(self.conn.execute(
            "SELECT pg_has_role(%s,%s,'MEMBER')",
            (self.worker,self.owner),
        ).fetchone()[0], "worker must not inherit or assume capability-owner role")
        self.assertFalse(self.conn.execute(
            "SELECT pg_has_role(%s,%s,'MEMBER')",
            (self.executor,self.owner),
        ).fetchone()[0], "API executor must not inherit or assume capability-owner role")

    def test_runtime_login_membership_is_set_only_and_has_no_direct_capabilities(self):
        membership = self.conn.execute("""
            SELECT m.inherit_option,m.set_option,m.admin_option
              FROM pg_catalog.pg_auth_members m
              JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member
              JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=m.roleid
             WHERE member_role.rolname=%s AND granted_role.rolname=%s
        """,(self.worker_login,self.worker)).fetchone()
        self.assertEqual(membership,(False,True,False))

        login_flags = self.conn.execute("""
            SELECT rolcanlogin,rolinherit,rolsuper,rolcreatedb,rolcreaterole,
                   rolreplication,rolbypassrls
              FROM pg_catalog.pg_roles WHERE rolname=%s
        """,(self.worker_login,)).fetchone()
        self.assertEqual(login_flags,(True,False,False,False,False,False,False))
        extra_memberships = self.conn.execute("""
            SELECT count(*) FROM pg_catalog.pg_auth_members
             WHERE member=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=%s)
               AND roleid<>(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=%s)
        """,(self.worker_login,self.worker)).fetchone()[0]
        self.assertEqual(extra_memberships,0)
        memberships_granted_by_login = self.conn.execute("""
            SELECT count(*) FROM pg_catalog.pg_auth_members
             WHERE roleid=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=%s)
        """,(self.worker_login,)).fetchone()[0]
        self.assertEqual(memberships_granted_by_login,0)

        self.assertFalse(self.conn.execute(
            "SELECT has_function_privilege(%s,%s,'EXECUTE')",
            (self.worker_login,f"{self.schema_name}.kappa_claim_linkedin_publication_for_worker(uuid,integer)"),
        ).fetchone()[0], "LOGIN must not inherit executor function privileges")

        worker_functions = (
            ("kappa_claim_linkedin_publication_for_worker", "uuid,integer"),
            ("kappa_read_linkedin_token_for_publication", "bigint,uuid"),
            ("kappa_finalize_linkedin_publication_success", "bigint,uuid,text,text"),
            ("kappa_mark_linkedin_publication_uncertain", "bigint,uuid,text"),
            ("kappa_retry_linkedin_publication", "bigint,uuid,text,integer"),
            ("kappa_fail_linkedin_publication", "bigint,uuid,text"),
            ("kappa_mark_linkedin_reauthorization_required_for_publication", "bigint,uuid"),
            ("kappa_recover_expired_linkedin_publication_leases", ""),
        )
        for name, signature in worker_functions:
            function_name = f"{self.schema_name}.{name}({signature})"
            self.assertFalse(
                self.conn.execute(
                    "SELECT has_function_privilege(%s,%s,'EXECUTE')",
                    (self.worker_login, function_name),
                ).fetchone()[0],
                f"LOGIN must not directly or implicitly execute {name}",
            )
        for table in ("linkedin_publish_queue","external_connections","linkedin_publication_approvals"):
            for privilege in ("SELECT","INSERT","UPDATE","DELETE"):
                self.assertFalse(self.conn.execute(
                    "SELECT has_table_privilege(%s,%s,%s)",
                    (self.worker_login,f"{self.schema_name}.{table}",privilege),
                ).fetchone()[0], f"LOGIN unexpectedly has direct {privilege} on {table}")

        self.assertFalse(self.conn.execute(
            "SELECT has_schema_privilege(%s,%s,'CREATE')",
            (self.worker_login,self.schema_name),
        ).fetchone()[0], "LOGIN must not create objects in the application schema")
        login_sequence_access = self.conn.execute("""
            SELECT EXISTS (
                SELECT 1 FROM pg_catalog.pg_class seq
                JOIN pg_catalog.pg_namespace ns ON ns.oid=seq.relnamespace
                WHERE ns.nspname=%s AND seq.relkind='S'
                  AND (has_sequence_privilege(%s,seq.oid,'USAGE')
                       OR has_sequence_privilege(%s,seq.oid,'SELECT')
                       OR has_sequence_privilege(%s,seq.oid,'UPDATE'))
            )
        """,(self.schema_name,self.worker_login,self.worker_login,self.worker_login)).fetchone()[0]
        self.assertFalse(login_sequence_access,"LOGIN must not access sequences directly")

        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.worker_login)))
        self.assertEqual(
            self.conn.execute("SELECT current_user").fetchone()[0],
            self.worker_login,
        )
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.worker)))
        self.assertEqual(
            self.conn.execute("SELECT current_user").fetchone()[0],
            self.worker,
        )
        self.conn.execute("RESET ROLE")

    def test_publication_api_capabilities_are_session_bound_and_idempotent(self):
        s = self.schema
        post_id = uuid.uuid4()
        content_hash = hashlib.sha256(b"approved publication payload").hexdigest()
        scheduled = __import__("datetime").datetime.now(__import__("datetime").timezone.utc) + __import__("datetime").timedelta(days=1)
        approval_id = self._issue_approval_ticket(self.session_hash,self.tenant,post_id,content_hash)
        query = sql.SQL(
            "SELECT * FROM {}.kappa_create_linkedin_publication_for_session(%s,%s,%s,%s,%s,%s,%s,%s,%s)"
        ).format(s)
        params = (
            self.session_hash,self.tenant,post_id,content_hash,None,
            "Capability test","Approved publication content",scheduled,approval_id,
        )
        created = self._as_executor(query,params)
        self.assertIsNotNone(created)
        self.assertIsNotNone(created[0])
        self.assertEqual(created[1],"aguardando_conexao")
        self.assertTrue(created[2])
        self.assertFalse(created[3])

        replay = self._as_executor(query,params)
        self.assertEqual(replay[0],created[0])
        self.assertFalse(replay[2])
        self.assertFalse(replay[3])

        changed = list(params)
        changed[3] = hashlib.sha256(b"changed publication payload").hexdigest()
        conflict = self._as_executor(query,tuple(changed))
        self.assertIsNone(conflict[0])
        self.assertTrue(conflict[3])

        other_user = uuid.uuid4()
        other_session = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        self.conn.execute(sql.SQL("INSERT INTO {}.app_users(id,status) VALUES (%s,'active')").format(s),(other_user,))
        self.conn.execute(sql.SQL(
            "INSERT INTO {}.tenant_memberships(tenant_id,user_id,role,status) VALUES (%s,%s,'member','active')"
        ).format(s),(self.tenant,other_user))
        self.conn.execute(sql.SQL(
            "INSERT INTO {}.auth_sessions(token_hash,user_id,authenticated_at,expires_at) VALUES (%s,%s,NOW(),NOW()+INTERVAL '1 hour')"
        ).format(s),(other_session,other_user))
        other_approval_id = self._issue_approval_ticket(other_session,self.tenant,post_id,content_hash)
        cross_member = self._as_executor(
            query,
            (other_session,self.tenant,post_id,content_hash,None,"Capability test",
             "Approved publication content",scheduled,other_approval_id),
        )
        self.assertIsNone(cross_member[0])
        self.assertTrue(cross_member[3])

        other_post_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,client_post_id,content_hash,
                 post_number,title,content,scheduled_for,status)
            VALUES (%s,%s,%s,%s,2,'Other member post','Other member approved content',%s,'aguardando_conexao')
        """).format(s),(
            self.tenant,other_user,other_post_id,
            hashlib.sha256(b"other member content").hexdigest(),scheduled,
        ))

        listed = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,100),
        )
        self.assertTrue(listed[0])
        self.assertEqual(listed[1],post_id)
        self.assertEqual(listed[2],created[0])
        own_count = self._as_executor(
            sql.SQL("SELECT count(*) FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s) WHERE client_post_id IS NOT NULL").format(s),
            (self.session_hash,self.tenant,100),
        )
        self.assertEqual(own_count[0],1)

        other_listed = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s)").format(s),
            (other_session,self.tenant,100),
        )
        self.assertTrue(other_listed[0])
        self.assertEqual(other_listed[1],other_post_id)
        other_count = self._as_executor(
            sql.SQL("SELECT count(*) FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s) WHERE client_post_id IS NOT NULL").format(s),
            (other_session,self.tenant,100),
        )
        self.assertEqual(other_count[0],1)

        unauthorized = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.other_tenant,100),
        )
        self.assertFalse(unauthorized[0])
        self.assertIsNone(unauthorized[1])

    def test_reserved_post_number_collision_returns_conflict(self):
        s = self.schema
        scheduled = __import__("datetime").datetime.now(__import__("datetime").timezone.utc) + __import__("datetime").timedelta(days=1)
        query = sql.SQL(
            "SELECT * FROM {}.kappa_create_linkedin_publication_for_session(%s,%s,%s,%s,%s,%s,%s,%s,%s)"
        ).format(s)
        first_post_id = uuid.uuid4()
        first_hash = hashlib.sha256(b"first").hexdigest()
        first_approval_id = self._issue_approval_ticket(self.session_hash,self.tenant,first_post_id,first_hash)
        first = self._as_executor(
            query,
            (self.session_hash,self.tenant,first_post_id,first_hash,
             42,"First","Approved first publication",scheduled,first_approval_id),
        )
        self.assertTrue(first[2])
        second_post_id = uuid.uuid4()
        second_hash = hashlib.sha256(b"second").hexdigest()
        second_approval_id = self._issue_approval_ticket(self.session_hash,self.tenant,second_post_id,second_hash)
        second = self._as_executor(
            query,
            (self.session_hash,self.tenant,second_post_id,second_hash,
             42,"Second","Approved second publication",scheduled,second_approval_id),
        )
        self.assertIsNone(second[0])
        self.assertTrue(second[3])

    def test_api_executor_has_capability_execution_without_direct_queue_access(self):
        s = self.schema
        for table in ("linkedin_publish_queue","external_connections","linkedin_publication_approvals"):
            for privilege in ("SELECT","INSERT","UPDATE","DELETE"):
                self.assertFalse(
                    self.conn.execute(
                        "SELECT has_table_privilege(%s,%s,%s)",
                        (self.executor,f"{self.schema_name}.{table}",privilege),
                    ).fetchone()[0],
                    f"API executor unexpectedly has direct {privilege} on {table}",
                )
        column_grants = self.conn.execute("""
            SELECT EXISTS (
                SELECT 1 FROM information_schema.column_privileges
                 WHERE table_schema=%s
                   AND table_name IN ('linkedin_publish_queue','external_connections','linkedin_publication_approvals')
                   AND grantee IN (%s,%s)
            )
        """,(self.schema_name,self.executor,self.worker)).fetchone()[0]
        self.assertFalse(column_grants,"runtime executors unexpectedly have column-level table grants")
        api_functions = (
            ("kappa_create_linkedin_publication_approval_for_session","text,uuid,uuid,text"),
            ("kappa_create_linkedin_publication_for_session",
             "text,uuid,uuid,text,integer,text,text,timestamptz,uuid"),
            ("kappa_list_linkedin_publications_for_session","text,uuid,integer"),
        )
        for name,signature in api_functions:
            function_name=f"{self.schema_name}.{name}({signature})"
            self.assertTrue(self.conn.execute(
                "SELECT has_function_privilege(%s,%s,'EXECUTE')",
                (self.executor,function_name),
            ).fetchone()[0])
            self.assertFalse(self.conn.execute(
                "SELECT has_function_privilege(%s,%s,'EXECUTE')",
                (self.worker,function_name),
            ).fetchone()[0])
            self.assertFalse(self.conn.execute("""
                SELECT EXISTS (
                    SELECT 1 FROM pg_proc p
                    CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f'::pg_catalog."char",p.proowner))) acl
                    WHERE p.oid=%s::regprocedure AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
                )
            """,(function_name,)).fetchone()[0])
            security=self.conn.execute(
                "SELECT pg_get_userbyid(proowner),prosecdef,proconfig FROM pg_proc WHERE oid=%s::regprocedure",
                (function_name,),
            ).fetchone()
            self.assertEqual(security[0],self.owner)
            self.assertTrue(security[1])
            self.assertIn("search_path=pg_catalog",security[2])

        legacy_signature=f"{self.schema_name}.kappa_create_linkedin_publication_for_session(text,uuid,uuid,text,integer,text,text,timestamptz)"
        for role in (self.executor,self.worker):
            self.assertFalse(self.conn.execute(
                "SELECT has_function_privilege(%s,%s,'EXECUTE')",(role,legacy_signature)
            ).fetchone()[0], "legacy queue capability without approval ticket must be revoked")
        self.assertFalse(self.conn.execute("""
            SELECT EXISTS (
                SELECT 1 FROM pg_proc p
                CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f'::pg_catalog."char",p.proowner))) acl
                WHERE p.oid=%s::regprocedure AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
            )
        """,(legacy_signature,)).fetchone()[0])

    def test_session_bound_start_callback_ticket_status_and_revoke(self):
        s = self.schema
        started = self._as_executor(
            sql.SQL("SELECT {}.kappa_create_linkedin_oauth_state_for_session(%s,%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,self.state_hash,300),
        )
        self.assertTrue(started[0])
        state_valid = self._as_executor(
            sql.SQL("SELECT {}.kappa_linkedin_oauth_state_valid_for_callback(%s)").format(s),
            (self.state_hash,),
        )
        self.assertTrue(state_valid[0])

        completed = self._as_executor(
            sql.SQL("SELECT {}.kappa_complete_linkedin_oauth_for_state(%s,%s,%s,%s,%s,%s,%s,%s,%s)").format(s),
            (self.state_hash,self.ticket_hash,uuid.uuid4(),"linkedin-subject-123",
             "LinkedIn account",["openid","profile","w_member_social"],b"encrypted-access-token",
             None if False else __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
                 + __import__("datetime").timedelta(hours=1),600),
        )
        self.assertTrue(completed[0])

        consumed = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_consume_linkedin_oauth_ticket_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,self.ticket_hash),
        )
        connection_id = consumed[0]
        self.assertIsNotNone(connection_id)
        # Completion tickets are one-time capabilities. A retry/replay from
        # the same authenticated session must not return the connection again.
        replayed = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_consume_linkedin_oauth_ticket_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,self.ticket_hash),
        )
        self.assertIsNone(replayed)

        status = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_connection_status_for_session(%s,%s)").format(s),
            (self.session_hash,self.tenant),
        )
        self.assertEqual(status[0],connection_id)
        self.assertEqual(status[4],"active")
        self.assertNotIn(b"encrypted-access-token",status)

        revoked = self._as_executor(
            sql.SQL("SELECT {}.kappa_revoke_linkedin_connection_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,connection_id),
        )
        self.assertTrue(revoked[0])
        row = self.conn.execute(sql.SQL(
            "SELECT status,access_token_ciphertext FROM {}.external_connections WHERE id=%s"
        ).format(s),(connection_id,)).fetchone()
        self.assertEqual(row,("revoked",None))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'After revoke','Approved text content',
                    NOW()-INTERVAL '1 minute','aguardando_conexao',0)
        """).format(s),(self.tenant,self.user))
        claim_after_revoke=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(claim_after_revoke)

    def test_legacy_tenant_queue_row_without_approval_is_never_claimed(self):
        s = self.schema
        self.conn.execute("SELECT pg_catalog.set_config('kappa.test_legacy_approval','on',true)")
        queue_id = self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Legacy unapproved row','Text without approval',
                    NOW()-INTERVAL '1 minute','agendado',0)
            RETURNING id
        """).format(s), (self.tenant,self.user)).fetchone()[0]
        self.conn.execute("SELECT pg_catalog.set_config('kappa.test_legacy_approval','off',true)")
        self.conn.commit()
        approval_id = self.conn.execute(sql.SQL(
            "SELECT approval_id FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s), (queue_id,)).fetchone()[0]
        self.assertIsNone(approval_id)
        claimed = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(claimed)
        status = self.conn.execute(sql.SQL(
            "SELECT status FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s), (queue_id,)).fetchone()[0]
        self.assertEqual(status,"agendado")

    def test_worker_rejects_revoked_or_payload_mismatched_approval_ticket(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-revoked-approval','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Approval must remain valid','Approved text content',
                    NOW()-INTERVAL '1 minute','agendado',0) RETURNING id
        """).format(s),(self.tenant,self.user)).fetchone()[0]
        approval_id=self.conn.execute(sql.SQL(
            "SELECT approval_id FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()[0]
        self.assertIsNotNone(approval_id)

        self.conn.execute(sql.SQL(
            "UPDATE {}.linkedin_publication_approvals SET revoked_at=NOW() WHERE approval_id=%s"
        ).format(s),(approval_id,))
        revoked_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(revoked_claim)

        self.conn.execute(sql.SQL(
            "UPDATE {}.linkedin_publication_approvals SET revoked_at=NULL,content_hash=%s WHERE approval_id=%s"
        ).format(s),(hashlib.sha256(b"different payload").hexdigest(),approval_id))
        mismatched_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(mismatched_claim)
        status=self.conn.execute(sql.SQL(
            "SELECT status,locked_at FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()
        self.assertEqual(status,("agendado",None))

    def test_worker_accepts_consumed_approval_after_ticket_expiry(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-expired-approval','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Already approved','Approved text content',
                    NOW()-INTERVAL '1 minute','agendado',0) RETURNING id
        """).format(s),(self.tenant,self.user)).fetchone()[0]
        approval_id=self.conn.execute(sql.SQL(
            "SELECT approval_id FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()[0]
        self.conn.execute(sql.SQL(
            "UPDATE {}.linkedin_publication_approvals SET expires_at=NOW()-INTERVAL '1 hour' WHERE approval_id=%s"
        ).format(s),(approval_id,))
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNotNone(claimed)
        self.assertEqual(claimed[0],queue_id)

    def test_worker_claims_same_tenant_owner_and_finalizes_with_lease(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Test','Approved text content',NOW()-INTERVAL '1 minute',
                    'aguardando_conexao',0)
        """).format(s),(self.tenant,self.user))
        lease=uuid.uuid4()
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertIsNotNone(claimed)
        queue_id=claimed[0]
        self.assertEqual(claimed[1],self.tenant)
        self.assertEqual(claimed[2],self.user)
        self.assertEqual(claimed[3],connection_id)
        token=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (queue_id,lease),
        )
        self.assertEqual(token[0],connection_id)
        self.assertEqual(token[5],b"ciphertext")
        finalized=self._as_worker(
            sql.SQL("SELECT {}.kappa_finalize_linkedin_publication_success(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"urn:li:share:123","https://www.linkedin.com/feed/update/urn:li:share:123"),
        )
        self.assertTrue(finalized[0])
        status=self.conn.execute(
            sql.SQL("SELECT status,linkedin_post_id FROM {}.linkedin_publish_queue WHERE id=%s").format(s),
            (queue_id,),
        ).fetchone()
        self.assertEqual(status,("publicado","urn:li:share:123"))

    def test_concurrent_workers_claim_distinct_rows_with_skip_locked(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-skip-locked','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_ids=[]
        for title in ("Concurrent worker A","Concurrent worker B"):
            queue_id=self.conn.execute(sql.SQL("""
                INSERT INTO {}.linkedin_publish_queue
                    (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
                VALUES (%s,%s,%s,'Approved text content',NOW()-INTERVAL '1 minute',
                        'agendado',0) RETURNING id
            """).format(s),(self.tenant,self.user,title)).fetchone()[0]
            queue_ids.append(queue_id)
        self.conn.commit()

        barrier=threading.Barrier(2)
        claimed_ids=[]
        failures=[]

        def claim_one():
            try:
                with psycopg.connect(DATABASE_URL) as worker_conn:
                    worker_conn.execute("SET statement_timeout='20s'")
                    worker_conn.execute("SET ROLE " + self.worker)
                    barrier.wait(timeout=10)
                    row=worker_conn.execute(
                        sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
                        (uuid.uuid4(),120),
                    ).fetchone()
                    worker_conn.commit()
                    claimed_ids.append(row[0] if row else None)
            except Exception as exc:
                failures.append(repr(exc))

        workers=[threading.Thread(target=claim_one) for _ in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=25)

        self.assertFalse(any(worker.is_alive() for worker in workers), "worker claim thread timed out")
        self.assertEqual(failures, [])
        self.assertEqual(len(claimed_ids),2)
        self.assertEqual(set(claimed_ids),set(queue_ids))
        states=self.conn.execute(sql.SQL("""
            SELECT id,status FROM {}.linkedin_publish_queue
             WHERE id=ANY(%s) ORDER BY id
        """).format(s),(queue_ids,)).fetchall()
        self.assertEqual(states,[(queue_ids[0],"processando"),(queue_ids[1],"processando")])

    def test_concurrent_revocation_waits_for_committed_dispatch_intent(self):
        """A real second connection must wait on the connection-row lock held by token read."""
        s = self.schema
        connection_id = uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-concurrent','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s), (connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Concurrent dispatch intent','Approved text content',
                    NOW()-INTERVAL '1 minute','agendado',0)
        """).format(s), (self.tenant,self.user))
        lease = uuid.uuid4()
        claimed = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertIsNotNone(claimed)
        queue_id = claimed[0]
        # Commit fixture and lease so the independent revocation connection can see them.
        self.conn.commit()

        token = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (queue_id,lease),
        )
        self.assertIsNotNone(token)
        self.assertEqual(token[5],b"ciphertext")
        intent_at = self.conn.execute(sql.SQL(
            "SELECT dispatch_intent_at FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()[0]
        self.assertIsNotNone(intent_at)

        application_name = "kappa_linkedin_revoke_" + uuid.uuid4().hex[:16]
        started = threading.Event()
        results = []
        errors = []

        def revoke_on_second_connection():
            try:
                with psycopg.connect(DATABASE_URL, application_name=application_name) as revoker:
                    revoker.execute("SET lock_timeout = '5s'")
                    revoker.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
                    started.set()
                    result = revoker.execute(
                        sql.SQL("SELECT {}.kappa_revoke_linkedin_connection_for_session(%s,%s,%s)").format(s),
                        (self.session_hash,self.tenant,connection_id),
                    ).fetchone()
                    revoker.commit()
                    results.append(result)
            except Exception as exc:  # surfaced in the main test thread
                errors.append(exc)
                started.set()

        thread = threading.Thread(target=revoke_on_second_connection,daemon=True)
        thread.start()
        self.assertTrue(started.wait(timeout=5),"revocation worker did not start")

        # Observe PostgreSQL itself reporting a lock wait; do not infer concurrency
        # from thread scheduling or rely on an arbitrary sleep.
        wait_observed = False
        deadline = time.monotonic() + 5
        with psycopg.connect(DATABASE_URL) as observer:
            while time.monotonic() < deadline:
                activity = observer.execute("""
                    SELECT wait_event_type,state
                      FROM pg_stat_activity
                     WHERE application_name=%s
                """,(application_name,)).fetchone()
                if activity and activity[0] == "Lock" and activity[1] == "active":
                    wait_observed = True
                    break
                if errors or not thread.is_alive():
                    break
                time.sleep(0.01)

        self.assertTrue(wait_observed,"revocation did not enter a PostgreSQL lock wait")
        # The token-read transaction owns the connection row lock until this commit.
        self.conn.commit()
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive(),"revocation remained blocked after dispatch-intent commit")
        self.assertEqual(errors,[])
        self.assertEqual(results,[(True,)])

        state = self.conn.execute(sql.SQL("""
            SELECT q.dispatch_intent_at,c.status,c.access_token_ciphertext
              FROM {}.linkedin_publish_queue q
              JOIN {}.external_connections c ON c.id=q.external_connection_id
             WHERE q.id=%s
        """).format(s,s),(queue_id,)).fetchone()
        self.assertIsNotNone(state[0])
        self.assertEqual(state[1],"revoked")
        self.assertIsNone(state[2])

    def test_revocation_after_dispatch_intent_is_serialized_and_auditable(self):
        s = self.schema
        connection_id = uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-intent','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s), (connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Dispatch intent','Approved text content',
                    NOW()-INTERVAL '1 minute','agendado',0)
        """).format(s), (self.tenant,self.user))
        lease = uuid.uuid4()
        claimed = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertIsNotNone(claimed)
        token = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (claimed[0],lease),
        )
        self.assertIsNotNone(token)
        self.assertEqual(token[5],b"ciphertext")
        intent_at = self.conn.execute(sql.SQL(
            "SELECT dispatch_intent_at FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(claimed[0],)).fetchone()[0]
        self.assertIsNotNone(intent_at)
        # The worker commits this capability transaction before making HTTP.
        self.conn.commit()
        revoked = self._as_executor(
            sql.SQL("SELECT {}.kappa_revoke_linkedin_connection_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,connection_id),
        )
        self.assertTrue(revoked[0])
        state = self.conn.execute(sql.SQL("""
            SELECT q.dispatch_intent_at,c.status,c.access_token_ciphertext
              FROM {}.linkedin_publish_queue q
              JOIN {}.external_connections c ON c.id=q.external_connection_id
             WHERE q.id=%s
        """).format(s,s),(claimed[0],)).fetchone()
        self.assertIsNotNone(state[0])
        self.assertEqual(state[1],"revoked")
        self.assertIsNone(state[2])
        # Revocation after the durable dispatch boundary must not permit a
        # second token read; the worker may only finish the already-authorized
        # in-flight attempt and reconcile/finalize its outcome.
        token_after_revoke=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (claimed[0],lease),
        )
        self.assertIsNone(token_after_revoke)
        late_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(late_claim)

    def test_revocation_after_claim_blocks_worker_token_read(self):
        s = self.schema
        connection_id = uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-revoke-race','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s), (connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Revoke race','Approved text content',
                    NOW()-INTERVAL '1 minute','agendado',0)
        """).format(s), (self.tenant,self.user))
        lease = uuid.uuid4()
        claimed = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertIsNotNone(claimed)

        revoked = self._as_executor(
            sql.SQL("SELECT {}.kappa_revoke_linkedin_connection_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,connection_id),
        )
        self.assertTrue(revoked[0])

        token_after_revoke = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (claimed[0],lease),
        )
        self.assertIsNone(token_after_revoke)

    def test_uncertain_capability_refuses_pre_dispatch_lease_and_accepts_dispatch_intent(self):
        s=self.schema
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,
                 attempts,lease_token,lease_expires_at)
            VALUES (%s,%s,'Pre-dispatch exception','Approved text content',
                    NOW()-INTERVAL '1 minute','processando',1,%s,NOW()+INTERVAL '2 minutes')
            RETURNING id
        """).format(s),(self.tenant,self.user,uuid.uuid4())).fetchone()[0]
        lease=self.conn.execute(sql.SQL(
            "SELECT lease_token FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()[0]

        before_intent=self._as_worker(
            sql.SQL("SELECT {}.kappa_mark_linkedin_publication_uncertain(%s,%s,%s)").format(s),
            (queue_id,lease,"linkedin_worker_unexpected_error"),
        )
        self.assertFalse(before_intent[0])
        state=self.conn.execute(sql.SQL("""
            SELECT status,reconciliation_required_at,dispatch_intent_at
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state,("processando",None,None))

        self.conn.execute(sql.SQL("""
            UPDATE {}.linkedin_publish_queue
               SET dispatch_intent_at=NOW()
             WHERE id=%s
        """).format(s),(queue_id,))
        after_intent=self._as_worker(
            sql.SQL("SELECT {}.kappa_mark_linkedin_publication_uncertain(%s,%s,%s)").format(s),
            (queue_id,lease,"linkedin_network_outcome_unknown"),
        )
        self.assertTrue(after_intent[0])
        state=self.conn.execute(sql.SQL("""
            SELECT status,reconciliation_required_at,dispatch_intent_at
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state[0],"incerto")
        self.assertIsNotNone(state[1])
        self.assertIsNotNone(state[2])

    def test_expired_pre_dispatch_lease_is_safely_requeued_without_consuming_attempt(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-pre-dispatch','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Test','Approved text content',NOW()-INTERVAL '1 minute',
                    'agendado',0) RETURNING id
        """).format(s),(self.tenant,self.user)).fetchone()[0]
        lease=uuid.uuid4()
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertEqual(claimed[0],queue_id)
        self.conn.execute(sql.SQL("""
            UPDATE {}.linkedin_publish_queue
               SET lease_expires_at=NOW()-INTERVAL '1 second'
             WHERE id=%s
        """).format(s),(queue_id,))
        recovered=self._as_worker(
            sql.SQL("SELECT {}.kappa_recover_expired_linkedin_publication_leases()").format(s),
            (),
        )
        self.assertEqual(recovered[0],1)
        state=self.conn.execute(sql.SQL("""
            SELECT status,reconciliation_required_at,attempts,dispatch_intent_at,
                   scheduled_for>NOW(),last_error_code
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state[0],"agendado")
        self.assertIsNone(state[1])
        self.assertEqual(state[2],0)
        self.assertIsNone(state[3])
        self.assertTrue(state[4])
        self.assertEqual(state[5],"worker_interrupted_before_dispatch")
        stale_finalize=self._as_worker(
            sql.SQL("SELECT {}.kappa_finalize_linkedin_publication_success(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"urn:li:share:late","https://www.linkedin.com/feed/update/urn:li:share:late"),
        )
        self.assertFalse(stale_finalize[0])
        stale_token=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (queue_id,lease),
        )
        self.assertIsNone(stale_token)
        stale_retry=self._as_worker(
            sql.SQL("SELECT {}.kappa_retry_linkedin_publication(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"late_retry",30),
        )
        self.assertFalse(stale_retry[0])
        stale_fail=self._as_worker(
            sql.SQL("SELECT {}.kappa_fail_linkedin_publication(%s,%s,%s)").format(s),
            (queue_id,lease,"late_failure"),
        )
        self.assertFalse(stale_fail[0])
        stale_uncertain=self._as_worker(
            sql.SQL("SELECT {}.kappa_mark_linkedin_publication_uncertain(%s,%s,%s)").format(s),
            (queue_id,lease,"late_uncertain"),
        )
        self.assertFalse(stale_uncertain[0])
        final_state=self.conn.execute(sql.SQL("""
            SELECT status,attempts,last_error_code
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(final_state,("agendado",0,"worker_interrupted_before_dispatch"))
        # Simulate a later worker process after the recovery delay: the safe
        # pre-dispatch item is claimable again and the refunded attempt is reused.
        self.conn.execute(sql.SQL("""
            UPDATE {}.linkedin_publish_queue SET scheduled_for=NOW()-INTERVAL '1 second'
             WHERE id=%s
        """).format(s),(queue_id,))
        restarted_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertEqual(restarted_claim[0],queue_id)
        self.assertEqual(restarted_claim[6],1)

    def test_fifth_retryable_attempt_transitions_to_terminal_failure(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-attempt-cap','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Attempt cap','Approved text content',NOW()-INTERVAL '1 minute',
                    'agendado',4) RETURNING id
        """).format(s),(self.tenant,self.user)).fetchone()[0]
        lease=uuid.uuid4()
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertEqual(claimed[0],queue_id)
        self.assertEqual(claimed[6],5)
        retried=self._as_worker(
            sql.SQL("SELECT {}.kappa_retry_linkedin_publication(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"linkedin_rate_limited",30),
        )
        self.assertTrue(retried[0])
        state=self.conn.execute(sql.SQL("""
            SELECT status,attempts,last_error_code,lease_token,lease_expires_at
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state,("falhou",5,"linkedin_rate_limited",None,None))
        stale_retry=self._as_worker(
            sql.SQL("SELECT {}.kappa_retry_linkedin_publication(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"late_retry_after_terminal",30),
        )
        self.assertFalse(stale_retry[0])
        stale_fail=self._as_worker(
            sql.SQL("SELECT {}.kappa_fail_linkedin_publication(%s,%s,%s)").format(s),
            (queue_id,lease,"late_failure_after_terminal"),
        )
        self.assertFalse(stale_fail[0])
        stale_finalize=self._as_worker(
            sql.SQL("SELECT {}.kappa_finalize_linkedin_publication_success(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"urn:li:share:late-terminal","https://www.linkedin.com/feed/update/urn:li:share:late-terminal"),
        )
        self.assertFalse(stale_finalize[0])
        terminal_state=self.conn.execute(sql.SQL("""
            SELECT status,attempts,last_error_code FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(terminal_state,("falhou",5,"linkedin_rate_limited"))
        no_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(no_claim)

    def test_expired_post_dispatch_lease_becomes_uncertain_not_retryable(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-post-dispatch','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Test','Approved text content',NOW()-INTERVAL '1 minute',
                    'agendado',0) RETURNING id
        """).format(s),(self.tenant,self.user)).fetchone()[0]
        lease=uuid.uuid4()
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertEqual(claimed[0],queue_id)
        token=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (queue_id,lease),
        )
        self.assertIsNotNone(token)
        self.conn.commit()
        self.conn.execute(sql.SQL("""
            UPDATE {}.linkedin_publish_queue
               SET lease_expires_at=NOW()-INTERVAL '1 second'
             WHERE id=%s
        """).format(s),(queue_id,))
        recovered=self._as_worker(
            sql.SQL("SELECT {}.kappa_recover_expired_linkedin_publication_leases()").format(s),
            (),
        )
        self.assertEqual(recovered[0],1)
        state=self.conn.execute(sql.SQL("""
            SELECT status,reconciliation_required_at,attempts,dispatch_intent_at
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state[0],"incerto")
        self.assertIsNotNone(state[1])
        self.assertEqual(state[2],1)
        self.assertIsNotNone(state[3])
        stale_finalize=self._as_worker(
            sql.SQL("SELECT {}.kappa_finalize_linkedin_publication_success(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"urn:li:share:late","https://www.linkedin.com/feed/update/urn:li:share:late"),
        )
        self.assertFalse(stale_finalize[0])
        stale_token=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (queue_id,lease),
        )
        self.assertIsNone(stale_token)
        stale_retry=self._as_worker(
            sql.SQL("SELECT {}.kappa_retry_linkedin_publication(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"late_retry_after_dispatch",30),
        )
        self.assertFalse(stale_retry[0])
        stale_fail=self._as_worker(
            sql.SQL("SELECT {}.kappa_fail_linkedin_publication(%s,%s,%s)").format(s),
            (queue_id,lease,"late_failure_after_dispatch"),
        )
        self.assertFalse(stale_fail[0])
        stale_uncertain=self._as_worker(
            sql.SQL("SELECT {}.kappa_mark_linkedin_publication_uncertain(%s,%s,%s)").format(s),
            (queue_id,lease,"late_uncertain_after_dispatch"),
        )
        self.assertFalse(stale_uncertain[0])
        final_state=self.conn.execute(sql.SQL("""
            SELECT status,attempts,reconciliation_required_at IS NOT NULL
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(final_state,("incerto",1,True))
        # A restarted worker must never reclaim a post whose dispatch outcome
        # is ambiguous; only the reconciliation workflow may resolve it.
        restarted_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(restarted_claim)

    def test_recent_authentication_is_required_to_start_oauth(self):
        s=self.schema
        stale_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.auth_sessions(token_hash,user_id,authenticated_at,expires_at)
            VALUES (%s,%s,NOW()-INTERVAL '30 minutes',NOW()+INTERVAL '1 hour')
        """).format(s),(stale_hash,self.user))
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        try:
            with self.assertRaises(psycopg.Error):
                self.conn.execute(sql.SQL(
                    "SELECT {}.kappa_create_linkedin_oauth_state_for_session(%s,%s,%s,%s)"
                ).format(s),(stale_hash,self.tenant,hashlib.sha256(uuid.uuid4().bytes).hexdigest(),300))
        finally:
            # An expected SQL exception aborts the current transaction; rollback
            # also resets SET ROLE before the next test.
            self.conn.rollback()

    def test_cross_tenant_session_cannot_consume_completion_ticket(self):
        s=self.schema
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.auth_sessions(token_hash,user_id,authenticated_at,expires_at)
            VALUES (%s,%s,NOW(),NOW()+INTERVAL '1 hour')
        """).format(s),(hashlib.sha256(uuid.uuid4().bytes).hexdigest(),self.other_user))
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject','Test account',
                    ARRAY['w_member_social']::text[],%s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.client_linkedin_oauth_tickets
                (ticket_hash,user_id,tenant_id,external_connection_id,expires_at)
            VALUES (%s,%s,%s,%s,NOW()+INTERVAL '5 minutes')
        """).format(s),(self.ticket_hash,self.user,self.tenant,connection_id))
        # A different tenant selector cannot resolve the first user's session.
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        try:
            with self.assertRaises(psycopg.Error):
                self.conn.execute(sql.SQL(
                    "SELECT * FROM {}.kappa_consume_linkedin_oauth_ticket_for_session(%s,%s,%s)"
                ).format(s),(self.session_hash,self.other_tenant,self.ticket_hash)).fetchone()
        finally:
            self.conn.rollback()


    def test_worker_never_claims_legacy_or_future_scheduled_rows(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-future','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES
                (NULL,NULL,'Legacy','Legacy queue row',NOW()-INTERVAL '1 hour','agendado',0),
                (%s,%s,'Future','Future tenant row',NOW()+INTERVAL '1 day','agendado',0)
        """).format(s),(self.tenant,self.user))
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(claimed)

    def test_revoked_session_cannot_start_linkedin_oauth(self):
        s=self.schema
        revoked_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.auth_sessions(token_hash,user_id,authenticated_at,expires_at,revoked_at)
            VALUES (%s,%s,NOW(),NOW()+INTERVAL '1 hour',NOW())
        """).format(s),(revoked_hash,self.user))
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        rejected=False
        try:
            self.conn.execute(sql.SQL(
                "SELECT {}.kappa_create_linkedin_oauth_state_for_session(%s,%s,%s,%s)"
            ).format(s),(revoked_hash,self.tenant,hashlib.sha256(uuid.uuid4().bytes).hexdigest(),300))
        except psycopg.Error:
            rejected=True
        finally:
            self.conn.rollback()
        self.assertTrue(rejected)



    def _create_uncertain_queue_row(self, *, tenant=None, user=None):
        s=self.schema
        return self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,
                 attempts,reconciliation_required_at,last_error_code,error_message)
            VALUES (%s,%s,'Uncertain post','Approved text content',
                    NOW()-INTERVAL '1 minute','incerto',1,NOW(),
                    'linkedin_network_outcome_unknown','linkedin_network_outcome_unknown')
            RETURNING id
        """).format(s),(tenant or self.tenant,user or self.user)).fetchone()[0]

    def test_uncertain_reconciliation_confirm_published_is_session_bound_and_audited(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        result=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'confirm_published',%s,%s,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,"urn:li:share:confirmed",
             "https://www.linkedin.com/feed/update/urn:li:share:confirmed",
             "Verified post visible in the member profile"),
        )
        self.assertEqual(result,(True,True,"publicado"))
        state=self.conn.execute(sql.SQL("""
            SELECT status,linkedin_post_id,linkedin_post_url,reconciliation_required_at
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state,("publicado","urn:li:share:confirmed",
            "https://www.linkedin.com/feed/update/urn:li:share:confirmed",None))
        audit=self.conn.execute(sql.SQL("""
            SELECT tenant_id,actor_user_id,decision,linkedin_post_id,evidence_note
              FROM {}.linkedin_publication_reconciliation_audit WHERE queue_id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(audit,(self.tenant,self.user,"confirm_published",
            "urn:li:share:confirmed","Verified post visible in the member profile"))

    def test_uncertain_reconciliation_rejects_url_without_post_identifier(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        with self.assertRaises(psycopg.Error):
            self._as_executor(
                sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                    %s,%s,%s,'confirm_published',%s,%s,%s)""").format(s),
                (self.session_hash,self.tenant,queue_id,"urn:li:share:missing-url-id",
                 "https://www.linkedin.com/feed/update/",
                 "URL must include the actual post path identifier"),
            )
        self.conn.rollback()
        state=self.conn.execute(sql.SQL(
            "SELECT status FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()
        self.assertEqual(state[0],"incerto")

    def test_uncertain_reconciliation_rejects_dot_segments_in_post_url(self):
        s=self.schema
        for invalid_url in (
            "https://www.linkedin.com/feed/update/../other",
            "https://www.linkedin.com/posts/./other",
            "https://www.linkedin.com/feed/update/..",
        ):
            queue_id=self._create_uncertain_queue_row()
            with self.assertRaises(psycopg.Error):
                self._as_executor(
                    sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                        %s,%s,%s,'confirm_published',%s,%s,%s)""").format(s),
                    (self.session_hash,self.tenant,queue_id,"urn:li:share:dot-segment",
                     invalid_url,"Dot path segments are not valid post identifiers"),
                )
            self.conn.rollback()
            state=self.conn.execute(sql.SQL(
                "SELECT status FROM {}.linkedin_publish_queue WHERE id=%s"
            ).format(s),(queue_id,)).fetchone()
            self.assertEqual(state[0],"incerto")

    def test_uncertain_reconciliation_rejects_untrusted_post_url_authorities_and_suffixes(self):
        s=self.schema
        invalid_urls=(
            "https://linkedin.com.evil.example/feed/update/urn:li:share:x",
            "https://www.linkedin.com.evil.example/feed/update/urn:li:share:x",
            "https://www.linkedin.com:8443/feed/update/urn:li:share:x",
            "https://user@www.linkedin.com/feed/update/urn:li:share:x",
            "https://www.linkedin.com/feed/update/urn:li:share:x?redirect=https://evil.example",
            "https://www.linkedin.com/feed/update/urn:li:share:x#fragment",
            "https://www.linkedin.com/feed/update/urn:li:share:x trailing",
        )
        for invalid_url in invalid_urls:
            queue_id=self._create_uncertain_queue_row()
            with self.assertRaises(psycopg.Error):
                self._as_executor(
                    sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                        %s,%s,%s,'confirm_published',%s,%s,%s)""").format(s),
                    (self.session_hash,self.tenant,queue_id,"urn:li:share:untrusted-url",
                     invalid_url,"URL authority and path must be canonical LinkedIn post URL"),
                )
            self.conn.rollback()
            state=self.conn.execute(sql.SQL(
                "SELECT status,reconciliation_required_at FROM {}.linkedin_publish_queue WHERE id=%s"
            ).format(s),(queue_id,)).fetchone()
            self.assertEqual(state[0],"incerto")
            self.assertIsNotNone(state[1])

    def test_uncertain_reconciliation_close_never_requeues(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        result=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,
             "Checked member profile and confirmed no post exists"),
        )
        self.assertEqual(result,(True,True,"falhou"))
        state=self.conn.execute(sql.SQL("""
            SELECT status,reconciliation_required_at,scheduled_for,last_error_code
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state[0],"falhou")
        self.assertIsNone(state[1])
        self.assertEqual(state[3],"reconciliation_closed_not_published")
        self.assertEqual(self.conn.execute(sql.SQL("""
            SELECT count(*) FROM {}.linkedin_publication_reconciliation_audit
             WHERE queue_id=%s
        """).format(s),(queue_id,)).fetchone()[0],1)

    def test_uncertain_reconciliation_denies_cross_tenant_and_replay(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        denied=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.other_tenant,queue_id,
             "Unauthorized tenant attempt rejected"),
        )
        self.assertEqual(denied,(False,False,None))
        accepted=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,
             "Checked member profile and confirmed no post exists"),
        )
        self.assertEqual(accepted,(True,True,"falhou"))
        replay=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,
             "Repeated resolution must not be accepted"),
        )
        self.assertEqual(replay,(True,False,None))
        self.assertEqual(self.conn.execute(sql.SQL("""
            SELECT count(*) FROM {}.linkedin_publication_reconciliation_audit WHERE queue_id=%s
        """).format(s),(queue_id,)).fetchone()[0],1)

    def test_concurrent_uncertain_resolutions_serialize_to_one_audit_event(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        self.conn.commit()
        first=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,
             "First resolution closes the ambiguous attempt"),
        )
        self.assertEqual(first,(True,True,"falhou"))

        application_name="kappa_linkedin_reconcile_"+uuid.uuid4().hex[:12]
        started=threading.Event()
        results=[]
        errors=[]

        def resolve_on_second_connection():
            try:
                with psycopg.connect(DATABASE_URL,application_name=application_name) as second:
                    second.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
                    started.set()
                    result=second.execute(sql.SQL("""
                        SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                            %s,%s,%s,'close_not_published',NULL,NULL,%s)
                    """).format(s),(
                        self.session_hash,self.tenant,queue_id,
                        "Second concurrent resolution must lose",
                    )).fetchone()
                    second.commit()
                    results.append(result)
            except Exception as exc:
                errors.append(exc)
                started.set()

        thread=threading.Thread(target=resolve_on_second_connection,daemon=True)
        thread.start()
        self.assertTrue(started.wait(timeout=5),"second resolution did not start")
        wait_observed=False
        deadline=time.monotonic()+5
        with psycopg.connect(DATABASE_URL) as observer:
            while time.monotonic()<deadline:
                activity=observer.execute("""
                    SELECT wait_event_type,state FROM pg_stat_activity
                     WHERE application_name=%s
                """,(application_name,)).fetchone()
                if activity and activity[0]=="Lock" and activity[1]=="active":
                    wait_observed=True
                    break
                if errors or not thread.is_alive():
                    break
                time.sleep(0.01)
        self.assertTrue(wait_observed,"second resolver did not wait on the queue row lock")
        self.conn.commit()
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive(),"second resolver remained blocked after first commit")
        self.assertEqual(errors,[])
        self.assertEqual(results,[(True,False,None)])
        self.assertEqual(self.conn.execute(sql.SQL("""
            SELECT count(*) FROM {}.linkedin_publication_reconciliation_audit WHERE queue_id=%s
        """).format(s),(queue_id,)).fetchone()[0],1)

    def test_uncertain_reconciliation_rejects_invalid_decision_and_audit_mutation(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        try:
            with self.assertRaises(psycopg.Error):
                self.conn.execute(sql.SQL("""
                    SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                        %s,%s,%s,NULL,NULL,NULL,%s)
                """).format(s),(self.session_hash,self.tenant,queue_id,
                    "Invalid decision must not mutate state"))
        finally:
            self.conn.rollback()
        # API executor has EXECUTE but no direct audit table privileges.
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        try:
            with self.assertRaises(psycopg.Error):
                self.conn.execute(sql.SQL(
                    "SELECT * FROM {}.linkedin_publication_reconciliation_audit"
                ).format(s))
        finally:
            self.conn.rollback()


    def test_reconciliation_audit_rejects_update_delete_and_truncate_even_for_owner(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        result=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,
             "Confirmed absence of post in the member profile"),
        )
        self.assertEqual(result,(True,True,"falhou"))
        self.conn.commit()

        audit_table=sql.SQL("{}.linkedin_publication_reconciliation_audit").format(s)
        mutation_statements=(
            sql.SQL("UPDATE {} SET evidence_note='tampered evidence' WHERE queue_id=%s").format(audit_table),
            sql.SQL("DELETE FROM {} WHERE queue_id=%s").format(audit_table),
            sql.SQL("TRUNCATE TABLE {}").format(audit_table),
        )
        for statement in mutation_statements:
            self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.owner)))
            try:
                with self.assertRaises(psycopg.Error):
                    if "%s" in statement.as_string(self.conn):
                        self.conn.execute(statement,(queue_id,))
                    else:
                        self.conn.execute(statement)
            finally:
                self.conn.rollback()

        remaining=self.conn.execute(sql.SQL(
            "SELECT count(*) FROM {} WHERE queue_id=%s"
        ).format(audit_table),(queue_id,)).fetchone()[0]
        self.assertEqual(remaining,1)


if __name__ == "__main__":
    unittest.main()

                   OR p_tenant_id IS NULL THEN RETURN; END IF;
                RETURN QUERY
                SELECT a.user_id,m.tenant_id,m.role
                  FROM {}.auth_sessions a
                  JOIN {}.app_users u ON u.id=a.user_id
                  JOIN {}.tenant_memberships m ON m.user_id=a.user_id
                 WHERE a.token_hash=p_session_token_hash::char(64)
                   AND a.revoked_at IS NULL AND a.expires_at>pg_catalog.now()
                   AND u.status='active' AND u.deleted_at IS NULL
                   AND m.tenant_id=p_tenant_id AND m.status='active'
                   AND (NOT p_require_recent_auth OR
                        a.authenticated_at>=pg_catalog.now()-INTERVAL '15 minutes');
            END;
            $fn$;
        """).format(s, s, s, s))
        cls.conn.execute(sql.SQL("""
            GRANT SELECT (token_hash,user_id,authenticated_at,expires_at,revoked_at)
                ON {}.auth_sessions TO {};
            GRANT SELECT (id,status,deleted_at) ON {}.app_users TO {};
            GRANT SELECT (tenant_id,user_id,role,status) ON {}.tenant_memberships TO {};
            ALTER FUNCTION {}.kappa_resolve_session_tenant_context(text,uuid,boolean)
                OWNER TO {};
        """).format(
            s, sql.Identifier(cls.owner), s, sql.Identifier(cls.owner),
            s, sql.Identifier(cls.owner), s, sql.Identifier(cls.owner)
        ))
        migration = MIGRATION.read_text(encoding="utf-8")
        migration = migration.replace("public.", f'"{cls.schema_name}".')
        migration = migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(migration, prepare=False)
        worker_migration = WORKER_MIGRATION.read_text(encoding="utf-8")
        worker_migration = worker_migration.replace("public.", f'"{cls.schema_name}".')
        worker_migration = worker_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(worker_migration, prepare=False)
        api_migration = PUBLICATION_API_MIGRATION.read_text(encoding="utf-8")
        api_migration = api_migration.replace("public.", f'"{cls.schema_name}".')
        api_migration = api_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(api_migration, prepare=False)
        dispatch_intent_migration = DISPATCH_INTENT_MIGRATION.read_text(encoding="utf-8")
        dispatch_intent_migration = dispatch_intent_migration.replace("public.", f'"{cls.schema_name}".')
        dispatch_intent_migration = dispatch_intent_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(dispatch_intent_migration, prepare=False)
        reconciliation_migration = RECONCILIATION_MIGRATION.read_text(encoding="utf-8")
        reconciliation_migration = reconciliation_migration.replace("public.", f'"{cls.schema_name}".')
        reconciliation_migration = reconciliation_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(reconciliation_migration, prepare=False)
        lease_recovery_migration = LEASE_RECOVERY_MIGRATION.read_text(encoding="utf-8")
        lease_recovery_migration = lease_recovery_migration.replace("public.", f'"{cls.schema_name}".')
        lease_recovery_migration = lease_recovery_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(lease_recovery_migration, prepare=False)
        uncertain_intent_migration = UNCERTAIN_INTENT_MIGRATION.read_text(encoding="utf-8")
        uncertain_intent_migration = uncertain_intent_migration.replace("public.", f'"{cls.schema_name}".')
        uncertain_intent_migration = uncertain_intent_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(uncertain_intent_migration, prepare=False)
        approval_migration = APPROVAL_MIGRATION.read_text(encoding="utf-8")
        approval_migration = approval_migration.replace("public.", f'"{cls.schema_name}".')
        approval_migration = approval_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(approval_migration, prepare=False)
        worker_approval_migration = WORKER_APPROVAL_MIGRATION.read_text(encoding="utf-8")
        worker_approval_migration = worker_approval_migration.replace("public.", f'"{cls.schema_name}".')
        worker_approval_migration = worker_approval_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(worker_approval_migration, prepare=False)
        # Existing worker tests insert queue rows directly. This fixture trigger
        # marks those rows as synthetic, already-approved test data. Individual
        # legacy/bypass tests set the explicit skip flag to preserve NULL tickets.
        cls.conn.execute(sql.SQL("""
            CREATE FUNCTION {}.test_auto_approve_linkedin_queue_row()
            RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $fn$
            DECLARE v_hash char(64);
            BEGIN
                IF NEW.tenant_id IS NOT NULL AND NEW.requested_by_user_id IS NOT NULL
                   AND NEW.approval_id IS NULL
                   AND pg_catalog.current_setting('kappa.test_legacy_approval',true) IS DISTINCT FROM 'on'
                THEN
                    IF NEW.client_post_id IS NULL THEN NEW.client_post_id := pg_catalog.gen_random_uuid(); END IF;
                    IF NEW.content_hash IS NULL THEN NEW.content_hash := pg_catalog.repeat(pg_catalog.md5(NEW.id::text),2); END IF;
                    INSERT INTO {}.linkedin_publication_approvals(
                        tenant_id,user_id,client_post_id,content_hash,expires_at,consumed_at
                    ) VALUES (
                        NEW.tenant_id,NEW.requested_by_user_id,NEW.client_post_id,NEW.content_hash,
                        pg_catalog.clock_timestamp()+INTERVAL '15 minutes',pg_catalog.clock_timestamp()
                    ) RETURNING approval_id INTO NEW.approval_id;
                END IF;
                RETURN NEW;
            END;
            $fn$;
            CREATE TRIGGER test_auto_approve_linkedin_queue_row
            BEFORE INSERT ON {}.linkedin_publish_queue
            FOR EACH ROW EXECUTE FUNCTION {}.test_auto_approve_linkedin_queue_row();
        """).format(s,s,s,s))
        cls.conn.commit()

    @classmethod
    def tearDownClass(cls):
        try:
            cls.conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(cls.schema))
            cls.conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(cls.worker_login)))
            cls.conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(cls.worker)))
            cls.conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(cls.executor)))
            cls.conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(cls.owner)))
            cls.conn.commit()
        finally:
            cls.conn.close()

    def setUp(self):
        self.user = uuid.uuid4()
        self.tenant = uuid.uuid4()
        self.other_user = uuid.uuid4()
        self.other_tenant = uuid.uuid4()
        self.raw_session = "linkedin-session-" + uuid.uuid4().hex
        self.session_hash = hashlib.sha256(self.raw_session.encode()).hexdigest()
        self.state_hash = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        self.ticket_hash = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        s = self.schema
        self.conn.execute(sql.SQL(
            "INSERT INTO {}.app_users(id,status) VALUES (%s,'active'),(%s,'active')"
        ).format(s), (self.user,self.other_user))
        self.conn.execute(sql.SQL("INSERT INTO {}.tenants(id) VALUES (%s),(%s)").format(s),
                          (self.tenant,self.other_tenant))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.tenant_memberships(tenant_id,user_id,role,status)
            VALUES (%s,%s,'owner','active'),(%s,%s,'owner','active')
        """).format(s), (self.tenant,self.user,self.other_tenant,self.other_user))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.auth_sessions(token_hash,user_id,authenticated_at,expires_at)
            VALUES (%s,%s,NOW(),NOW()+INTERVAL '1 hour')
        """).format(s), (self.session_hash,self.user))

    def tearDown(self):
        self.conn.rollback()

    def _as_executor(self, query, params):
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        try:
            return self.conn.execute(query, params).fetchone()
        finally:
            self.conn.execute("RESET ROLE")

    def _issue_approval_ticket(self, session_hash, tenant_id, post_id, content_hash):
        result = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_create_linkedin_publication_approval_for_session(%s,%s,%s,%s)").format(self.schema),
            (session_hash,tenant_id,post_id,content_hash),
        )
        self.assertTrue(result[0], "session must be authorized to issue this approval ticket")
        self.assertIsNotNone(result[1])
        self.assertIsNotNone(result[2])
        return result[1]

    def _as_worker(self, query, params):
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.worker)))
        try:
            return self.conn.execute(query, params).fetchone()
        finally:
            self.conn.execute("RESET ROLE")

    def test_runtime_roles_have_only_capability_execution_not_direct_table_access(self):
        s = self.schema
        protected_tables = ("linkedin_publish_queue", "external_connections", "linkedin_publication_approvals")
        for table in protected_tables:
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                direct_access = self.conn.execute(
                    "SELECT has_table_privilege(%s, %s, %s)",
                    (self.worker, f"{self.schema_name}.{table}", privilege),
                ).fetchone()[0]
                self.assertFalse(direct_access, f"worker unexpectedly has direct {privilege} on {table}")

        self.assertTrue(self.conn.execute(
            "SELECT has_schema_privilege(%s,%s,'USAGE')",
            (self.worker,self.schema_name),
        ).fetchone()[0])
        self.assertFalse(self.conn.execute(
            "SELECT has_schema_privilege(%s,%s,'CREATE')",
            (self.worker,self.schema_name),
        ).fetchone()[0], "worker must not create objects in the application schema")
        sequence_access = self.conn.execute("""
            SELECT EXISTS (
                SELECT 1 FROM pg_catalog.pg_class seq
                JOIN pg_catalog.pg_namespace ns ON ns.oid=seq.relnamespace
                WHERE ns.nspname=%s AND seq.relkind='S'
                  AND (has_sequence_privilege(%s,seq.oid,'USAGE')
                       OR has_sequence_privilege(%s,seq.oid,'SELECT')
                       OR has_sequence_privilege(%s,seq.oid,'UPDATE'))
            )
        """,(self.schema_name,self.worker,self.worker,self.worker)).fetchone()[0]
        self.assertFalse(sequence_access,"worker must not access sequences directly")

        worker_functions = (
            ("kappa_claim_linkedin_publication_for_worker", "uuid,integer"),
            ("kappa_read_linkedin_token_for_publication", "bigint,uuid"),
            ("kappa_finalize_linkedin_publication_success", "bigint,uuid,text,text"),
            ("kappa_mark_linkedin_publication_uncertain", "bigint,uuid,text"),
            ("kappa_retry_linkedin_publication", "bigint,uuid,text,integer"),
            ("kappa_fail_linkedin_publication", "bigint,uuid,text"),
            ("kappa_mark_linkedin_reauthorization_required_for_publication", "bigint,uuid"),
            ("kappa_recover_expired_linkedin_publication_leases", ""),
        )
        for name, signature in worker_functions:
            function_name = f"{self.schema_name}.{name}({signature})"
            self.assertTrue(self.conn.execute(
                "SELECT has_function_privilege(%s, %s, 'EXECUTE')",
                (self.worker, function_name),
            ).fetchone()[0], f"worker cannot execute {name}")
            self.assertFalse(self.conn.execute(
                "SELECT has_function_privilege(%s, %s, 'EXECUTE')",
                (self.executor, function_name),
            ).fetchone()[0], f"API executor unexpectedly can execute {name}")
            public_execute = self.conn.execute("""
                SELECT EXISTS (
                    SELECT 1
                      FROM pg_proc p
                      CROSS JOIN LATERAL aclexplode(
                          COALESCE(p.proacl,acldefault('f'::pg_catalog."char",p.proowner))
                      ) acl
                     WHERE p.oid=%s::regprocedure
                       AND acl.grantee=0
                       AND acl.privilege_type='EXECUTE'
                )
            """, (function_name,)).fetchone()[0]
            self.assertFalse(public_execute, f"PUBLIC unexpectedly can execute {name}")
            function_security = self.conn.execute("""
                SELECT pg_get_userbyid(p.proowner),p.prosecdef,
                       COALESCE(p.proconfig,ARRAY[]::text[])
                  FROM pg_proc p
                 WHERE p.oid=%s::regprocedure
            """, (function_name,)).fetchone()
            self.assertEqual(function_security[0],self.owner,
                             f"{name} must be owned by the non-login capability owner")
            self.assertTrue(function_security[1],f"{name} must be SECURITY DEFINER")
            self.assertIn("search_path=pg_catalog",function_security[2],
                          f"{name} must pin search_path to pg_catalog")

        for role in (self.owner, self.worker):
            flags = self.conn.execute("""
                SELECT rolsuper,rolcanlogin,rolcreatedb,rolcreaterole,
                       rolreplication,rolinherit,rolbypassrls
                  FROM pg_roles WHERE rolname=%s
            """, (role,)).fetchone()
            self.assertEqual(flags,(False,False,False,False,False,False,False))
        self.assertFalse(self.conn.execute(
            "SELECT pg_has_role(%s,%s,'MEMBER')",
            (self.worker,self.owner),
        ).fetchone()[0], "worker must not inherit or assume capability-owner role")
        self.assertFalse(self.conn.execute(
            "SELECT pg_has_role(%s,%s,'MEMBER')",
            (self.executor,self.owner),
        ).fetchone()[0], "API executor must not inherit or assume capability-owner role")

    def test_runtime_login_membership_is_set_only_and_has_no_direct_capabilities(self):
        membership = self.conn.execute("""
            SELECT m.inherit_option,m.set_option,m.admin_option
              FROM pg_catalog.pg_auth_members m
              JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member
              JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=m.roleid
             WHERE member_role.rolname=%s AND granted_role.rolname=%s
        """,(self.worker_login,self.worker)).fetchone()
        self.assertEqual(membership,(False,True,False))

        login_flags = self.conn.execute("""
            SELECT rolcanlogin,rolinherit,rolsuper,rolcreatedb,rolcreaterole,
                   rolreplication,rolbypassrls
              FROM pg_catalog.pg_roles WHERE rolname=%s
        """,(self.worker_login,)).fetchone()
        self.assertEqual(login_flags,(True,False,False,False,False,False,False))
        extra_memberships = self.conn.execute("""
            SELECT count(*) FROM pg_catalog.pg_auth_members
             WHERE member=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=%s)
               AND roleid<>(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=%s)
        """,(self.worker_login,self.worker)).fetchone()[0]
        self.assertEqual(extra_memberships,0)
        memberships_granted_by_login = self.conn.execute("""
            SELECT count(*) FROM pg_catalog.pg_auth_members
             WHERE roleid=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=%s)
        """,(self.worker_login,)).fetchone()[0]
        self.assertEqual(memberships_granted_by_login,0)

        self.assertFalse(self.conn.execute(
            "SELECT has_function_privilege(%s,%s,'EXECUTE')",
            (self.worker_login,f"{self.schema_name}.kappa_claim_linkedin_publication_for_worker(uuid,integer)"),
        ).fetchone()[0], "LOGIN must not inherit executor function privileges")

        worker_functions = (
            ("kappa_claim_linkedin_publication_for_worker", "uuid,integer"),
            ("kappa_read_linkedin_token_for_publication", "bigint,uuid"),
            ("kappa_finalize_linkedin_publication_success", "bigint,uuid,text,text"),
            ("kappa_mark_linkedin_publication_uncertain", "bigint,uuid,text"),
            ("kappa_retry_linkedin_publication", "bigint,uuid,text,integer"),
            ("kappa_fail_linkedin_publication", "bigint,uuid,text"),
            ("kappa_mark_linkedin_reauthorization_required_for_publication", "bigint,uuid"),
            ("kappa_recover_expired_linkedin_publication_leases", ""),
        )
        for name, signature in worker_functions:
            function_name = f"{self.schema_name}.{name}({signature})"
            self.assertFalse(
                self.conn.execute(
                    "SELECT has_function_privilege(%s,%s,'EXECUTE')",
                    (self.worker_login, function_name),
                ).fetchone()[0],
                f"LOGIN must not directly or implicitly execute {name}",
            )
        for table in ("linkedin_publish_queue","external_connections","linkedin_publication_approvals"):
            for privilege in ("SELECT","INSERT","UPDATE","DELETE"):
                self.assertFalse(self.conn.execute(
                    "SELECT has_table_privilege(%s,%s,%s)",
                    (self.worker_login,f"{self.schema_name}.{table}",privilege),
                ).fetchone()[0], f"LOGIN unexpectedly has direct {privilege} on {table}")

        self.assertFalse(self.conn.execute(
            "SELECT has_schema_privilege(%s,%s,'CREATE')",
            (self.worker_login,self.schema_name),
        ).fetchone()[0], "LOGIN must not create objects in the application schema")
        login_sequence_access = self.conn.execute("""
            SELECT EXISTS (
                SELECT 1 FROM pg_catalog.pg_class seq
                JOIN pg_catalog.pg_namespace ns ON ns.oid=seq.relnamespace
                WHERE ns.nspname=%s AND seq.relkind='S'
                  AND (has_sequence_privilege(%s,seq.oid,'USAGE')
                       OR has_sequence_privilege(%s,seq.oid,'SELECT')
                       OR has_sequence_privilege(%s,seq.oid,'UPDATE'))
            )
        """,(self.schema_name,self.worker_login,self.worker_login,self.worker_login)).fetchone()[0]
        self.assertFalse(login_sequence_access,"LOGIN must not access sequences directly")

        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.worker_login)))
        self.assertEqual(
            self.conn.execute("SELECT current_user").fetchone()[0],
            self.worker_login,
        )
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.worker)))
        self.assertEqual(
            self.conn.execute("SELECT current_user").fetchone()[0],
            self.worker,
        )
        self.conn.execute("RESET ROLE")

    def test_publication_api_capabilities_are_session_bound_and_idempotent(self):
        s = self.schema
        post_id = uuid.uuid4()
        content_hash = hashlib.sha256(b"approved publication payload").hexdigest()
        scheduled = __import__("datetime").datetime.now(__import__("datetime").timezone.utc) + __import__("datetime").timedelta(days=1)
        approval_id = self._issue_approval_ticket(self.session_hash,self.tenant,post_id,content_hash)
        query = sql.SQL(
            "SELECT * FROM {}.kappa_create_linkedin_publication_for_session(%s,%s,%s,%s,%s,%s,%s,%s,%s)"
        ).format(s)
        params = (
            self.session_hash,self.tenant,post_id,content_hash,None,
            "Capability test","Approved publication content",scheduled,approval_id,
        )
        created = self._as_executor(query,params)
        self.assertIsNotNone(created)
        self.assertIsNotNone(created[0])
        self.assertEqual(created[1],"aguardando_conexao")
        self.assertTrue(created[2])
        self.assertFalse(created[3])

        replay = self._as_executor(query,params)
        self.assertEqual(replay[0],created[0])
        self.assertFalse(replay[2])
        self.assertFalse(replay[3])

        changed = list(params)
        changed[3] = hashlib.sha256(b"changed publication payload").hexdigest()
        conflict = self._as_executor(query,tuple(changed))
        self.assertIsNone(conflict[0])
        self.assertTrue(conflict[3])

        other_user = uuid.uuid4()
        other_session = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        self.conn.execute(sql.SQL("INSERT INTO {}.app_users(id,status) VALUES (%s,'active')").format(s),(other_user,))
        self.conn.execute(sql.SQL(
            "INSERT INTO {}.tenant_memberships(tenant_id,user_id,role,status) VALUES (%s,%s,'member','active')"
        ).format(s),(self.tenant,other_user))
        self.conn.execute(sql.SQL(
            "INSERT INTO {}.auth_sessions(token_hash,user_id,authenticated_at,expires_at) VALUES (%s,%s,NOW(),NOW()+INTERVAL '1 hour')"
        ).format(s),(other_session,other_user))
        other_approval_id = self._issue_approval_ticket(other_session,self.tenant,post_id,content_hash)
        cross_member = self._as_executor(
            query,
            (other_session,self.tenant,post_id,content_hash,None,"Capability test",
             "Approved publication content",scheduled,other_approval_id),
        )
        self.assertIsNone(cross_member[0])
        self.assertTrue(cross_member[3])

        other_post_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,client_post_id,content_hash,
                 post_number,title,content,scheduled_for,status)
            VALUES (%s,%s,%s,%s,2,'Other member post','Other member approved content',%s,'aguardando_conexao')
        """).format(s),(
            self.tenant,other_user,other_post_id,
            hashlib.sha256(b"other member content").hexdigest(),scheduled,
        ))

        listed = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,100),
        )
        self.assertTrue(listed[0])
        self.assertEqual(listed[1],post_id)
        self.assertEqual(listed[2],created[0])
        own_count = self._as_executor(
            sql.SQL("SELECT count(*) FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s) WHERE client_post_id IS NOT NULL").format(s),
            (self.session_hash,self.tenant,100),
        )
        self.assertEqual(own_count[0],1)

        other_listed = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s)").format(s),
            (other_session,self.tenant,100),
        )
        self.assertTrue(other_listed[0])
        self.assertEqual(other_listed[1],other_post_id)
        other_count = self._as_executor(
            sql.SQL("SELECT count(*) FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s) WHERE client_post_id IS NOT NULL").format(s),
            (other_session,self.tenant,100),
        )
        self.assertEqual(other_count[0],1)

        unauthorized = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.other_tenant,100),
        )
        self.assertFalse(unauthorized[0])
        self.assertIsNone(unauthorized[1])

    def test_reserved_post_number_collision_returns_conflict(self):
        s = self.schema
        scheduled = __import__("datetime").datetime.now(__import__("datetime").timezone.utc) + __import__("datetime").timedelta(days=1)
        query = sql.SQL(
            "SELECT * FROM {}.kappa_create_linkedin_publication_for_session(%s,%s,%s,%s,%s,%s,%s,%s,%s)"
        ).format(s)
        first_post_id = uuid.uuid4()
        first_hash = hashlib.sha256(b"first").hexdigest()
        first_approval_id = self._issue_approval_ticket(self.session_hash,self.tenant,first_post_id,first_hash)
        first = self._as_executor(
            query,
            (self.session_hash,self.tenant,first_post_id,first_hash,
             42,"First","Approved first publication",scheduled,first_approval_id),
        )
        self.assertTrue(first[2])
        second_post_id = uuid.uuid4()
        second_hash = hashlib.sha256(b"second").hexdigest()
        second_approval_id = self._issue_approval_ticket(self.session_hash,self.tenant,second_post_id,second_hash)
        second = self._as_executor(
            query,
            (self.session_hash,self.tenant,second_post_id,second_hash,
             42,"Second","Approved second publication",scheduled,second_approval_id),
        )
        self.assertIsNone(second[0])
        self.assertTrue(second[3])

    def test_api_executor_has_capability_execution_without_direct_queue_access(self):
        s = self.schema
        for table in ("linkedin_publish_queue","external_connections","linkedin_publication_approvals"):
            for privilege in ("SELECT","INSERT","UPDATE","DELETE"):
                self.assertFalse(
                    self.conn.execute(
                        "SELECT has_table_privilege(%s,%s,%s)",
                        (self.executor,f"{self.schema_name}.{table}",privilege),
                    ).fetchone()[0],
                    f"API executor unexpectedly has direct {privilege} on {table}",
                )
        column_grants = self.conn.execute("""
            SELECT EXISTS (
                SELECT 1 FROM information_schema.column_privileges
                 WHERE table_schema=%s
                   AND table_name IN ('linkedin_publish_queue','external_connections','linkedin_publication_approvals')
                   AND grantee IN (%s,%s)
            )
        """,(self.schema_name,self.executor,self.worker)).fetchone()[0]
        self.assertFalse(column_grants,"runtime executors unexpectedly have column-level table grants")
        api_functions = (
            ("kappa_create_linkedin_publication_approval_for_session","text,uuid,uuid,text"),
            ("kappa_create_linkedin_publication_for_session",
             "text,uuid,uuid,text,integer,text,text,timestamptz,uuid"),
            ("kappa_list_linkedin_publications_for_session","text,uuid,integer"),
        )
        for name,signature in api_functions:
            function_name=f"{self.schema_name}.{name}({signature})"
            self.assertTrue(self.conn.execute(
                "SELECT has_function_privilege(%s,%s,'EXECUTE')",
                (self.executor,function_name),
            ).fetchone()[0])
            self.assertFalse(self.conn.execute(
                "SELECT has_function_privilege(%s,%s,'EXECUTE')",
                (self.worker,function_name),
            ).fetchone()[0])
            self.assertFalse(self.conn.execute("""
                SELECT EXISTS (
                    SELECT 1 FROM pg_proc p
                    CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f'::pg_catalog."char",p.proowner))) acl
                    WHERE p.oid=%s::regprocedure AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
                )
            """,(function_name,)).fetchone()[0])
            security=self.conn.execute(
                "SELECT pg_get_userbyid(proowner),prosecdef,proconfig FROM pg_proc WHERE oid=%s::regprocedure",
                (function_name,),
            ).fetchone()
            self.assertEqual(security[0],self.owner)
            self.assertTrue(security[1])
            self.assertIn("search_path=pg_catalog",security[2])

        legacy_signature=f"{self.schema_name}.kappa_create_linkedin_publication_for_session(text,uuid,uuid,text,integer,text,text,timestamptz)"
        for role in (self.executor,self.worker):
            self.assertFalse(self.conn.execute(
                "SELECT has_function_privilege(%s,%s,'EXECUTE')",(role,legacy_signature)
            ).fetchone()[0], "legacy queue capability without approval ticket must be revoked")
        self.assertFalse(self.conn.execute("""
            SELECT EXISTS (
                SELECT 1 FROM pg_proc p
                CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f'::pg_catalog."char",p.proowner))) acl
                WHERE p.oid=%s::regprocedure AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
            )
        """,(legacy_signature,)).fetchone()[0])

    def test_session_bound_start_callback_ticket_status_and_revoke(self):
        s = self.schema
        started = self._as_executor(
            sql.SQL("SELECT {}.kappa_create_linkedin_oauth_state_for_session(%s,%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,self.state_hash,300),
        )
        self.assertTrue(started[0])
        state_valid = self._as_executor(
            sql.SQL("SELECT {}.kappa_linkedin_oauth_state_valid_for_callback(%s)").format(s),
            (self.state_hash,),
        )
        self.assertTrue(state_valid[0])

        completed = self._as_executor(
            sql.SQL("SELECT {}.kappa_complete_linkedin_oauth_for_state(%s,%s,%s,%s,%s,%s,%s,%s,%s)").format(s),
            (self.state_hash,self.ticket_hash,uuid.uuid4(),"linkedin-subject-123",
             "LinkedIn account",["openid","profile","w_member_social"],b"encrypted-access-token",
             None if False else __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
                 + __import__("datetime").timedelta(hours=1),600),
        )
        self.assertTrue(completed[0])

        consumed = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_consume_linkedin_oauth_ticket_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,self.ticket_hash),
        )
        connection_id = consumed[0]
        self.assertIsNotNone(connection_id)
        # Completion tickets are one-time capabilities. A retry/replay from
        # the same authenticated session must not return the connection again.
        replayed = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_consume_linkedin_oauth_ticket_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,self.ticket_hash),
        )
        self.assertIsNone(replayed)

        status = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_connection_status_for_session(%s,%s)").format(s),
            (self.session_hash,self.tenant),
        )
        self.assertEqual(status[0],connection_id)
        self.assertEqual(status[4],"active")
        self.assertNotIn(b"encrypted-access-token",status)

        revoked = self._as_executor(
            sql.SQL("SELECT {}.kappa_revoke_linkedin_connection_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,connection_id),
        )
        self.assertTrue(revoked[0])
        row = self.conn.execute(sql.SQL(
            "SELECT status,access_token_ciphertext FROM {}.external_connections WHERE id=%s"
        ).format(s),(connection_id,)).fetchone()
        self.assertEqual(row,("revoked",None))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'After revoke','Approved text content',
                    NOW()-INTERVAL '1 minute','aguardando_conexao',0)
        """).format(s),(self.tenant,self.user))
        claim_after_revoke=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(claim_after_revoke)

    def test_legacy_tenant_queue_row_without_approval_is_never_claimed(self):
        s = self.schema
        self.conn.execute("SELECT pg_catalog.set_config('kappa.test_legacy_approval','on',true)")
        queue_id = self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Legacy unapproved row','Text without approval',
                    NOW()-INTERVAL '1 minute','agendado',0)
            RETURNING id
        """).format(s), (self.tenant,self.user)).fetchone()[0]
        self.conn.execute("SELECT pg_catalog.set_config('kappa.test_legacy_approval','off',true)")
        self.conn.commit()
        approval_id = self.conn.execute(sql.SQL(
            "SELECT approval_id FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s), (queue_id,)).fetchone()[0]
        self.assertIsNone(approval_id)
        claimed = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(claimed)
        status = self.conn.execute(sql.SQL(
            "SELECT status FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s), (queue_id,)).fetchone()[0]
        self.assertEqual(status,"agendado")

    def test_worker_rejects_revoked_or_payload_mismatched_approval_ticket(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-revoked-approval','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Approval must remain valid','Approved text content',
                    NOW()-INTERVAL '1 minute','agendado',0) RETURNING id
        """).format(s),(self.tenant,self.user)).fetchone()[0]
        approval_id=self.conn.execute(sql.SQL(
            "SELECT approval_id FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()[0]
        self.assertIsNotNone(approval_id)

        self.conn.execute(sql.SQL(
            "UPDATE {}.linkedin_publication_approvals SET revoked_at=NOW() WHERE approval_id=%s"
        ).format(s),(approval_id,))
        revoked_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(revoked_claim)

        self.conn.execute(sql.SQL(
            "UPDATE {}.linkedin_publication_approvals SET revoked_at=NULL,content_hash=%s WHERE approval_id=%s"
        ).format(s),(hashlib.sha256(b"different payload").hexdigest(),approval_id))
        mismatched_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(mismatched_claim)
        status=self.conn.execute(sql.SQL(
            "SELECT status,locked_at FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()
        self.assertEqual(status,("agendado",None))

    def test_worker_accepts_consumed_approval_after_ticket_expiry(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-expired-approval','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Already approved','Approved text content',
                    NOW()-INTERVAL '1 minute','agendado',0) RETURNING id
        """).format(s),(self.tenant,self.user)).fetchone()[0]
        approval_id=self.conn.execute(sql.SQL(
            "SELECT approval_id FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()[0]
        self.conn.execute(sql.SQL(
            "UPDATE {}.linkedin_publication_approvals SET expires_at=NOW()-INTERVAL '1 hour' WHERE approval_id=%s"
        ).format(s),(approval_id,))
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNotNone(claimed)
        self.assertEqual(claimed[0],queue_id)

    def test_worker_claims_same_tenant_owner_and_finalizes_with_lease(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Test','Approved text content',NOW()-INTERVAL '1 minute',
                    'aguardando_conexao',0)
        """).format(s),(self.tenant,self.user))
        lease=uuid.uuid4()
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertIsNotNone(claimed)
        queue_id=claimed[0]
        self.assertEqual(claimed[1],self.tenant)
        self.assertEqual(claimed[2],self.user)
        self.assertEqual(claimed[3],connection_id)
        token=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (queue_id,lease),
        )
        self.assertEqual(token[0],connection_id)
        self.assertEqual(token[5],b"ciphertext")
        finalized=self._as_worker(
            sql.SQL("SELECT {}.kappa_finalize_linkedin_publication_success(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"urn:li:share:123","https://www.linkedin.com/feed/update/urn:li:share:123"),
        )
        self.assertTrue(finalized[0])
        status=self.conn.execute(
            sql.SQL("SELECT status,linkedin_post_id FROM {}.linkedin_publish_queue WHERE id=%s").format(s),
            (queue_id,),
        ).fetchone()
        self.assertEqual(status,("publicado","urn:li:share:123"))

    def test_concurrent_workers_claim_distinct_rows_with_skip_locked(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-skip-locked','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_ids=[]
        for title in ("Concurrent worker A","Concurrent worker B"):
            queue_id=self.conn.execute(sql.SQL("""
                INSERT INTO {}.linkedin_publish_queue
                    (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
                VALUES (%s,%s,%s,'Approved text content',NOW()-INTERVAL '1 minute',
                        'agendado',0) RETURNING id
            """).format(s),(self.tenant,self.user,title)).fetchone()[0]
            queue_ids.append(queue_id)
        self.conn.commit()

        barrier=threading.Barrier(2)
        claimed_ids=[]
        failures=[]

        def claim_one():
            try:
                with psycopg.connect(DATABASE_URL) as worker_conn:
                    worker_conn.execute("SET statement_timeout='20s'")
                    worker_conn.execute("SET ROLE " + self.worker)
                    barrier.wait(timeout=10)
                    row=worker_conn.execute(
                        sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
                        (uuid.uuid4(),120),
                    ).fetchone()
                    worker_conn.commit()
                    claimed_ids.append(row[0] if row else None)
            except Exception as exc:
                failures.append(repr(exc))

        workers=[threading.Thread(target=claim_one) for _ in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=25)

        self.assertFalse(any(worker.is_alive() for worker in workers), "worker claim thread timed out")
        self.assertEqual(failures, [])
        self.assertEqual(len(claimed_ids),2)
        self.assertEqual(set(claimed_ids),set(queue_ids))
        states=self.conn.execute(sql.SQL("""
            SELECT id,status FROM {}.linkedin_publish_queue
             WHERE id=ANY(%s) ORDER BY id
        """).format(s),(queue_ids,)).fetchall()
        self.assertEqual(states,[(queue_ids[0],"processando"),(queue_ids[1],"processando")])

    def test_concurrent_revocation_waits_for_committed_dispatch_intent(self):
        """A real second connection must wait on the connection-row lock held by token read."""
        s = self.schema
        connection_id = uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-concurrent','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s), (connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Concurrent dispatch intent','Approved text content',
                    NOW()-INTERVAL '1 minute','agendado',0)
        """).format(s), (self.tenant,self.user))
        lease = uuid.uuid4()
        claimed = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertIsNotNone(claimed)
        queue_id = claimed[0]
        # Commit fixture and lease so the independent revocation connection can see them.
        self.conn.commit()

        token = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (queue_id,lease),
        )
        self.assertIsNotNone(token)
        self.assertEqual(token[5],b"ciphertext")
        intent_at = self.conn.execute(sql.SQL(
            "SELECT dispatch_intent_at FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()[0]
        self.assertIsNotNone(intent_at)

        application_name = "kappa_linkedin_revoke_" + uuid.uuid4().hex[:16]
        started = threading.Event()
        results = []
        errors = []

        def revoke_on_second_connection():
            try:
                with psycopg.connect(DATABASE_URL, application_name=application_name) as revoker:
                    revoker.execute("SET lock_timeout = '5s'")
                    revoker.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
                    started.set()
                    result = revoker.execute(
                        sql.SQL("SELECT {}.kappa_revoke_linkedin_connection_for_session(%s,%s,%s)").format(s),
                        (self.session_hash,self.tenant,connection_id),
                    ).fetchone()
                    revoker.commit()
                    results.append(result)
            except Exception as exc:  # surfaced in the main test thread
                errors.append(exc)
                started.set()

        thread = threading.Thread(target=revoke_on_second_connection,daemon=True)
        thread.start()
        self.assertTrue(started.wait(timeout=5),"revocation worker did not start")

        # Observe PostgreSQL itself reporting a lock wait; do not infer concurrency
        # from thread scheduling or rely on an arbitrary sleep.
        wait_observed = False
        deadline = time.monotonic() + 5
        with psycopg.connect(DATABASE_URL) as observer:
            while time.monotonic() < deadline:
                activity = observer.execute("""
                    SELECT wait_event_type,state
                      FROM pg_stat_activity
                     WHERE application_name=%s
                """,(application_name,)).fetchone()
                if activity and activity[0] == "Lock" and activity[1] == "active":
                    wait_observed = True
                    break
                if errors or not thread.is_alive():
                    break
                time.sleep(0.01)

        self.assertTrue(wait_observed,"revocation did not enter a PostgreSQL lock wait")
        # The token-read transaction owns the connection row lock until this commit.
        self.conn.commit()
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive(),"revocation remained blocked after dispatch-intent commit")
        self.assertEqual(errors,[])
        self.assertEqual(results,[(True,)])

        state = self.conn.execute(sql.SQL("""
            SELECT q.dispatch_intent_at,c.status,c.access_token_ciphertext
              FROM {}.linkedin_publish_queue q
              JOIN {}.external_connections c ON c.id=q.external_connection_id
             WHERE q.id=%s
        """).format(s,s),(queue_id,)).fetchone()
        self.assertIsNotNone(state[0])
        self.assertEqual(state[1],"revoked")
        self.assertIsNone(state[2])

    def test_revocation_after_dispatch_intent_is_serialized_and_auditable(self):
        s = self.schema
        connection_id = uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-intent','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s), (connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Dispatch intent','Approved text content',
                    NOW()-INTERVAL '1 minute','agendado',0)
        """).format(s), (self.tenant,self.user))
        lease = uuid.uuid4()
        claimed = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertIsNotNone(claimed)
        token = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (claimed[0],lease),
        )
        self.assertIsNotNone(token)
        self.assertEqual(token[5],b"ciphertext")
        intent_at = self.conn.execute(sql.SQL(
            "SELECT dispatch_intent_at FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(claimed[0],)).fetchone()[0]
        self.assertIsNotNone(intent_at)
        # The worker commits this capability transaction before making HTTP.
        self.conn.commit()
        revoked = self._as_executor(
            sql.SQL("SELECT {}.kappa_revoke_linkedin_connection_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,connection_id),
        )
        self.assertTrue(revoked[0])
        state = self.conn.execute(sql.SQL("""
            SELECT q.dispatch_intent_at,c.status,c.access_token_ciphertext
              FROM {}.linkedin_publish_queue q
              JOIN {}.external_connections c ON c.id=q.external_connection_id
             WHERE q.id=%s
        """).format(s,s),(claimed[0],)).fetchone()
        self.assertIsNotNone(state[0])
        self.assertEqual(state[1],"revoked")
        self.assertIsNone(state[2])
        # Revocation after the durable dispatch boundary must not permit a
        # second token read; the worker may only finish the already-authorized
        # in-flight attempt and reconcile/finalize its outcome.
        token_after_revoke=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (claimed[0],lease),
        )
        self.assertIsNone(token_after_revoke)
        late_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(late_claim)

    def test_revocation_after_claim_blocks_worker_token_read(self):
        s = self.schema
        connection_id = uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-revoke-race','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s), (connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Revoke race','Approved text content',
                    NOW()-INTERVAL '1 minute','agendado',0)
        """).format(s), (self.tenant,self.user))
        lease = uuid.uuid4()
        claimed = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertIsNotNone(claimed)

        revoked = self._as_executor(
            sql.SQL("SELECT {}.kappa_revoke_linkedin_connection_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,connection_id),
        )
        self.assertTrue(revoked[0])

        token_after_revoke = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (claimed[0],lease),
        )
        self.assertIsNone(token_after_revoke)

    def test_uncertain_capability_refuses_pre_dispatch_lease_and_accepts_dispatch_intent(self):
        s=self.schema
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,
                 attempts,lease_token,lease_expires_at)
            VALUES (%s,%s,'Pre-dispatch exception','Approved text content',
                    NOW()-INTERVAL '1 minute','processando',1,%s,NOW()+INTERVAL '2 minutes')
            RETURNING id
        """).format(s),(self.tenant,self.user,uuid.uuid4())).fetchone()[0]
        lease=self.conn.execute(sql.SQL(
            "SELECT lease_token FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()[0]

        before_intent=self._as_worker(
            sql.SQL("SELECT {}.kappa_mark_linkedin_publication_uncertain(%s,%s,%s)").format(s),
            (queue_id,lease,"linkedin_worker_unexpected_error"),
        )
        self.assertFalse(before_intent[0])
        state=self.conn.execute(sql.SQL("""
            SELECT status,reconciliation_required_at,dispatch_intent_at
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state,("processando",None,None))

        self.conn.execute(sql.SQL("""
            UPDATE {}.linkedin_publish_queue
               SET dispatch_intent_at=NOW()
             WHERE id=%s
        """).format(s),(queue_id,))
        after_intent=self._as_worker(
            sql.SQL("SELECT {}.kappa_mark_linkedin_publication_uncertain(%s,%s,%s)").format(s),
            (queue_id,lease,"linkedin_network_outcome_unknown"),
        )
        self.assertTrue(after_intent[0])
        state=self.conn.execute(sql.SQL("""
            SELECT status,reconciliation_required_at,dispatch_intent_at
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state[0],"incerto")
        self.assertIsNotNone(state[1])
        self.assertIsNotNone(state[2])

    def test_expired_pre_dispatch_lease_is_safely_requeued_without_consuming_attempt(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-pre-dispatch','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Test','Approved text content',NOW()-INTERVAL '1 minute',
                    'agendado',0) RETURNING id
        """).format(s),(self.tenant,self.user)).fetchone()[0]
        lease=uuid.uuid4()
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertEqual(claimed[0],queue_id)
        self.conn.execute(sql.SQL("""
            UPDATE {}.linkedin_publish_queue
               SET lease_expires_at=NOW()-INTERVAL '1 second'
             WHERE id=%s
        """).format(s),(queue_id,))
        recovered=self._as_worker(
            sql.SQL("SELECT {}.kappa_recover_expired_linkedin_publication_leases()").format(s),
            (),
        )
        self.assertEqual(recovered[0],1)
        state=self.conn.execute(sql.SQL("""
            SELECT status,reconciliation_required_at,attempts,dispatch_intent_at,
                   scheduled_for>NOW(),last_error_code
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state[0],"agendado")
        self.assertIsNone(state[1])
        self.assertEqual(state[2],0)
        self.assertIsNone(state[3])
        self.assertTrue(state[4])
        self.assertEqual(state[5],"worker_interrupted_before_dispatch")
        stale_finalize=self._as_worker(
            sql.SQL("SELECT {}.kappa_finalize_linkedin_publication_success(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"urn:li:share:late","https://www.linkedin.com/feed/update/urn:li:share:late"),
        )
        self.assertFalse(stale_finalize[0])
        stale_token=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (queue_id,lease),
        )
        self.assertIsNone(stale_token)
        stale_retry=self._as_worker(
            sql.SQL("SELECT {}.kappa_retry_linkedin_publication(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"late_retry",30),
        )
        self.assertFalse(stale_retry[0])
        stale_fail=self._as_worker(
            sql.SQL("SELECT {}.kappa_fail_linkedin_publication(%s,%s,%s)").format(s),
            (queue_id,lease,"late_failure"),
        )
        self.assertFalse(stale_fail[0])
        stale_uncertain=self._as_worker(
            sql.SQL("SELECT {}.kappa_mark_linkedin_publication_uncertain(%s,%s,%s)").format(s),
            (queue_id,lease,"late_uncertain"),
        )
        self.assertFalse(stale_uncertain[0])
        final_state=self.conn.execute(sql.SQL("""
            SELECT status,attempts,last_error_code
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(final_state,("agendado",0,"worker_interrupted_before_dispatch"))
        # Simulate a later worker process after the recovery delay: the safe
        # pre-dispatch item is claimable again and the refunded attempt is reused.
        self.conn.execute(sql.SQL("""
            UPDATE {}.linkedin_publish_queue SET scheduled_for=NOW()-INTERVAL '1 second'
             WHERE id=%s
        """).format(s),(queue_id,))
        restarted_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertEqual(restarted_claim[0],queue_id)
        self.assertEqual(restarted_claim[6],1)

    def test_fifth_retryable_attempt_transitions_to_terminal_failure(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-attempt-cap','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Attempt cap','Approved text content',NOW()-INTERVAL '1 minute',
                    'agendado',4) RETURNING id
        """).format(s),(self.tenant,self.user)).fetchone()[0]
        lease=uuid.uuid4()
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertEqual(claimed[0],queue_id)
        self.assertEqual(claimed[6],5)
        retried=self._as_worker(
            sql.SQL("SELECT {}.kappa_retry_linkedin_publication(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"linkedin_rate_limited",30),
        )
        self.assertTrue(retried[0])
        state=self.conn.execute(sql.SQL("""
            SELECT status,attempts,last_error_code,lease_token,lease_expires_at
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state,("falhou",5,"linkedin_rate_limited",None,None))
        stale_retry=self._as_worker(
            sql.SQL("SELECT {}.kappa_retry_linkedin_publication(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"late_retry_after_terminal",30),
        )
        self.assertFalse(stale_retry[0])
        stale_fail=self._as_worker(
            sql.SQL("SELECT {}.kappa_fail_linkedin_publication(%s,%s,%s)").format(s),
            (queue_id,lease,"late_failure_after_terminal"),
        )
        self.assertFalse(stale_fail[0])
        stale_finalize=self._as_worker(
            sql.SQL("SELECT {}.kappa_finalize_linkedin_publication_success(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"urn:li:share:late-terminal","https://www.linkedin.com/feed/update/urn:li:share:late-terminal"),
        )
        self.assertFalse(stale_finalize[0])
        terminal_state=self.conn.execute(sql.SQL("""
            SELECT status,attempts,last_error_code FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(terminal_state,("falhou",5,"linkedin_rate_limited"))
        no_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(no_claim)

    def test_expired_post_dispatch_lease_becomes_uncertain_not_retryable(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-post-dispatch','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Test','Approved text content',NOW()-INTERVAL '1 minute',
                    'agendado',0) RETURNING id
        """).format(s),(self.tenant,self.user)).fetchone()[0]
        lease=uuid.uuid4()
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertEqual(claimed[0],queue_id)
        token=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (queue_id,lease),
        )
        self.assertIsNotNone(token)
        self.conn.commit()
        self.conn.execute(sql.SQL("""
            UPDATE {}.linkedin_publish_queue
               SET lease_expires_at=NOW()-INTERVAL '1 second'
             WHERE id=%s
        """).format(s),(queue_id,))
        recovered=self._as_worker(
            sql.SQL("SELECT {}.kappa_recover_expired_linkedin_publication_leases()").format(s),
            (),
        )
        self.assertEqual(recovered[0],1)
        state=self.conn.execute(sql.SQL("""
            SELECT status,reconciliation_required_at,attempts,dispatch_intent_at
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state[0],"incerto")
        self.assertIsNotNone(state[1])
        self.assertEqual(state[2],1)
        self.assertIsNotNone(state[3])
        stale_finalize=self._as_worker(
            sql.SQL("SELECT {}.kappa_finalize_linkedin_publication_success(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"urn:li:share:late","https://www.linkedin.com/feed/update/urn:li:share:late"),
        )
        self.assertFalse(stale_finalize[0])
        stale_token=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (queue_id,lease),
        )
        self.assertIsNone(stale_token)
        stale_retry=self._as_worker(
            sql.SQL("SELECT {}.kappa_retry_linkedin_publication(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"late_retry_after_dispatch",30),
        )
        self.assertFalse(stale_retry[0])
        stale_fail=self._as_worker(
            sql.SQL("SELECT {}.kappa_fail_linkedin_publication(%s,%s,%s)").format(s),
            (queue_id,lease,"late_failure_after_dispatch"),
        )
        self.assertFalse(stale_fail[0])
        stale_uncertain=self._as_worker(
            sql.SQL("SELECT {}.kappa_mark_linkedin_publication_uncertain(%s,%s,%s)").format(s),
            (queue_id,lease,"late_uncertain_after_dispatch"),
        )
        self.assertFalse(stale_uncertain[0])
        final_state=self.conn.execute(sql.SQL("""
            SELECT status,attempts,reconciliation_required_at IS NOT NULL
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(final_state,("incerto",1,True))
        # A restarted worker must never reclaim a post whose dispatch outcome
        # is ambiguous; only the reconciliation workflow may resolve it.
        restarted_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(restarted_claim)

    def test_recent_authentication_is_required_to_start_oauth(self):
        s=self.schema
        stale_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.auth_sessions(token_hash,user_id,authenticated_at,expires_at)
            VALUES (%s,%s,NOW()-INTERVAL '30 minutes',NOW()+INTERVAL '1 hour')
        """).format(s),(stale_hash,self.user))
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        try:
            with self.assertRaises(psycopg.Error):
                self.conn.execute(sql.SQL(
                    "SELECT {}.kappa_create_linkedin_oauth_state_for_session(%s,%s,%s,%s)"
                ).format(s),(stale_hash,self.tenant,hashlib.sha256(uuid.uuid4().bytes).hexdigest(),300))
        finally:
            # An expected SQL exception aborts the current transaction; rollback
            # also resets SET ROLE before the next test.
            self.conn.rollback()

    def test_cross_tenant_session_cannot_consume_completion_ticket(self):
        s=self.schema
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.auth_sessions(token_hash,user_id,authenticated_at,expires_at)
            VALUES (%s,%s,NOW(),NOW()+INTERVAL '1 hour')
        """).format(s),(hashlib.sha256(uuid.uuid4().bytes).hexdigest(),self.other_user))
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject','Test account',
                    ARRAY['w_member_social']::text[],%s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.client_linkedin_oauth_tickets
                (ticket_hash,user_id,tenant_id,external_connection_id,expires_at)
            VALUES (%s,%s,%s,%s,NOW()+INTERVAL '5 minutes')
        """).format(s),(self.ticket_hash,self.user,self.tenant,connection_id))
        # A different tenant selector cannot resolve the first user's session.
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        try:
            with self.assertRaises(psycopg.Error):
                self.conn.execute(sql.SQL(
                    "SELECT * FROM {}.kappa_consume_linkedin_oauth_ticket_for_session(%s,%s,%s)"
                ).format(s),(self.session_hash,self.other_tenant,self.ticket_hash)).fetchone()
        finally:
            self.conn.rollback()


    def test_worker_never_claims_legacy_or_future_scheduled_rows(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-future','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES
                (NULL,NULL,'Legacy','Legacy queue row',NOW()-INTERVAL '1 hour','agendado',0),
                (%s,%s,'Future','Future tenant row',NOW()+INTERVAL '1 day','agendado',0)
        """).format(s),(self.tenant,self.user))
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(claimed)

    def test_revoked_session_cannot_start_linkedin_oauth(self):
        s=self.schema
        revoked_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.auth_sessions(token_hash,user_id,authenticated_at,expires_at,revoked_at)
            VALUES (%s,%s,NOW(),NOW()+INTERVAL '1 hour',NOW())
        """).format(s),(revoked_hash,self.user))
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        rejected=False
        try:
            self.conn.execute(sql.SQL(
                "SELECT {}.kappa_create_linkedin_oauth_state_for_session(%s,%s,%s,%s)"
            ).format(s),(revoked_hash,self.tenant,hashlib.sha256(uuid.uuid4().bytes).hexdigest(),300))
        except psycopg.Error:
            rejected=True
        finally:
            self.conn.rollback()
        self.assertTrue(rejected)



    def _create_uncertain_queue_row(self, *, tenant=None, user=None):
        s=self.schema
        return self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,
                 attempts,reconciliation_required_at,last_error_code,error_message)
            VALUES (%s,%s,'Uncertain post','Approved text content',
                    NOW()-INTERVAL '1 minute','incerto',1,NOW(),
                    'linkedin_network_outcome_unknown','linkedin_network_outcome_unknown')
            RETURNING id
        """).format(s),(tenant or self.tenant,user or self.user)).fetchone()[0]

    def test_uncertain_reconciliation_confirm_published_is_session_bound_and_audited(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        result=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'confirm_published',%s,%s,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,"urn:li:share:confirmed",
             "https://www.linkedin.com/feed/update/urn:li:share:confirmed",
             "Verified post visible in the member profile"),
        )
        self.assertEqual(result,(True,True,"publicado"))
        state=self.conn.execute(sql.SQL("""
            SELECT status,linkedin_post_id,linkedin_post_url,reconciliation_required_at
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state,("publicado","urn:li:share:confirmed",
            "https://www.linkedin.com/feed/update/urn:li:share:confirmed",None))
        audit=self.conn.execute(sql.SQL("""
            SELECT tenant_id,actor_user_id,decision,linkedin_post_id,evidence_note
              FROM {}.linkedin_publication_reconciliation_audit WHERE queue_id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(audit,(self.tenant,self.user,"confirm_published",
            "urn:li:share:confirmed","Verified post visible in the member profile"))

    def test_uncertain_reconciliation_rejects_url_without_post_identifier(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        with self.assertRaises(psycopg.Error):
            self._as_executor(
                sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                    %s,%s,%s,'confirm_published',%s,%s,%s)""").format(s),
                (self.session_hash,self.tenant,queue_id,"urn:li:share:missing-url-id",
                 "https://www.linkedin.com/feed/update/",
                 "URL must include the actual post path identifier"),
            )
        self.conn.rollback()
        state=self.conn.execute(sql.SQL(
            "SELECT status FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()
        self.assertEqual(state[0],"incerto")

    def test_uncertain_reconciliation_rejects_dot_segments_in_post_url(self):
        s=self.schema
        for invalid_url in (
            "https://www.linkedin.com/feed/update/../other",
            "https://www.linkedin.com/posts/./other",
            "https://www.linkedin.com/feed/update/..",
        ):
            queue_id=self._create_uncertain_queue_row()
            with self.assertRaises(psycopg.Error):
                self._as_executor(
                    sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                        %s,%s,%s,'confirm_published',%s,%s,%s)""").format(s),
                    (self.session_hash,self.tenant,queue_id,"urn:li:share:dot-segment",
                     invalid_url,"Dot path segments are not valid post identifiers"),
                )
            self.conn.rollback()
            state=self.conn.execute(sql.SQL(
                "SELECT status FROM {}.linkedin_publish_queue WHERE id=%s"
            ).format(s),(queue_id,)).fetchone()
            self.assertEqual(state[0],"incerto")

    def test_uncertain_reconciliation_rejects_untrusted_post_url_authorities_and_suffixes(self):
        s=self.schema
        invalid_urls=(
            "https://linkedin.com.evil.example/feed/update/urn:li:share:x",
            "https://www.linkedin.com.evil.example/feed/update/urn:li:share:x",
            "https://www.linkedin.com:8443/feed/update/urn:li:share:x",
            "https://user@www.linkedin.com/feed/update/urn:li:share:x",
            "https://www.linkedin.com/feed/update/urn:li:share:x?redirect=https://evil.example",
            "https://www.linkedin.com/feed/update/urn:li:share:x#fragment",
            "https://www.linkedin.com/feed/update/urn:li:share:x trailing",
        )
        for invalid_url in invalid_urls:
            queue_id=self._create_uncertain_queue_row()
            with self.assertRaises(psycopg.Error):
                self._as_executor(
                    sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                        %s,%s,%s,'confirm_published',%s,%s,%s)""").format(s),
                    (self.session_hash,self.tenant,queue_id,"urn:li:share:untrusted-url",
                     invalid_url,"URL authority and path must be canonical LinkedIn post URL"),
                )
            self.conn.rollback()
            state=self.conn.execute(sql.SQL(
                "SELECT status,reconciliation_required_at FROM {}.linkedin_publish_queue WHERE id=%s"
            ).format(s),(queue_id,)).fetchone()
            self.assertEqual(state[0],"incerto")
            self.assertIsNotNone(state[1])

    def test_uncertain_reconciliation_close_never_requeues(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        result=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,
             "Checked member profile and confirmed no post exists"),
        )
        self.assertEqual(result,(True,True,"falhou"))
        state=self.conn.execute(sql.SQL("""
            SELECT status,reconciliation_required_at,scheduled_for,last_error_code
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state[0],"falhou")
        self.assertIsNone(state[1])
        self.assertEqual(state[3],"reconciliation_closed_not_published")
        self.assertEqual(self.conn.execute(sql.SQL("""
            SELECT count(*) FROM {}.linkedin_publication_reconciliation_audit
             WHERE queue_id=%s
        """).format(s),(queue_id,)).fetchone()[0],1)

    def test_uncertain_reconciliation_denies_cross_tenant_and_replay(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        denied=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.other_tenant,queue_id,
             "Unauthorized tenant attempt rejected"),
        )
        self.assertEqual(denied,(False,False,None))
        accepted=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,
             "Checked member profile and confirmed no post exists"),
        )
        self.assertEqual(accepted,(True,True,"falhou"))
        replay=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,
             "Repeated resolution must not be accepted"),
        )
        self.assertEqual(replay,(True,False,None))
        self.assertEqual(self.conn.execute(sql.SQL("""
            SELECT count(*) FROM {}.linkedin_publication_reconciliation_audit WHERE queue_id=%s
        """).format(s),(queue_id,)).fetchone()[0],1)

    def test_concurrent_uncertain_resolutions_serialize_to_one_audit_event(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        self.conn.commit()
        first=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,
             "First resolution closes the ambiguous attempt"),
        )
        self.assertEqual(first,(True,True,"falhou"))

        application_name="kappa_linkedin_reconcile_"+uuid.uuid4().hex[:12]
        started=threading.Event()
        results=[]
        errors=[]

        def resolve_on_second_connection():
            try:
                with psycopg.connect(DATABASE_URL,application_name=application_name) as second:
                    second.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
                    started.set()
                    result=second.execute(sql.SQL("""
                        SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                            %s,%s,%s,'close_not_published',NULL,NULL,%s)
                    """).format(s),(
                        self.session_hash,self.tenant,queue_id,
                        "Second concurrent resolution must lose",
                    )).fetchone()
                    second.commit()
                    results.append(result)
            except Exception as exc:
                errors.append(exc)
                started.set()

        thread=threading.Thread(target=resolve_on_second_connection,daemon=True)
        thread.start()
        self.assertTrue(started.wait(timeout=5),"second resolution did not start")
        wait_observed=False
        deadline=time.monotonic()+5
        with psycopg.connect(DATABASE_URL) as observer:
            while time.monotonic()<deadline:
                activity=observer.execute("""
                    SELECT wait_event_type,state FROM pg_stat_activity
                     WHERE application_name=%s
                """,(application_name,)).fetchone()
                if activity and activity[0]=="Lock" and activity[1]=="active":
                    wait_observed=True
                    break
                if errors or not thread.is_alive():
                    break
                time.sleep(0.01)
        self.assertTrue(wait_observed,"second resolver did not wait on the queue row lock")
        self.conn.commit()
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive(),"second resolver remained blocked after first commit")
        self.assertEqual(errors,[])
        self.assertEqual(results,[(True,False,None)])
        self.assertEqual(self.conn.execute(sql.SQL("""
            SELECT count(*) FROM {}.linkedin_publication_reconciliation_audit WHERE queue_id=%s
        """).format(s),(queue_id,)).fetchone()[0],1)

    def test_uncertain_reconciliation_rejects_invalid_decision_and_audit_mutation(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        try:
            with self.assertRaises(psycopg.Error):
                self.conn.execute(sql.SQL("""
                    SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                        %s,%s,%s,NULL,NULL,NULL,%s)
                """).format(s),(self.session_hash,self.tenant,queue_id,
                    "Invalid decision must not mutate state"))
        finally:
            self.conn.rollback()
        # API executor has EXECUTE but no direct audit table privileges.
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        try:
            with self.assertRaises(psycopg.Error):
                self.conn.execute(sql.SQL(
                    "SELECT * FROM {}.linkedin_publication_reconciliation_audit"
                ).format(s))
        finally:
            self.conn.rollback()


    def test_reconciliation_audit_rejects_update_delete_and_truncate_even_for_owner(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        result=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,
             "Confirmed absence of post in the member profile"),
        )
        self.assertEqual(result,(True,True,"falhou"))
        self.conn.commit()

        audit_table=sql.SQL("{}.linkedin_publication_reconciliation_audit").format(s)
        mutation_statements=(
            sql.SQL("UPDATE {} SET evidence_note='tampered evidence' WHERE queue_id=%s").format(audit_table),
            sql.SQL("DELETE FROM {} WHERE queue_id=%s").format(audit_table),
            sql.SQL("TRUNCATE TABLE {}").format(audit_table),
        )
        for statement in mutation_statements:
            self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.owner)))
            try:
                with self.assertRaises(psycopg.Error):
                    if "%s" in statement.as_string(self.conn):
                        self.conn.execute(statement,(queue_id,))
                    else:
                        self.conn.execute(statement)
            finally:
                self.conn.rollback()

        remaining=self.conn.execute(sql.SQL(
            "SELECT count(*) FROM {} WHERE queue_id=%s"
        ).format(audit_table),(queue_id,)).fetchone()[0]
        self.assertEqual(remaining,1)


if __name__ == "__main__":
    unittest.main()

                   OR p_tenant_id IS NULL THEN RETURN; END IF;
                RETURN QUERY
                SELECT a.user_id,m.tenant_id,m.role
                  FROM {}.auth_sessions a
                  JOIN {}.app_users u ON u.id=a.user_id
                  JOIN {}.tenant_memberships m ON m.user_id=a.user_id
                 WHERE a.token_hash=p_session_token_hash::char(64)
                   AND a.revoked_at IS NULL AND a.expires_at>pg_catalog.now()
                   AND u.status='active' AND u.deleted_at IS NULL
                   AND m.tenant_id=p_tenant_id AND m.status='active'
                   AND (NOT p_require_recent_auth OR
                        a.authenticated_at>=pg_catalog.now()-INTERVAL '15 minutes');
            END;
            $fn$;
        """).format(s, s, s, s))
        cls.conn.execute(sql.SQL("""
            GRANT SELECT (token_hash,user_id,authenticated_at,expires_at,revoked_at)
                ON {}.auth_sessions TO {};
            GRANT SELECT (id,status,deleted_at) ON {}.app_users TO {};
            GRANT SELECT (tenant_id,user_id,role,status) ON {}.tenant_memberships TO {};
            ALTER FUNCTION {}.kappa_resolve_session_tenant_context(text,uuid,boolean)
                OWNER TO {};
        """).format(
            s, sql.Identifier(cls.owner), s, sql.Identifier(cls.owner),
            s, sql.Identifier(cls.owner), s, sql.Identifier(cls.owner)
        ))
        migration = MIGRATION.read_text(encoding="utf-8")
        migration = migration.replace("public.", f'"{cls.schema_name}".')
        migration = migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(migration, prepare=False)
        worker_migration = WORKER_MIGRATION.read_text(encoding="utf-8")
        worker_migration = worker_migration.replace("public.", f'"{cls.schema_name}".')
        worker_migration = worker_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(worker_migration, prepare=False)
        api_migration = PUBLICATION_API_MIGRATION.read_text(encoding="utf-8")
        api_migration = api_migration.replace("public.", f'"{cls.schema_name}".')
        api_migration = api_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(api_migration, prepare=False)
        dispatch_intent_migration = DISPATCH_INTENT_MIGRATION.read_text(encoding="utf-8")
        dispatch_intent_migration = dispatch_intent_migration.replace("public.", f'"{cls.schema_name}".')
        dispatch_intent_migration = dispatch_intent_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(dispatch_intent_migration, prepare=False)
        reconciliation_migration = RECONCILIATION_MIGRATION.read_text(encoding="utf-8")
        reconciliation_migration = reconciliation_migration.replace("public.", f'"{cls.schema_name}".')
        reconciliation_migration = reconciliation_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(reconciliation_migration, prepare=False)
        lease_recovery_migration = LEASE_RECOVERY_MIGRATION.read_text(encoding="utf-8")
        lease_recovery_migration = lease_recovery_migration.replace("public.", f'"{cls.schema_name}".')
        lease_recovery_migration = lease_recovery_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(lease_recovery_migration, prepare=False)
        uncertain_intent_migration = UNCERTAIN_INTENT_MIGRATION.read_text(encoding="utf-8")
        uncertain_intent_migration = uncertain_intent_migration.replace("public.", f'"{cls.schema_name}".')
        uncertain_intent_migration = uncertain_intent_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(uncertain_intent_migration, prepare=False)
        approval_migration = APPROVAL_MIGRATION.read_text(encoding="utf-8")
        approval_migration = approval_migration.replace("public.", f'"{cls.schema_name}".')
        approval_migration = approval_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(approval_migration, prepare=False)
        worker_approval_migration = WORKER_APPROVAL_MIGRATION.read_text(encoding="utf-8")
        worker_approval_migration = worker_approval_migration.replace("public.", f'"{cls.schema_name}".')
        worker_approval_migration = worker_approval_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(worker_approval_migration, prepare=False)
        # Existing worker tests insert queue rows directly. This fixture trigger
        # marks those rows as synthetic, already-approved test data. Individual
        # legacy/bypass tests set the explicit skip flag to preserve NULL tickets.
        cls.conn.execute(sql.SQL("""
            CREATE FUNCTION {}.test_auto_approve_linkedin_queue_row()
            RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $fn$
            DECLARE v_hash char(64);
            BEGIN
                IF NEW.tenant_id IS NOT NULL AND NEW.requested_by_user_id IS NOT NULL
                   AND NEW.approval_id IS NULL
                   AND pg_catalog.current_setting('kappa.test_legacy_approval',true) IS DISTINCT FROM 'on'
                THEN
                    IF NEW.client_post_id IS NULL THEN NEW.client_post_id := pg_catalog.gen_random_uuid(); END IF;
                    IF NEW.content_hash IS NULL THEN NEW.content_hash := pg_catalog.repeat(pg_catalog.md5(NEW.id::text),2); END IF;
                    INSERT INTO {}.linkedin_publication_approvals(
                        tenant_id,user_id,client_post_id,content_hash,expires_at,consumed_at
                    ) VALUES (
                        NEW.tenant_id,NEW.requested_by_user_id,NEW.client_post_id,NEW.content_hash,
                        pg_catalog.clock_timestamp()+INTERVAL '15 minutes',pg_catalog.clock_timestamp()
                    ) RETURNING approval_id INTO NEW.approval_id;
                END IF;
                RETURN NEW;
            END;
            $fn$;
            CREATE TRIGGER test_auto_approve_linkedin_queue_row
            BEFORE INSERT ON {}.linkedin_publish_queue
            FOR EACH ROW EXECUTE FUNCTION {}.test_auto_approve_linkedin_queue_row();
        """).format(s,s,s,s))
        cls.conn.commit()

    @classmethod
    def tearDownClass(cls):
        try:
            cls.conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(cls.schema))
            cls.conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(cls.worker_login)))
            cls.conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(cls.worker)))
            cls.conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(cls.executor)))
            cls.conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(cls.owner)))
            cls.conn.commit()
        finally:
            cls.conn.close()

    def setUp(self):
        self.user = uuid.uuid4()
        self.tenant = uuid.uuid4()
        self.other_user = uuid.uuid4()
        self.other_tenant = uuid.uuid4()
        self.raw_session = "linkedin-session-" + uuid.uuid4().hex
        self.session_hash = hashlib.sha256(self.raw_session.encode()).hexdigest()
        self.state_hash = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        self.ticket_hash = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        s = self.schema
        self.conn.execute(sql.SQL(
            "INSERT INTO {}.app_users(id,status) VALUES (%s,'active'),(%s,'active')"
        ).format(s), (self.user,self.other_user))
        self.conn.execute(sql.SQL("INSERT INTO {}.tenants(id) VALUES (%s),(%s)").format(s),
                          (self.tenant,self.other_tenant))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.tenant_memberships(tenant_id,user_id,role,status)
            VALUES (%s,%s,'owner','active'),(%s,%s,'owner','active')
        """).format(s), (self.tenant,self.user,self.other_tenant,self.other_user))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.auth_sessions(token_hash,user_id,authenticated_at,expires_at)
            VALUES (%s,%s,NOW(),NOW()+INTERVAL '1 hour')
        """).format(s), (self.session_hash,self.user))

    def tearDown(self):
        self.conn.rollback()

    def _as_executor(self, query, params):
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        try:
            return self.conn.execute(query, params).fetchone()
        finally:
            self.conn.execute("RESET ROLE")

    def _issue_approval_ticket(self, session_hash, tenant_id, post_id, content_hash):
        result = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_create_linkedin_publication_approval_for_session(%s,%s,%s,%s)").format(self.schema),
            (session_hash,tenant_id,post_id,content_hash),
        )
        self.assertTrue(result[0], "session must be authorized to issue this approval ticket")
        self.assertIsNotNone(result[1])
        self.assertIsNotNone(result[2])
        return result[1]

    def _as_worker(self, query, params):
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.worker)))
        try:
            return self.conn.execute(query, params).fetchone()
        finally:
            self.conn.execute("RESET ROLE")

    def test_runtime_roles_have_only_capability_execution_not_direct_table_access(self):
        s = self.schema
        protected_tables = ("linkedin_publish_queue", "external_connections", "linkedin_publication_approvals")
        for table in protected_tables:
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                direct_access = self.conn.execute(
                    "SELECT has_table_privilege(%s, %s, %s)",
                    (self.worker, f"{self.schema_name}.{table}", privilege),
                ).fetchone()[0]
                self.assertFalse(direct_access, f"worker unexpectedly has direct {privilege} on {table}")

        self.assertTrue(self.conn.execute(
            "SELECT has_schema_privilege(%s,%s,'USAGE')",
            (self.worker,self.schema_name),
        ).fetchone()[0])
        self.assertFalse(self.conn.execute(
            "SELECT has_schema_privilege(%s,%s,'CREATE')",
            (self.worker,self.schema_name),
        ).fetchone()[0], "worker must not create objects in the application schema")
        sequence_access = self.conn.execute("""
            SELECT EXISTS (
                SELECT 1 FROM pg_catalog.pg_class seq
                JOIN pg_catalog.pg_namespace ns ON ns.oid=seq.relnamespace
                WHERE ns.nspname=%s AND seq.relkind='S'
                  AND (has_sequence_privilege(%s,seq.oid,'USAGE')
                       OR has_sequence_privilege(%s,seq.oid,'SELECT')
                       OR has_sequence_privilege(%s,seq.oid,'UPDATE'))
            )
        """,(self.schema_name,self.worker,self.worker,self.worker)).fetchone()[0]
        self.assertFalse(sequence_access,"worker must not access sequences directly")

        worker_functions = (
            ("kappa_claim_linkedin_publication_for_worker", "uuid,integer"),
            ("kappa_read_linkedin_token_for_publication", "bigint,uuid"),
            ("kappa_finalize_linkedin_publication_success", "bigint,uuid,text,text"),
            ("kappa_mark_linkedin_publication_uncertain", "bigint,uuid,text"),
            ("kappa_retry_linkedin_publication", "bigint,uuid,text,integer"),
            ("kappa_fail_linkedin_publication", "bigint,uuid,text"),
            ("kappa_mark_linkedin_reauthorization_required_for_publication", "bigint,uuid"),
            ("kappa_recover_expired_linkedin_publication_leases", ""),
        )
        for name, signature in worker_functions:
            function_name = f"{self.schema_name}.{name}({signature})"
            self.assertTrue(self.conn.execute(
                "SELECT has_function_privilege(%s, %s, 'EXECUTE')",
                (self.worker, function_name),
            ).fetchone()[0], f"worker cannot execute {name}")
            self.assertFalse(self.conn.execute(
                "SELECT has_function_privilege(%s, %s, 'EXECUTE')",
                (self.executor, function_name),
            ).fetchone()[0], f"API executor unexpectedly can execute {name}")
            public_execute = self.conn.execute("""
                SELECT EXISTS (
                    SELECT 1
                      FROM pg_proc p
                      CROSS JOIN LATERAL aclexplode(
                          COALESCE(p.proacl,acldefault('f'::pg_catalog."char",p.proowner))
                      ) acl
                     WHERE p.oid=%s::regprocedure
                       AND acl.grantee=0
                       AND acl.privilege_type='EXECUTE'
                )
            """, (function_name,)).fetchone()[0]
            self.assertFalse(public_execute, f"PUBLIC unexpectedly can execute {name}")
            function_security = self.conn.execute("""
                SELECT pg_get_userbyid(p.proowner),p.prosecdef,
                       COALESCE(p.proconfig,ARRAY[]::text[])
                  FROM pg_proc p
                 WHERE p.oid=%s::regprocedure
            """, (function_name,)).fetchone()
            self.assertEqual(function_security[0],self.owner,
                             f"{name} must be owned by the non-login capability owner")
            self.assertTrue(function_security[1],f"{name} must be SECURITY DEFINER")
            self.assertIn("search_path=pg_catalog",function_security[2],
                          f"{name} must pin search_path to pg_catalog")

        for role in (self.owner, self.worker):
            flags = self.conn.execute("""
                SELECT rolsuper,rolcanlogin,rolcreatedb,rolcreaterole,
                       rolreplication,rolinherit,rolbypassrls
                  FROM pg_roles WHERE rolname=%s
            """, (role,)).fetchone()
            self.assertEqual(flags,(False,False,False,False,False,False,False))
        self.assertFalse(self.conn.execute(
            "SELECT pg_has_role(%s,%s,'MEMBER')",
            (self.worker,self.owner),
        ).fetchone()[0], "worker must not inherit or assume capability-owner role")
        self.assertFalse(self.conn.execute(
            "SELECT pg_has_role(%s,%s,'MEMBER')",
            (self.executor,self.owner),
        ).fetchone()[0], "API executor must not inherit or assume capability-owner role")

    def test_runtime_login_membership_is_set_only_and_has_no_direct_capabilities(self):
        membership = self.conn.execute("""
            SELECT m.inherit_option,m.set_option,m.admin_option
              FROM pg_catalog.pg_auth_members m
              JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member
              JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=m.roleid
             WHERE member_role.rolname=%s AND granted_role.rolname=%s
        """,(self.worker_login,self.worker)).fetchone()
        self.assertEqual(membership,(False,True,False))

        login_flags = self.conn.execute("""
            SELECT rolcanlogin,rolinherit,rolsuper,rolcreatedb,rolcreaterole,
                   rolreplication,rolbypassrls
              FROM pg_catalog.pg_roles WHERE rolname=%s
        """,(self.worker_login,)).fetchone()
        self.assertEqual(login_flags,(True,False,False,False,False,False,False))
        extra_memberships = self.conn.execute("""
            SELECT count(*) FROM pg_catalog.pg_auth_members
             WHERE member=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=%s)
               AND roleid<>(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=%s)
        """,(self.worker_login,self.worker)).fetchone()[0]
        self.assertEqual(extra_memberships,0)
        memberships_granted_by_login = self.conn.execute("""
            SELECT count(*) FROM pg_catalog.pg_auth_members
             WHERE roleid=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=%s)
        """,(self.worker_login,)).fetchone()[0]
        self.assertEqual(memberships_granted_by_login,0)

        self.assertFalse(self.conn.execute(
            "SELECT has_function_privilege(%s,%s,'EXECUTE')",
            (self.worker_login,f"{self.schema_name}.kappa_claim_linkedin_publication_for_worker(uuid,integer)"),
        ).fetchone()[0], "LOGIN must not inherit executor function privileges")

        worker_functions = (
            ("kappa_claim_linkedin_publication_for_worker", "uuid,integer"),
            ("kappa_read_linkedin_token_for_publication", "bigint,uuid"),
            ("kappa_finalize_linkedin_publication_success", "bigint,uuid,text,text"),
            ("kappa_mark_linkedin_publication_uncertain", "bigint,uuid,text"),
            ("kappa_retry_linkedin_publication", "bigint,uuid,text,integer"),
            ("kappa_fail_linkedin_publication", "bigint,uuid,text"),
            ("kappa_mark_linkedin_reauthorization_required_for_publication", "bigint,uuid"),
            ("kappa_recover_expired_linkedin_publication_leases", ""),
        )
        for name, signature in worker_functions:
            function_name = f"{self.schema_name}.{name}({signature})"
            self.assertFalse(
                self.conn.execute(
                    "SELECT has_function_privilege(%s,%s,'EXECUTE')",
                    (self.worker_login, function_name),
                ).fetchone()[0],
                f"LOGIN must not directly or implicitly execute {name}",
            )
        for table in ("linkedin_publish_queue","external_connections","linkedin_publication_approvals"):
            for privilege in ("SELECT","INSERT","UPDATE","DELETE"):
                self.assertFalse(self.conn.execute(
                    "SELECT has_table_privilege(%s,%s,%s)",
                    (self.worker_login,f"{self.schema_name}.{table}",privilege),
                ).fetchone()[0], f"LOGIN unexpectedly has direct {privilege} on {table}")

        self.assertFalse(self.conn.execute(
            "SELECT has_schema_privilege(%s,%s,'CREATE')",
            (self.worker_login,self.schema_name),
        ).fetchone()[0], "LOGIN must not create objects in the application schema")
        login_sequence_access = self.conn.execute("""
            SELECT EXISTS (
                SELECT 1 FROM pg_catalog.pg_class seq
                JOIN pg_catalog.pg_namespace ns ON ns.oid=seq.relnamespace
                WHERE ns.nspname=%s AND seq.relkind='S'
                  AND (has_sequence_privilege(%s,seq.oid,'USAGE')
                       OR has_sequence_privilege(%s,seq.oid,'SELECT')
                       OR has_sequence_privilege(%s,seq.oid,'UPDATE'))
            )
        """,(self.schema_name,self.worker_login,self.worker_login,self.worker_login)).fetchone()[0]
        self.assertFalse(login_sequence_access,"LOGIN must not access sequences directly")

        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.worker_login)))
        self.assertEqual(
            self.conn.execute("SELECT current_user").fetchone()[0],
            self.worker_login,
        )
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.worker)))
        self.assertEqual(
            self.conn.execute("SELECT current_user").fetchone()[0],
            self.worker,
        )
        self.conn.execute("RESET ROLE")

    def test_publication_api_capabilities_are_session_bound_and_idempotent(self):
        s = self.schema
        post_id = uuid.uuid4()
        content_hash = hashlib.sha256(b"approved publication payload").hexdigest()
        scheduled = __import__("datetime").datetime.now(__import__("datetime").timezone.utc) + __import__("datetime").timedelta(days=1)
        approval_id = self._issue_approval_ticket(self.session_hash,self.tenant,post_id,content_hash)
        query = sql.SQL(
            "SELECT * FROM {}.kappa_create_linkedin_publication_for_session(%s,%s,%s,%s,%s,%s,%s,%s,%s)"
        ).format(s)
        params = (
            self.session_hash,self.tenant,post_id,content_hash,None,
            "Capability test","Approved publication content",scheduled,approval_id,
        )
        created = self._as_executor(query,params)
        self.assertIsNotNone(created)
        self.assertIsNotNone(created[0])
        self.assertEqual(created[1],"aguardando_conexao")
        self.assertTrue(created[2])
        self.assertFalse(created[3])

        replay = self._as_executor(query,params)
        self.assertEqual(replay[0],created[0])
        self.assertFalse(replay[2])
        self.assertFalse(replay[3])

        changed = list(params)
        changed[3] = hashlib.sha256(b"changed publication payload").hexdigest()
        conflict = self._as_executor(query,tuple(changed))
        self.assertIsNone(conflict[0])
        self.assertTrue(conflict[3])

        other_user = uuid.uuid4()
        other_session = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        self.conn.execute(sql.SQL("INSERT INTO {}.app_users(id,status) VALUES (%s,'active')").format(s),(other_user,))
        self.conn.execute(sql.SQL(
            "INSERT INTO {}.tenant_memberships(tenant_id,user_id,role,status) VALUES (%s,%s,'member','active')"
        ).format(s),(self.tenant,other_user))
        self.conn.execute(sql.SQL(
            "INSERT INTO {}.auth_sessions(token_hash,user_id,authenticated_at,expires_at) VALUES (%s,%s,NOW(),NOW()+INTERVAL '1 hour')"
        ).format(s),(other_session,other_user))
        other_approval_id = self._issue_approval_ticket(other_session,self.tenant,post_id,content_hash)
        cross_member = self._as_executor(
            query,
            (other_session,self.tenant,post_id,content_hash,None,"Capability test",
             "Approved publication content",scheduled,other_approval_id),
        )
        self.assertIsNone(cross_member[0])
        self.assertTrue(cross_member[3])

        other_post_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,client_post_id,content_hash,
                 post_number,title,content,scheduled_for,status)
            VALUES (%s,%s,%s,%s,2,'Other member post','Other member approved content',%s,'aguardando_conexao')
        """).format(s),(
            self.tenant,other_user,other_post_id,
            hashlib.sha256(b"other member content").hexdigest(),scheduled,
        ))

        listed = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,100),
        )
        self.assertTrue(listed[0])
        self.assertEqual(listed[1],post_id)
        self.assertEqual(listed[2],created[0])
        own_count = self._as_executor(
            sql.SQL("SELECT count(*) FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s) WHERE client_post_id IS NOT NULL").format(s),
            (self.session_hash,self.tenant,100),
        )
        self.assertEqual(own_count[0],1)

        other_listed = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s)").format(s),
            (other_session,self.tenant,100),
        )
        self.assertTrue(other_listed[0])
        self.assertEqual(other_listed[1],other_post_id)
        other_count = self._as_executor(
            sql.SQL("SELECT count(*) FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s) WHERE client_post_id IS NOT NULL").format(s),
            (other_session,self.tenant,100),
        )
        self.assertEqual(other_count[0],1)

        unauthorized = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.other_tenant,100),
        )
        self.assertFalse(unauthorized[0])
        self.assertIsNone(unauthorized[1])

    def test_reserved_post_number_collision_returns_conflict(self):
        s = self.schema
        scheduled = __import__("datetime").datetime.now(__import__("datetime").timezone.utc) + __import__("datetime").timedelta(days=1)
        query = sql.SQL(
            "SELECT * FROM {}.kappa_create_linkedin_publication_for_session(%s,%s,%s,%s,%s,%s,%s,%s,%s)"
        ).format(s)
        first_post_id = uuid.uuid4()
        first_hash = hashlib.sha256(b"first").hexdigest()
        first_approval_id = self._issue_approval_ticket(self.session_hash,self.tenant,first_post_id,first_hash)
        first = self._as_executor(
            query,
            (self.session_hash,self.tenant,first_post_id,first_hash,
             42,"First","Approved first publication",scheduled,first_approval_id),
        )
        self.assertTrue(first[2])
        second_post_id = uuid.uuid4()
        second_hash = hashlib.sha256(b"second").hexdigest()
        second_approval_id = self._issue_approval_ticket(self.session_hash,self.tenant,second_post_id,second_hash)
        second = self._as_executor(
            query,
            (self.session_hash,self.tenant,second_post_id,second_hash,
             42,"Second","Approved second publication",scheduled,second_approval_id),
        )
        self.assertIsNone(second[0])
        self.assertTrue(second[3])

    def test_api_executor_has_capability_execution_without_direct_queue_access(self):
        s = self.schema
        for table in ("linkedin_publish_queue","external_connections","linkedin_publication_approvals"):
            for privilege in ("SELECT","INSERT","UPDATE","DELETE"):
                self.assertFalse(
                    self.conn.execute(
                        "SELECT has_table_privilege(%s,%s,%s)",
                        (self.executor,f"{self.schema_name}.{table}",privilege),
                    ).fetchone()[0],
                    f"API executor unexpectedly has direct {privilege} on {table}",
                )
        column_grants = self.conn.execute("""
            SELECT EXISTS (
                SELECT 1 FROM information_schema.column_privileges
                 WHERE table_schema=%s
                   AND table_name IN ('linkedin_publish_queue','external_connections','linkedin_publication_approvals')
                   AND grantee IN (%s,%s)
            )
        """,(self.schema_name,self.executor,self.worker)).fetchone()[0]
        self.assertFalse(column_grants,"runtime executors unexpectedly have column-level table grants")
        api_functions = (
            ("kappa_create_linkedin_publication_approval_for_session","text,uuid,uuid,text"),
            ("kappa_create_linkedin_publication_for_session",
             "text,uuid,uuid,text,integer,text,text,timestamptz,uuid"),
            ("kappa_list_linkedin_publications_for_session","text,uuid,integer"),
        )
        for name,signature in api_functions:
            function_name=f"{self.schema_name}.{name}({signature})"
            self.assertTrue(self.conn.execute(
                "SELECT has_function_privilege(%s,%s,'EXECUTE')",
                (self.executor,function_name),
            ).fetchone()[0])
            self.assertFalse(self.conn.execute(
                "SELECT has_function_privilege(%s,%s,'EXECUTE')",
                (self.worker,function_name),
            ).fetchone()[0])
            self.assertFalse(self.conn.execute("""
                SELECT EXISTS (
                    SELECT 1 FROM pg_proc p
                    CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f'::pg_catalog."char",p.proowner))) acl
                    WHERE p.oid=%s::regprocedure AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
                )
            """,(function_name,)).fetchone()[0])
            security=self.conn.execute(
                "SELECT pg_get_userbyid(proowner),prosecdef,proconfig FROM pg_proc WHERE oid=%s::regprocedure",
                (function_name,),
            ).fetchone()
            self.assertEqual(security[0],self.owner)
            self.assertTrue(security[1])
            self.assertIn("search_path=pg_catalog",security[2])

        legacy_signature=f"{self.schema_name}.kappa_create_linkedin_publication_for_session(text,uuid,uuid,text,integer,text,text,timestamptz)"
        for role in (self.executor,self.worker):
            self.assertFalse(self.conn.execute(
                "SELECT has_function_privilege(%s,%s,'EXECUTE')",(role,legacy_signature)
            ).fetchone()[0], "legacy queue capability without approval ticket must be revoked")
        self.assertFalse(self.conn.execute("""
            SELECT EXISTS (
                SELECT 1 FROM pg_proc p
                CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f'::pg_catalog."char",p.proowner))) acl
                WHERE p.oid=%s::regprocedure AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
            )
        """,(legacy_signature,)).fetchone()[0])

    def test_session_bound_start_callback_ticket_status_and_revoke(self):
        s = self.schema
        started = self._as_executor(
            sql.SQL("SELECT {}.kappa_create_linkedin_oauth_state_for_session(%s,%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,self.state_hash,300),
        )
        self.assertTrue(started[0])
        state_valid = self._as_executor(
            sql.SQL("SELECT {}.kappa_linkedin_oauth_state_valid_for_callback(%s)").format(s),
            (self.state_hash,),
        )
        self.assertTrue(state_valid[0])

        completed = self._as_executor(
            sql.SQL("SELECT {}.kappa_complete_linkedin_oauth_for_state(%s,%s,%s,%s,%s,%s,%s,%s,%s)").format(s),
            (self.state_hash,self.ticket_hash,uuid.uuid4(),"linkedin-subject-123",
             "LinkedIn account",["openid","profile","w_member_social"],b"encrypted-access-token",
             None if False else __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
                 + __import__("datetime").timedelta(hours=1),600),
        )
        self.assertTrue(completed[0])

        consumed = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_consume_linkedin_oauth_ticket_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,self.ticket_hash),
        )
        connection_id = consumed[0]
        self.assertIsNotNone(connection_id)
        # Completion tickets are one-time capabilities. A retry/replay from
        # the same authenticated session must not return the connection again.
        replayed = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_consume_linkedin_oauth_ticket_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,self.ticket_hash),
        )
        self.assertIsNone(replayed)

        status = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_connection_status_for_session(%s,%s)").format(s),
            (self.session_hash,self.tenant),
        )
        self.assertEqual(status[0],connection_id)
        self.assertEqual(status[4],"active")
        self.assertNotIn(b"encrypted-access-token",status)

        revoked = self._as_executor(
            sql.SQL("SELECT {}.kappa_revoke_linkedin_connection_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,connection_id),
        )
        self.assertTrue(revoked[0])
        row = self.conn.execute(sql.SQL(
            "SELECT status,access_token_ciphertext FROM {}.external_connections WHERE id=%s"
        ).format(s),(connection_id,)).fetchone()
        self.assertEqual(row,("revoked",None))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'After revoke','Approved text content',
                    NOW()-INTERVAL '1 minute','aguardando_conexao',0)
        """).format(s),(self.tenant,self.user))
        claim_after_revoke=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(claim_after_revoke)

    def test_legacy_tenant_queue_row_without_approval_is_never_claimed(self):
        s = self.schema
        self.conn.execute("SELECT pg_catalog.set_config('kappa.test_legacy_approval','on',true)")
        queue_id = self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Legacy unapproved row','Text without approval',
                    NOW()-INTERVAL '1 minute','agendado',0)
            RETURNING id
        """).format(s), (self.tenant,self.user)).fetchone()[0]
        self.conn.execute("SELECT pg_catalog.set_config('kappa.test_legacy_approval','off',true)")
        self.conn.commit()
        approval_id = self.conn.execute(sql.SQL(
            "SELECT approval_id FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s), (queue_id,)).fetchone()[0]
        self.assertIsNone(approval_id)
        claimed = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(claimed)
        status = self.conn.execute(sql.SQL(
            "SELECT status FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s), (queue_id,)).fetchone()[0]
        self.assertEqual(status,"agendado")

    def test_worker_rejects_revoked_or_payload_mismatched_approval_ticket(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-revoked-approval','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Approval must remain valid','Approved text content',
                    NOW()-INTERVAL '1 minute','agendado',0) RETURNING id
        """).format(s),(self.tenant,self.user)).fetchone()[0]
        approval_id=self.conn.execute(sql.SQL(
            "SELECT approval_id FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()[0]
        self.assertIsNotNone(approval_id)

        self.conn.execute(sql.SQL(
            "UPDATE {}.linkedin_publication_approvals SET revoked_at=NOW() WHERE approval_id=%s"
        ).format(s),(approval_id,))
        revoked_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(revoked_claim)

        self.conn.execute(sql.SQL(
            "UPDATE {}.linkedin_publication_approvals SET revoked_at=NULL,content_hash=%s WHERE approval_id=%s"
        ).format(s),(hashlib.sha256(b"different payload").hexdigest(),approval_id))
        mismatched_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(mismatched_claim)
        status=self.conn.execute(sql.SQL(
            "SELECT status,locked_at FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()
        self.assertEqual(status,("agendado",None))

    def test_worker_accepts_consumed_approval_after_ticket_expiry(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-expired-approval','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Already approved','Approved text content',
                    NOW()-INTERVAL '1 minute','agendado',0) RETURNING id
        """).format(s),(self.tenant,self.user)).fetchone()[0]
        approval_id=self.conn.execute(sql.SQL(
            "SELECT approval_id FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()[0]
        self.conn.execute(sql.SQL(
            "UPDATE {}.linkedin_publication_approvals SET expires_at=NOW()-INTERVAL '1 hour' WHERE approval_id=%s"
        ).format(s),(approval_id,))
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNotNone(claimed)
        self.assertEqual(claimed[0],queue_id)

    def test_worker_claims_same_tenant_owner_and_finalizes_with_lease(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Test','Approved text content',NOW()-INTERVAL '1 minute',
                    'aguardando_conexao',0)
        """).format(s),(self.tenant,self.user))
        lease=uuid.uuid4()
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertIsNotNone(claimed)
        queue_id=claimed[0]
        self.assertEqual(claimed[1],self.tenant)
        self.assertEqual(claimed[2],self.user)
        self.assertEqual(claimed[3],connection_id)
        token=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (queue_id,lease),
        )
        self.assertEqual(token[0],connection_id)
        self.assertEqual(token[5],b"ciphertext")
        finalized=self._as_worker(
            sql.SQL("SELECT {}.kappa_finalize_linkedin_publication_success(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"urn:li:share:123","https://www.linkedin.com/feed/update/urn:li:share:123"),
        )
        self.assertTrue(finalized[0])
        status=self.conn.execute(
            sql.SQL("SELECT status,linkedin_post_id FROM {}.linkedin_publish_queue WHERE id=%s").format(s),
            (queue_id,),
        ).fetchone()
        self.assertEqual(status,("publicado","urn:li:share:123"))

    def test_concurrent_workers_claim_distinct_rows_with_skip_locked(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-skip-locked','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_ids=[]
        for title in ("Concurrent worker A","Concurrent worker B"):
            queue_id=self.conn.execute(sql.SQL("""
                INSERT INTO {}.linkedin_publish_queue
                    (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
                VALUES (%s,%s,%s,'Approved text content',NOW()-INTERVAL '1 minute',
                        'agendado',0) RETURNING id
            """).format(s),(self.tenant,self.user,title)).fetchone()[0]
            queue_ids.append(queue_id)
        self.conn.commit()

        barrier=threading.Barrier(2)
        claimed_ids=[]
        failures=[]

        def claim_one():
            try:
                with psycopg.connect(DATABASE_URL) as worker_conn:
                    worker_conn.execute("SET statement_timeout='20s'")
                    worker_conn.execute("SET ROLE " + self.worker)
                    barrier.wait(timeout=10)
                    row=worker_conn.execute(
                        sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
                        (uuid.uuid4(),120),
                    ).fetchone()
                    worker_conn.commit()
                    claimed_ids.append(row[0] if row else None)
            except Exception as exc:
                failures.append(repr(exc))

        workers=[threading.Thread(target=claim_one) for _ in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=25)

        self.assertFalse(any(worker.is_alive() for worker in workers), "worker claim thread timed out")
        self.assertEqual(failures, [])
        self.assertEqual(len(claimed_ids),2)
        self.assertEqual(set(claimed_ids),set(queue_ids))
        states=self.conn.execute(sql.SQL("""
            SELECT id,status FROM {}.linkedin_publish_queue
             WHERE id=ANY(%s) ORDER BY id
        """).format(s),(queue_ids,)).fetchall()
        self.assertEqual(states,[(queue_ids[0],"processando"),(queue_ids[1],"processando")])

    def test_concurrent_revocation_waits_for_committed_dispatch_intent(self):
        """A real second connection must wait on the connection-row lock held by token read."""
        s = self.schema
        connection_id = uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-concurrent','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s), (connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Concurrent dispatch intent','Approved text content',
                    NOW()-INTERVAL '1 minute','agendado',0)
        """).format(s), (self.tenant,self.user))
        lease = uuid.uuid4()
        claimed = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertIsNotNone(claimed)
        queue_id = claimed[0]
        # Commit fixture and lease so the independent revocation connection can see them.
        self.conn.commit()

        token = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (queue_id,lease),
        )
        self.assertIsNotNone(token)
        self.assertEqual(token[5],b"ciphertext")
        intent_at = self.conn.execute(sql.SQL(
            "SELECT dispatch_intent_at FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()[0]
        self.assertIsNotNone(intent_at)

        application_name = "kappa_linkedin_revoke_" + uuid.uuid4().hex[:16]
        started = threading.Event()
        results = []
        errors = []

        def revoke_on_second_connection():
            try:
                with psycopg.connect(DATABASE_URL, application_name=application_name) as revoker:
                    revoker.execute("SET lock_timeout = '5s'")
                    revoker.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
                    started.set()
                    result = revoker.execute(
                        sql.SQL("SELECT {}.kappa_revoke_linkedin_connection_for_session(%s,%s,%s)").format(s),
                        (self.session_hash,self.tenant,connection_id),
                    ).fetchone()
                    revoker.commit()
                    results.append(result)
            except Exception as exc:  # surfaced in the main test thread
                errors.append(exc)
                started.set()

        thread = threading.Thread(target=revoke_on_second_connection,daemon=True)
        thread.start()
        self.assertTrue(started.wait(timeout=5),"revocation worker did not start")

        # Observe PostgreSQL itself reporting a lock wait; do not infer concurrency
        # from thread scheduling or rely on an arbitrary sleep.
        wait_observed = False
        deadline = time.monotonic() + 5
        with psycopg.connect(DATABASE_URL) as observer:
            while time.monotonic() < deadline:
                activity = observer.execute("""
                    SELECT wait_event_type,state
                      FROM pg_stat_activity
                     WHERE application_name=%s
                """,(application_name,)).fetchone()
                if activity and activity[0] == "Lock" and activity[1] == "active":
                    wait_observed = True
                    break
                if errors or not thread.is_alive():
                    break
                time.sleep(0.01)

        self.assertTrue(wait_observed,"revocation did not enter a PostgreSQL lock wait")
        # The token-read transaction owns the connection row lock until this commit.
        self.conn.commit()
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive(),"revocation remained blocked after dispatch-intent commit")
        self.assertEqual(errors,[])
        self.assertEqual(results,[(True,)])

        state = self.conn.execute(sql.SQL("""
            SELECT q.dispatch_intent_at,c.status,c.access_token_ciphertext
              FROM {}.linkedin_publish_queue q
              JOIN {}.external_connections c ON c.id=q.external_connection_id
             WHERE q.id=%s
        """).format(s,s),(queue_id,)).fetchone()
        self.assertIsNotNone(state[0])
        self.assertEqual(state[1],"revoked")
        self.assertIsNone(state[2])

    def test_revocation_after_dispatch_intent_is_serialized_and_auditable(self):
        s = self.schema
        connection_id = uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-intent','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s), (connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Dispatch intent','Approved text content',
                    NOW()-INTERVAL '1 minute','agendado',0)
        """).format(s), (self.tenant,self.user))
        lease = uuid.uuid4()
        claimed = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertIsNotNone(claimed)
        token = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (claimed[0],lease),
        )
        self.assertIsNotNone(token)
        self.assertEqual(token[5],b"ciphertext")
        intent_at = self.conn.execute(sql.SQL(
            "SELECT dispatch_intent_at FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(claimed[0],)).fetchone()[0]
        self.assertIsNotNone(intent_at)
        # The worker commits this capability transaction before making HTTP.
        self.conn.commit()
        revoked = self._as_executor(
            sql.SQL("SELECT {}.kappa_revoke_linkedin_connection_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,connection_id),
        )
        self.assertTrue(revoked[0])
        state = self.conn.execute(sql.SQL("""
            SELECT q.dispatch_intent_at,c.status,c.access_token_ciphertext
              FROM {}.linkedin_publish_queue q
              JOIN {}.external_connections c ON c.id=q.external_connection_id
             WHERE q.id=%s
        """).format(s,s),(claimed[0],)).fetchone()
        self.assertIsNotNone(state[0])
        self.assertEqual(state[1],"revoked")
        self.assertIsNone(state[2])
        # Revocation after the durable dispatch boundary must not permit a
        # second token read; the worker may only finish the already-authorized
        # in-flight attempt and reconcile/finalize its outcome.
        token_after_revoke=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (claimed[0],lease),
        )
        self.assertIsNone(token_after_revoke)
        late_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(late_claim)

    def test_revocation_after_claim_blocks_worker_token_read(self):
        s = self.schema
        connection_id = uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-revoke-race','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s), (connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Revoke race','Approved text content',
                    NOW()-INTERVAL '1 minute','agendado',0)
        """).format(s), (self.tenant,self.user))
        lease = uuid.uuid4()
        claimed = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertIsNotNone(claimed)

        revoked = self._as_executor(
            sql.SQL("SELECT {}.kappa_revoke_linkedin_connection_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,connection_id),
        )
        self.assertTrue(revoked[0])

        token_after_revoke = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (claimed[0],lease),
        )
        self.assertIsNone(token_after_revoke)

    def test_uncertain_capability_refuses_pre_dispatch_lease_and_accepts_dispatch_intent(self):
        s=self.schema
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,
                 attempts,lease_token,lease_expires_at)
            VALUES (%s,%s,'Pre-dispatch exception','Approved text content',
                    NOW()-INTERVAL '1 minute','processando',1,%s,NOW()+INTERVAL '2 minutes')
            RETURNING id
        """).format(s),(self.tenant,self.user,uuid.uuid4())).fetchone()[0]
        lease=self.conn.execute(sql.SQL(
            "SELECT lease_token FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()[0]

        before_intent=self._as_worker(
            sql.SQL("SELECT {}.kappa_mark_linkedin_publication_uncertain(%s,%s,%s)").format(s),
            (queue_id,lease,"linkedin_worker_unexpected_error"),
        )
        self.assertFalse(before_intent[0])
        state=self.conn.execute(sql.SQL("""
            SELECT status,reconciliation_required_at,dispatch_intent_at
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state,("processando",None,None))

        self.conn.execute(sql.SQL("""
            UPDATE {}.linkedin_publish_queue
               SET dispatch_intent_at=NOW()
             WHERE id=%s
        """).format(s),(queue_id,))
        after_intent=self._as_worker(
            sql.SQL("SELECT {}.kappa_mark_linkedin_publication_uncertain(%s,%s,%s)").format(s),
            (queue_id,lease,"linkedin_network_outcome_unknown"),
        )
        self.assertTrue(after_intent[0])
        state=self.conn.execute(sql.SQL("""
            SELECT status,reconciliation_required_at,dispatch_intent_at
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state[0],"incerto")
        self.assertIsNotNone(state[1])
        self.assertIsNotNone(state[2])

    def test_expired_pre_dispatch_lease_is_safely_requeued_without_consuming_attempt(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-pre-dispatch','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Test','Approved text content',NOW()-INTERVAL '1 minute',
                    'agendado',0) RETURNING id
        """).format(s),(self.tenant,self.user)).fetchone()[0]
        lease=uuid.uuid4()
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertEqual(claimed[0],queue_id)
        self.conn.execute(sql.SQL("""
            UPDATE {}.linkedin_publish_queue
               SET lease_expires_at=NOW()-INTERVAL '1 second'
             WHERE id=%s
        """).format(s),(queue_id,))
        recovered=self._as_worker(
            sql.SQL("SELECT {}.kappa_recover_expired_linkedin_publication_leases()").format(s),
            (),
        )
        self.assertEqual(recovered[0],1)
        state=self.conn.execute(sql.SQL("""
            SELECT status,reconciliation_required_at,attempts,dispatch_intent_at,
                   scheduled_for>NOW(),last_error_code
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state[0],"agendado")
        self.assertIsNone(state[1])
        self.assertEqual(state[2],0)
        self.assertIsNone(state[3])
        self.assertTrue(state[4])
        self.assertEqual(state[5],"worker_interrupted_before_dispatch")
        stale_finalize=self._as_worker(
            sql.SQL("SELECT {}.kappa_finalize_linkedin_publication_success(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"urn:li:share:late","https://www.linkedin.com/feed/update/urn:li:share:late"),
        )
        self.assertFalse(stale_finalize[0])
        stale_token=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (queue_id,lease),
        )
        self.assertIsNone(stale_token)
        stale_retry=self._as_worker(
            sql.SQL("SELECT {}.kappa_retry_linkedin_publication(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"late_retry",30),
        )
        self.assertFalse(stale_retry[0])
        stale_fail=self._as_worker(
            sql.SQL("SELECT {}.kappa_fail_linkedin_publication(%s,%s,%s)").format(s),
            (queue_id,lease,"late_failure"),
        )
        self.assertFalse(stale_fail[0])
        stale_uncertain=self._as_worker(
            sql.SQL("SELECT {}.kappa_mark_linkedin_publication_uncertain(%s,%s,%s)").format(s),
            (queue_id,lease,"late_uncertain"),
        )
        self.assertFalse(stale_uncertain[0])
        final_state=self.conn.execute(sql.SQL("""
            SELECT status,attempts,last_error_code
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(final_state,("agendado",0,"worker_interrupted_before_dispatch"))
        # Simulate a later worker process after the recovery delay: the safe
        # pre-dispatch item is claimable again and the refunded attempt is reused.
        self.conn.execute(sql.SQL("""
            UPDATE {}.linkedin_publish_queue SET scheduled_for=NOW()-INTERVAL '1 second'
             WHERE id=%s
        """).format(s),(queue_id,))
        restarted_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertEqual(restarted_claim[0],queue_id)
        self.assertEqual(restarted_claim[6],1)

    def test_fifth_retryable_attempt_transitions_to_terminal_failure(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-attempt-cap','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Attempt cap','Approved text content',NOW()-INTERVAL '1 minute',
                    'agendado',4) RETURNING id
        """).format(s),(self.tenant,self.user)).fetchone()[0]
        lease=uuid.uuid4()
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertEqual(claimed[0],queue_id)
        self.assertEqual(claimed[6],5)
        retried=self._as_worker(
            sql.SQL("SELECT {}.kappa_retry_linkedin_publication(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"linkedin_rate_limited",30),
        )
        self.assertTrue(retried[0])
        state=self.conn.execute(sql.SQL("""
            SELECT status,attempts,last_error_code,lease_token,lease_expires_at
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state,("falhou",5,"linkedin_rate_limited",None,None))
        stale_retry=self._as_worker(
            sql.SQL("SELECT {}.kappa_retry_linkedin_publication(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"late_retry_after_terminal",30),
        )
        self.assertFalse(stale_retry[0])
        stale_fail=self._as_worker(
            sql.SQL("SELECT {}.kappa_fail_linkedin_publication(%s,%s,%s)").format(s),
            (queue_id,lease,"late_failure_after_terminal"),
        )
        self.assertFalse(stale_fail[0])
        stale_finalize=self._as_worker(
            sql.SQL("SELECT {}.kappa_finalize_linkedin_publication_success(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"urn:li:share:late-terminal","https://www.linkedin.com/feed/update/urn:li:share:late-terminal"),
        )
        self.assertFalse(stale_finalize[0])
        terminal_state=self.conn.execute(sql.SQL("""
            SELECT status,attempts,last_error_code FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(terminal_state,("falhou",5,"linkedin_rate_limited"))
        no_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(no_claim)

    def test_expired_post_dispatch_lease_becomes_uncertain_not_retryable(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-post-dispatch','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Test','Approved text content',NOW()-INTERVAL '1 minute',
                    'agendado',0) RETURNING id
        """).format(s),(self.tenant,self.user)).fetchone()[0]
        lease=uuid.uuid4()
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertEqual(claimed[0],queue_id)
        token=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (queue_id,lease),
        )
        self.assertIsNotNone(token)
        self.conn.commit()
        self.conn.execute(sql.SQL("""
            UPDATE {}.linkedin_publish_queue
               SET lease_expires_at=NOW()-INTERVAL '1 second'
             WHERE id=%s
        """).format(s),(queue_id,))
        recovered=self._as_worker(
            sql.SQL("SELECT {}.kappa_recover_expired_linkedin_publication_leases()").format(s),
            (),
        )
        self.assertEqual(recovered[0],1)
        state=self.conn.execute(sql.SQL("""
            SELECT status,reconciliation_required_at,attempts,dispatch_intent_at
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state[0],"incerto")
        self.assertIsNotNone(state[1])
        self.assertEqual(state[2],1)
        self.assertIsNotNone(state[3])
        stale_finalize=self._as_worker(
            sql.SQL("SELECT {}.kappa_finalize_linkedin_publication_success(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"urn:li:share:late","https://www.linkedin.com/feed/update/urn:li:share:late"),
        )
        self.assertFalse(stale_finalize[0])
        stale_token=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (queue_id,lease),
        )
        self.assertIsNone(stale_token)
        stale_retry=self._as_worker(
            sql.SQL("SELECT {}.kappa_retry_linkedin_publication(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"late_retry_after_dispatch",30),
        )
        self.assertFalse(stale_retry[0])
        stale_fail=self._as_worker(
            sql.SQL("SELECT {}.kappa_fail_linkedin_publication(%s,%s,%s)").format(s),
            (queue_id,lease,"late_failure_after_dispatch"),
        )
        self.assertFalse(stale_fail[0])
        stale_uncertain=self._as_worker(
            sql.SQL("SELECT {}.kappa_mark_linkedin_publication_uncertain(%s,%s,%s)").format(s),
            (queue_id,lease,"late_uncertain_after_dispatch"),
        )
        self.assertFalse(stale_uncertain[0])
        final_state=self.conn.execute(sql.SQL("""
            SELECT status,attempts,reconciliation_required_at IS NOT NULL
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(final_state,("incerto",1,True))
        # A restarted worker must never reclaim a post whose dispatch outcome
        # is ambiguous; only the reconciliation workflow may resolve it.
        restarted_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(restarted_claim)

    def test_recent_authentication_is_required_to_start_oauth(self):
        s=self.schema
        stale_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.auth_sessions(token_hash,user_id,authenticated_at,expires_at)
            VALUES (%s,%s,NOW()-INTERVAL '30 minutes',NOW()+INTERVAL '1 hour')
        """).format(s),(stale_hash,self.user))
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        try:
            with self.assertRaises(psycopg.Error):
                self.conn.execute(sql.SQL(
                    "SELECT {}.kappa_create_linkedin_oauth_state_for_session(%s,%s,%s,%s)"
                ).format(s),(stale_hash,self.tenant,hashlib.sha256(uuid.uuid4().bytes).hexdigest(),300))
        finally:
            # An expected SQL exception aborts the current transaction; rollback
            # also resets SET ROLE before the next test.
            self.conn.rollback()

    def test_cross_tenant_session_cannot_consume_completion_ticket(self):
        s=self.schema
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.auth_sessions(token_hash,user_id,authenticated_at,expires_at)
            VALUES (%s,%s,NOW(),NOW()+INTERVAL '1 hour')
        """).format(s),(hashlib.sha256(uuid.uuid4().bytes).hexdigest(),self.other_user))
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject','Test account',
                    ARRAY['w_member_social']::text[],%s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.client_linkedin_oauth_tickets
                (ticket_hash,user_id,tenant_id,external_connection_id,expires_at)
            VALUES (%s,%s,%s,%s,NOW()+INTERVAL '5 minutes')
        """).format(s),(self.ticket_hash,self.user,self.tenant,connection_id))
        # A different tenant selector cannot resolve the first user's session.
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        try:
            with self.assertRaises(psycopg.Error):
                self.conn.execute(sql.SQL(
                    "SELECT * FROM {}.kappa_consume_linkedin_oauth_ticket_for_session(%s,%s,%s)"
                ).format(s),(self.session_hash,self.other_tenant,self.ticket_hash)).fetchone()
        finally:
            self.conn.rollback()


    def test_worker_never_claims_legacy_or_future_scheduled_rows(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-future','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES
                (NULL,NULL,'Legacy','Legacy queue row',NOW()-INTERVAL '1 hour','agendado',0),
                (%s,%s,'Future','Future tenant row',NOW()+INTERVAL '1 day','agendado',0)
        """).format(s),(self.tenant,self.user))
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(claimed)

    def test_revoked_session_cannot_start_linkedin_oauth(self):
        s=self.schema
        revoked_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.auth_sessions(token_hash,user_id,authenticated_at,expires_at,revoked_at)
            VALUES (%s,%s,NOW(),NOW()+INTERVAL '1 hour',NOW())
        """).format(s),(revoked_hash,self.user))
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        rejected=False
        try:
            self.conn.execute(sql.SQL(
                "SELECT {}.kappa_create_linkedin_oauth_state_for_session(%s,%s,%s,%s)"
            ).format(s),(revoked_hash,self.tenant,hashlib.sha256(uuid.uuid4().bytes).hexdigest(),300))
        except psycopg.Error:
            rejected=True
        finally:
            self.conn.rollback()
        self.assertTrue(rejected)



    def _create_uncertain_queue_row(self, *, tenant=None, user=None):
        s=self.schema
        return self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,
                 attempts,reconciliation_required_at,last_error_code,error_message)
            VALUES (%s,%s,'Uncertain post','Approved text content',
                    NOW()-INTERVAL '1 minute','incerto',1,NOW(),
                    'linkedin_network_outcome_unknown','linkedin_network_outcome_unknown')
            RETURNING id
        """).format(s),(tenant or self.tenant,user or self.user)).fetchone()[0]

    def test_uncertain_reconciliation_confirm_published_is_session_bound_and_audited(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        result=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'confirm_published',%s,%s,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,"urn:li:share:confirmed",
             "https://www.linkedin.com/feed/update/urn:li:share:confirmed",
             "Verified post visible in the member profile"),
        )
        self.assertEqual(result,(True,True,"publicado"))
        state=self.conn.execute(sql.SQL("""
            SELECT status,linkedin_post_id,linkedin_post_url,reconciliation_required_at
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state,("publicado","urn:li:share:confirmed",
            "https://www.linkedin.com/feed/update/urn:li:share:confirmed",None))
        audit=self.conn.execute(sql.SQL("""
            SELECT tenant_id,actor_user_id,decision,linkedin_post_id,evidence_note
              FROM {}.linkedin_publication_reconciliation_audit WHERE queue_id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(audit,(self.tenant,self.user,"confirm_published",
            "urn:li:share:confirmed","Verified post visible in the member profile"))

    def test_uncertain_reconciliation_rejects_url_without_post_identifier(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        with self.assertRaises(psycopg.Error):
            self._as_executor(
                sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                    %s,%s,%s,'confirm_published',%s,%s,%s)""").format(s),
                (self.session_hash,self.tenant,queue_id,"urn:li:share:missing-url-id",
                 "https://www.linkedin.com/feed/update/",
                 "URL must include the actual post path identifier"),
            )
        self.conn.rollback()
        state=self.conn.execute(sql.SQL(
            "SELECT status FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()
        self.assertEqual(state[0],"incerto")

    def test_uncertain_reconciliation_rejects_dot_segments_in_post_url(self):
        s=self.schema
        for invalid_url in (
            "https://www.linkedin.com/feed/update/../other",
            "https://www.linkedin.com/posts/./other",
            "https://www.linkedin.com/feed/update/..",
        ):
            queue_id=self._create_uncertain_queue_row()
            with self.assertRaises(psycopg.Error):
                self._as_executor(
                    sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                        %s,%s,%s,'confirm_published',%s,%s,%s)""").format(s),
                    (self.session_hash,self.tenant,queue_id,"urn:li:share:dot-segment",
                     invalid_url,"Dot path segments are not valid post identifiers"),
                )
            self.conn.rollback()
            state=self.conn.execute(sql.SQL(
                "SELECT status FROM {}.linkedin_publish_queue WHERE id=%s"
            ).format(s),(queue_id,)).fetchone()
            self.assertEqual(state[0],"incerto")

    def test_uncertain_reconciliation_rejects_untrusted_post_url_authorities_and_suffixes(self):
        s=self.schema
        invalid_urls=(
            "https://linkedin.com.evil.example/feed/update/urn:li:share:x",
            "https://www.linkedin.com.evil.example/feed/update/urn:li:share:x",
            "https://www.linkedin.com:8443/feed/update/urn:li:share:x",
            "https://user@www.linkedin.com/feed/update/urn:li:share:x",
            "https://www.linkedin.com/feed/update/urn:li:share:x?redirect=https://evil.example",
            "https://www.linkedin.com/feed/update/urn:li:share:x#fragment",
            "https://www.linkedin.com/feed/update/urn:li:share:x trailing",
        )
        for invalid_url in invalid_urls:
            queue_id=self._create_uncertain_queue_row()
            with self.assertRaises(psycopg.Error):
                self._as_executor(
                    sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                        %s,%s,%s,'confirm_published',%s,%s,%s)""").format(s),
                    (self.session_hash,self.tenant,queue_id,"urn:li:share:untrusted-url",
                     invalid_url,"URL authority and path must be canonical LinkedIn post URL"),
                )
            self.conn.rollback()
            state=self.conn.execute(sql.SQL(
                "SELECT status,reconciliation_required_at FROM {}.linkedin_publish_queue WHERE id=%s"
            ).format(s),(queue_id,)).fetchone()
            self.assertEqual(state[0],"incerto")
            self.assertIsNotNone(state[1])

    def test_uncertain_reconciliation_close_never_requeues(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        result=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,
             "Checked member profile and confirmed no post exists"),
        )
        self.assertEqual(result,(True,True,"falhou"))
        state=self.conn.execute(sql.SQL("""
            SELECT status,reconciliation_required_at,scheduled_for,last_error_code
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state[0],"falhou")
        self.assertIsNone(state[1])
        self.assertEqual(state[3],"reconciliation_closed_not_published")
        self.assertEqual(self.conn.execute(sql.SQL("""
            SELECT count(*) FROM {}.linkedin_publication_reconciliation_audit
             WHERE queue_id=%s
        """).format(s),(queue_id,)).fetchone()[0],1)

    def test_uncertain_reconciliation_denies_cross_tenant_and_replay(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        denied=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.other_tenant,queue_id,
             "Unauthorized tenant attempt rejected"),
        )
        self.assertEqual(denied,(False,False,None))
        accepted=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,
             "Checked member profile and confirmed no post exists"),
        )
        self.assertEqual(accepted,(True,True,"falhou"))
        replay=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,
             "Repeated resolution must not be accepted"),
        )
        self.assertEqual(replay,(True,False,None))
        self.assertEqual(self.conn.execute(sql.SQL("""
            SELECT count(*) FROM {}.linkedin_publication_reconciliation_audit WHERE queue_id=%s
        """).format(s),(queue_id,)).fetchone()[0],1)

    def test_concurrent_uncertain_resolutions_serialize_to_one_audit_event(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        self.conn.commit()
        first=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,
             "First resolution closes the ambiguous attempt"),
        )
        self.assertEqual(first,(True,True,"falhou"))

        application_name="kappa_linkedin_reconcile_"+uuid.uuid4().hex[:12]
        started=threading.Event()
        results=[]
        errors=[]

        def resolve_on_second_connection():
            try:
                with psycopg.connect(DATABASE_URL,application_name=application_name) as second:
                    second.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
                    started.set()
                    result=second.execute(sql.SQL("""
                        SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                            %s,%s,%s,'close_not_published',NULL,NULL,%s)
                    """).format(s),(
                        self.session_hash,self.tenant,queue_id,
                        "Second concurrent resolution must lose",
                    )).fetchone()
                    second.commit()
                    results.append(result)
            except Exception as exc:
                errors.append(exc)
                started.set()

        thread=threading.Thread(target=resolve_on_second_connection,daemon=True)
        thread.start()
        self.assertTrue(started.wait(timeout=5),"second resolution did not start")
        wait_observed=False
        deadline=time.monotonic()+5
        with psycopg.connect(DATABASE_URL) as observer:
            while time.monotonic()<deadline:
                activity=observer.execute("""
                    SELECT wait_event_type,state FROM pg_stat_activity
                     WHERE application_name=%s
                """,(application_name,)).fetchone()
                if activity and activity[0]=="Lock" and activity[1]=="active":
                    wait_observed=True
                    break
                if errors or not thread.is_alive():
                    break
                time.sleep(0.01)
        self.assertTrue(wait_observed,"second resolver did not wait on the queue row lock")
        self.conn.commit()
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive(),"second resolver remained blocked after first commit")
        self.assertEqual(errors,[])
        self.assertEqual(results,[(True,False,None)])
        self.assertEqual(self.conn.execute(sql.SQL("""
            SELECT count(*) FROM {}.linkedin_publication_reconciliation_audit WHERE queue_id=%s
        """).format(s),(queue_id,)).fetchone()[0],1)

    def test_uncertain_reconciliation_rejects_invalid_decision_and_audit_mutation(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        try:
            with self.assertRaises(psycopg.Error):
                self.conn.execute(sql.SQL("""
                    SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                        %s,%s,%s,NULL,NULL,NULL,%s)
                """).format(s),(self.session_hash,self.tenant,queue_id,
                    "Invalid decision must not mutate state"))
        finally:
            self.conn.rollback()
        # API executor has EXECUTE but no direct audit table privileges.
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        try:
            with self.assertRaises(psycopg.Error):
                self.conn.execute(sql.SQL(
                    "SELECT * FROM {}.linkedin_publication_reconciliation_audit"
                ).format(s))
        finally:
            self.conn.rollback()


    def test_reconciliation_audit_rejects_update_delete_and_truncate_even_for_owner(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        result=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,
             "Confirmed absence of post in the member profile"),
        )
        self.assertEqual(result,(True,True,"falhou"))
        self.conn.commit()

        audit_table=sql.SQL("{}.linkedin_publication_reconciliation_audit").format(s)
        mutation_statements=(
            sql.SQL("UPDATE {} SET evidence_note='tampered evidence' WHERE queue_id=%s").format(audit_table),
            sql.SQL("DELETE FROM {} WHERE queue_id=%s").format(audit_table),
            sql.SQL("TRUNCATE TABLE {}").format(audit_table),
        )
        for statement in mutation_statements:
            self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.owner)))
            try:
                with self.assertRaises(psycopg.Error):
                    if "%s" in statement.as_string(self.conn):
                        self.conn.execute(statement,(queue_id,))
                    else:
                        self.conn.execute(statement)
            finally:
                self.conn.rollback()

        remaining=self.conn.execute(sql.SQL(
            "SELECT count(*) FROM {} WHERE queue_id=%s"
        ).format(audit_table),(queue_id,)).fetchone()[0]
        self.assertEqual(remaining,1)


if __name__ == "__main__":
    unittest.main()

                   OR p_tenant_id IS NULL THEN RETURN; END IF;
                RETURN QUERY
                SELECT a.user_id,m.tenant_id,m.role
                  FROM {}.auth_sessions a
                  JOIN {}.app_users u ON u.id=a.user_id
                  JOIN {}.tenant_memberships m ON m.user_id=a.user_id
                 WHERE a.token_hash=p_session_token_hash::char(64)
                   AND a.revoked_at IS NULL AND a.expires_at>pg_catalog.now()
                   AND u.status='active' AND u.deleted_at IS NULL
                   AND m.tenant_id=p_tenant_id AND m.status='active'
                   AND (NOT p_require_recent_auth OR
                        a.authenticated_at>=pg_catalog.now()-INTERVAL '15 minutes');
            END;
            $fn$;
        """).format(s, s, s, s))
        cls.conn.execute(sql.SQL("""
            GRANT SELECT (token_hash,user_id,authenticated_at,expires_at,revoked_at)
                ON {}.auth_sessions TO {};
            GRANT SELECT (id,status,deleted_at) ON {}.app_users TO {};
            GRANT SELECT (tenant_id,user_id,role,status) ON {}.tenant_memberships TO {};
            ALTER FUNCTION {}.kappa_resolve_session_tenant_context(text,uuid,boolean)
                OWNER TO {};
        """).format(
            s, sql.Identifier(cls.owner), s, sql.Identifier(cls.owner),
            s, sql.Identifier(cls.owner), s, sql.Identifier(cls.owner)
        ))
        migration = MIGRATION.read_text(encoding="utf-8")
        migration = migration.replace("public.", f'"{cls.schema_name}".')
        migration = migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(migration, prepare=False)
        worker_migration = WORKER_MIGRATION.read_text(encoding="utf-8")
        worker_migration = worker_migration.replace("public.", f'"{cls.schema_name}".')
        worker_migration = worker_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(worker_migration, prepare=False)
        api_migration = PUBLICATION_API_MIGRATION.read_text(encoding="utf-8")
        api_migration = api_migration.replace("public.", f'"{cls.schema_name}".')
        api_migration = api_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(api_migration, prepare=False)
        dispatch_intent_migration = DISPATCH_INTENT_MIGRATION.read_text(encoding="utf-8")
        dispatch_intent_migration = dispatch_intent_migration.replace("public.", f'"{cls.schema_name}".')
        dispatch_intent_migration = dispatch_intent_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(dispatch_intent_migration, prepare=False)
        reconciliation_migration = RECONCILIATION_MIGRATION.read_text(encoding="utf-8")
        reconciliation_migration = reconciliation_migration.replace("public.", f'"{cls.schema_name}".')
        reconciliation_migration = reconciliation_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(reconciliation_migration, prepare=False)
        lease_recovery_migration = LEASE_RECOVERY_MIGRATION.read_text(encoding="utf-8")
        lease_recovery_migration = lease_recovery_migration.replace("public.", f'"{cls.schema_name}".')
        lease_recovery_migration = lease_recovery_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(lease_recovery_migration, prepare=False)
        uncertain_intent_migration = UNCERTAIN_INTENT_MIGRATION.read_text(encoding="utf-8")
        uncertain_intent_migration = uncertain_intent_migration.replace("public.", f'"{cls.schema_name}".')
        uncertain_intent_migration = uncertain_intent_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(uncertain_intent_migration, prepare=False)
        approval_migration = APPROVAL_MIGRATION.read_text(encoding="utf-8")
        approval_migration = approval_migration.replace("public.", f'"{cls.schema_name}".')
        approval_migration = approval_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(approval_migration, prepare=False)
        worker_approval_migration = WORKER_APPROVAL_MIGRATION.read_text(encoding="utf-8")
        worker_approval_migration = worker_approval_migration.replace("public.", f'"{cls.schema_name}".')
        worker_approval_migration = worker_approval_migration.replace("SCHEMA public", f'SCHEMA "{cls.schema_name}"')
        cls.conn.execute(worker_approval_migration, prepare=False)
        # Existing worker tests insert queue rows directly. This fixture trigger
        # marks those rows as synthetic, already-approved test data. Individual
        # legacy/bypass tests set the explicit skip flag to preserve NULL tickets.
        cls.conn.execute(sql.SQL("""
            CREATE FUNCTION {}.test_auto_approve_linkedin_queue_row()
            RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $fn$
            DECLARE v_hash char(64);
            BEGIN
                IF NEW.tenant_id IS NOT NULL AND NEW.requested_by_user_id IS NOT NULL
                   AND NEW.approval_id IS NULL
                   AND pg_catalog.current_setting('kappa.test_legacy_approval',true) IS DISTINCT FROM 'on'
                THEN
                    IF NEW.client_post_id IS NULL THEN NEW.client_post_id := pg_catalog.gen_random_uuid(); END IF;
                    IF NEW.content_hash IS NULL THEN NEW.content_hash := pg_catalog.repeat(pg_catalog.md5(NEW.id::text),2); END IF;
                    INSERT INTO {}.linkedin_publication_approvals(
                        tenant_id,user_id,client_post_id,content_hash,expires_at,consumed_at
                    ) VALUES (
                        NEW.tenant_id,NEW.requested_by_user_id,NEW.client_post_id,NEW.content_hash,
                        pg_catalog.clock_timestamp()+INTERVAL '15 minutes',pg_catalog.clock_timestamp()
                    ) RETURNING approval_id INTO NEW.approval_id;
                END IF;
                RETURN NEW;
            END;
            $fn$;
            CREATE TRIGGER test_auto_approve_linkedin_queue_row
            BEFORE INSERT ON {}.linkedin_publish_queue
            FOR EACH ROW EXECUTE FUNCTION {}.test_auto_approve_linkedin_queue_row();
        """).format(s,s,s,s))
        cls.conn.commit()

    @classmethod
    def tearDownClass(cls):
        try:
            cls.conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(cls.schema))
            cls.conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(cls.worker_login)))
            cls.conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(cls.worker)))
            cls.conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(cls.executor)))
            cls.conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(cls.owner)))
            cls.conn.commit()
        finally:
            cls.conn.close()

    def setUp(self):
        self.user = uuid.uuid4()
        self.tenant = uuid.uuid4()
        self.other_user = uuid.uuid4()
        self.other_tenant = uuid.uuid4()
        self.raw_session = "linkedin-session-" + uuid.uuid4().hex
        self.session_hash = hashlib.sha256(self.raw_session.encode()).hexdigest()
        self.state_hash = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        self.ticket_hash = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        s = self.schema
        self.conn.execute(sql.SQL(
            "INSERT INTO {}.app_users(id,status) VALUES (%s,'active'),(%s,'active')"
        ).format(s), (self.user,self.other_user))
        self.conn.execute(sql.SQL("INSERT INTO {}.tenants(id) VALUES (%s),(%s)").format(s),
                          (self.tenant,self.other_tenant))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.tenant_memberships(tenant_id,user_id,role,status)
            VALUES (%s,%s,'owner','active'),(%s,%s,'owner','active')
        """).format(s), (self.tenant,self.user,self.other_tenant,self.other_user))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.auth_sessions(token_hash,user_id,authenticated_at,expires_at)
            VALUES (%s,%s,NOW(),NOW()+INTERVAL '1 hour')
        """).format(s), (self.session_hash,self.user))

    def tearDown(self):
        self.conn.rollback()

    def _as_executor(self, query, params):
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        try:
            return self.conn.execute(query, params).fetchone()
        finally:
            self.conn.execute("RESET ROLE")

    def _issue_approval_ticket(self, session_hash, tenant_id, post_id, content_hash):
        result = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_create_linkedin_publication_approval_for_session(%s,%s,%s,%s)").format(self.schema),
            (session_hash,tenant_id,post_id,content_hash),
        )
        self.assertTrue(result[0], "session must be authorized to issue this approval ticket")
        self.assertIsNotNone(result[1])
        self.assertIsNotNone(result[2])
        return result[1]

    def _as_worker(self, query, params):
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.worker)))
        try:
            return self.conn.execute(query, params).fetchone()
        finally:
            self.conn.execute("RESET ROLE")

    def test_runtime_roles_have_only_capability_execution_not_direct_table_access(self):
        s = self.schema
        protected_tables = ("linkedin_publish_queue", "external_connections", "linkedin_publication_approvals")
        for table in protected_tables:
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                direct_access = self.conn.execute(
                    "SELECT has_table_privilege(%s, %s, %s)",
                    (self.worker, f"{self.schema_name}.{table}", privilege),
                ).fetchone()[0]
                self.assertFalse(direct_access, f"worker unexpectedly has direct {privilege} on {table}")

        self.assertTrue(self.conn.execute(
            "SELECT has_schema_privilege(%s,%s,'USAGE')",
            (self.worker,self.schema_name),
        ).fetchone()[0])
        self.assertFalse(self.conn.execute(
            "SELECT has_schema_privilege(%s,%s,'CREATE')",
            (self.worker,self.schema_name),
        ).fetchone()[0], "worker must not create objects in the application schema")
        sequence_access = self.conn.execute("""
            SELECT EXISTS (
                SELECT 1 FROM pg_catalog.pg_class seq
                JOIN pg_catalog.pg_namespace ns ON ns.oid=seq.relnamespace
                WHERE ns.nspname=%s AND seq.relkind='S'
                  AND (has_sequence_privilege(%s,seq.oid,'USAGE')
                       OR has_sequence_privilege(%s,seq.oid,'SELECT')
                       OR has_sequence_privilege(%s,seq.oid,'UPDATE'))
            )
        """,(self.schema_name,self.worker,self.worker,self.worker)).fetchone()[0]
        self.assertFalse(sequence_access,"worker must not access sequences directly")

        worker_functions = (
            ("kappa_claim_linkedin_publication_for_worker", "uuid,integer"),
            ("kappa_read_linkedin_token_for_publication", "bigint,uuid"),
            ("kappa_finalize_linkedin_publication_success", "bigint,uuid,text,text"),
            ("kappa_mark_linkedin_publication_uncertain", "bigint,uuid,text"),
            ("kappa_retry_linkedin_publication", "bigint,uuid,text,integer"),
            ("kappa_fail_linkedin_publication", "bigint,uuid,text"),
            ("kappa_mark_linkedin_reauthorization_required_for_publication", "bigint,uuid"),
            ("kappa_recover_expired_linkedin_publication_leases", ""),
        )
        for name, signature in worker_functions:
            function_name = f"{self.schema_name}.{name}({signature})"
            self.assertTrue(self.conn.execute(
                "SELECT has_function_privilege(%s, %s, 'EXECUTE')",
                (self.worker, function_name),
            ).fetchone()[0], f"worker cannot execute {name}")
            self.assertFalse(self.conn.execute(
                "SELECT has_function_privilege(%s, %s, 'EXECUTE')",
                (self.executor, function_name),
            ).fetchone()[0], f"API executor unexpectedly can execute {name}")
            public_execute = self.conn.execute("""
                SELECT EXISTS (
                    SELECT 1
                      FROM pg_proc p
                      CROSS JOIN LATERAL aclexplode(
                          COALESCE(p.proacl,acldefault('f'::pg_catalog."char",p.proowner))
                      ) acl
                     WHERE p.oid=%s::regprocedure
                       AND acl.grantee=0
                       AND acl.privilege_type='EXECUTE'
                )
            """, (function_name,)).fetchone()[0]
            self.assertFalse(public_execute, f"PUBLIC unexpectedly can execute {name}")
            function_security = self.conn.execute("""
                SELECT pg_get_userbyid(p.proowner),p.prosecdef,
                       COALESCE(p.proconfig,ARRAY[]::text[])
                  FROM pg_proc p
                 WHERE p.oid=%s::regprocedure
            """, (function_name,)).fetchone()
            self.assertEqual(function_security[0],self.owner,
                             f"{name} must be owned by the non-login capability owner")
            self.assertTrue(function_security[1],f"{name} must be SECURITY DEFINER")
            self.assertIn("search_path=pg_catalog",function_security[2],
                          f"{name} must pin search_path to pg_catalog")

        for role in (self.owner, self.worker):
            flags = self.conn.execute("""
                SELECT rolsuper,rolcanlogin,rolcreatedb,rolcreaterole,
                       rolreplication,rolinherit,rolbypassrls
                  FROM pg_roles WHERE rolname=%s
            """, (role,)).fetchone()
            self.assertEqual(flags,(False,False,False,False,False,False,False))
        self.assertFalse(self.conn.execute(
            "SELECT pg_has_role(%s,%s,'MEMBER')",
            (self.worker,self.owner),
        ).fetchone()[0], "worker must not inherit or assume capability-owner role")
        self.assertFalse(self.conn.execute(
            "SELECT pg_has_role(%s,%s,'MEMBER')",
            (self.executor,self.owner),
        ).fetchone()[0], "API executor must not inherit or assume capability-owner role")

    def test_runtime_login_membership_is_set_only_and_has_no_direct_capabilities(self):
        membership = self.conn.execute("""
            SELECT m.inherit_option,m.set_option,m.admin_option
              FROM pg_catalog.pg_auth_members m
              JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member
              JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=m.roleid
             WHERE member_role.rolname=%s AND granted_role.rolname=%s
        """,(self.worker_login,self.worker)).fetchone()
        self.assertEqual(membership,(False,True,False))

        login_flags = self.conn.execute("""
            SELECT rolcanlogin,rolinherit,rolsuper,rolcreatedb,rolcreaterole,
                   rolreplication,rolbypassrls
              FROM pg_catalog.pg_roles WHERE rolname=%s
        """,(self.worker_login,)).fetchone()
        self.assertEqual(login_flags,(True,False,False,False,False,False,False))
        extra_memberships = self.conn.execute("""
            SELECT count(*) FROM pg_catalog.pg_auth_members
             WHERE member=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=%s)
               AND roleid<>(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=%s)
        """,(self.worker_login,self.worker)).fetchone()[0]
        self.assertEqual(extra_memberships,0)
        memberships_granted_by_login = self.conn.execute("""
            SELECT count(*) FROM pg_catalog.pg_auth_members
             WHERE roleid=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=%s)
        """,(self.worker_login,)).fetchone()[0]
        self.assertEqual(memberships_granted_by_login,0)

        self.assertFalse(self.conn.execute(
            "SELECT has_function_privilege(%s,%s,'EXECUTE')",
            (self.worker_login,f"{self.schema_name}.kappa_claim_linkedin_publication_for_worker(uuid,integer)"),
        ).fetchone()[0], "LOGIN must not inherit executor function privileges")

        worker_functions = (
            ("kappa_claim_linkedin_publication_for_worker", "uuid,integer"),
            ("kappa_read_linkedin_token_for_publication", "bigint,uuid"),
            ("kappa_finalize_linkedin_publication_success", "bigint,uuid,text,text"),
            ("kappa_mark_linkedin_publication_uncertain", "bigint,uuid,text"),
            ("kappa_retry_linkedin_publication", "bigint,uuid,text,integer"),
            ("kappa_fail_linkedin_publication", "bigint,uuid,text"),
            ("kappa_mark_linkedin_reauthorization_required_for_publication", "bigint,uuid"),
            ("kappa_recover_expired_linkedin_publication_leases", ""),
        )
        for name, signature in worker_functions:
            function_name = f"{self.schema_name}.{name}({signature})"
            self.assertFalse(
                self.conn.execute(
                    "SELECT has_function_privilege(%s,%s,'EXECUTE')",
                    (self.worker_login, function_name),
                ).fetchone()[0],
                f"LOGIN must not directly or implicitly execute {name}",
            )
        for table in ("linkedin_publish_queue","external_connections","linkedin_publication_approvals"):
            for privilege in ("SELECT","INSERT","UPDATE","DELETE"):
                self.assertFalse(self.conn.execute(
                    "SELECT has_table_privilege(%s,%s,%s)",
                    (self.worker_login,f"{self.schema_name}.{table}",privilege),
                ).fetchone()[0], f"LOGIN unexpectedly has direct {privilege} on {table}")

        self.assertFalse(self.conn.execute(
            "SELECT has_schema_privilege(%s,%s,'CREATE')",
            (self.worker_login,self.schema_name),
        ).fetchone()[0], "LOGIN must not create objects in the application schema")
        login_sequence_access = self.conn.execute("""
            SELECT EXISTS (
                SELECT 1 FROM pg_catalog.pg_class seq
                JOIN pg_catalog.pg_namespace ns ON ns.oid=seq.relnamespace
                WHERE ns.nspname=%s AND seq.relkind='S'
                  AND (has_sequence_privilege(%s,seq.oid,'USAGE')
                       OR has_sequence_privilege(%s,seq.oid,'SELECT')
                       OR has_sequence_privilege(%s,seq.oid,'UPDATE'))
            )
        """,(self.schema_name,self.worker_login,self.worker_login,self.worker_login)).fetchone()[0]
        self.assertFalse(login_sequence_access,"LOGIN must not access sequences directly")

        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.worker_login)))
        self.assertEqual(
            self.conn.execute("SELECT current_user").fetchone()[0],
            self.worker_login,
        )
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.worker)))
        self.assertEqual(
            self.conn.execute("SELECT current_user").fetchone()[0],
            self.worker,
        )
        self.conn.execute("RESET ROLE")

    def test_publication_api_capabilities_are_session_bound_and_idempotent(self):
        s = self.schema
        post_id = uuid.uuid4()
        content_hash = hashlib.sha256(b"approved publication payload").hexdigest()
        scheduled = __import__("datetime").datetime.now(__import__("datetime").timezone.utc) + __import__("datetime").timedelta(days=1)
        approval_id = self._issue_approval_ticket(self.session_hash,self.tenant,post_id,content_hash)
        query = sql.SQL(
            "SELECT * FROM {}.kappa_create_linkedin_publication_for_session(%s,%s,%s,%s,%s,%s,%s,%s,%s)"
        ).format(s)
        params = (
            self.session_hash,self.tenant,post_id,content_hash,None,
            "Capability test","Approved publication content",scheduled,approval_id,
        )
        created = self._as_executor(query,params)
        self.assertIsNotNone(created)
        self.assertIsNotNone(created[0])
        self.assertEqual(created[1],"aguardando_conexao")
        self.assertTrue(created[2])
        self.assertFalse(created[3])

        replay = self._as_executor(query,params)
        self.assertEqual(replay[0],created[0])
        self.assertFalse(replay[2])
        self.assertFalse(replay[3])

        changed = list(params)
        changed[3] = hashlib.sha256(b"changed publication payload").hexdigest()
        conflict = self._as_executor(query,tuple(changed))
        self.assertIsNone(conflict[0])
        self.assertTrue(conflict[3])

        other_user = uuid.uuid4()
        other_session = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        self.conn.execute(sql.SQL("INSERT INTO {}.app_users(id,status) VALUES (%s,'active')").format(s),(other_user,))
        self.conn.execute(sql.SQL(
            "INSERT INTO {}.tenant_memberships(tenant_id,user_id,role,status) VALUES (%s,%s,'member','active')"
        ).format(s),(self.tenant,other_user))
        self.conn.execute(sql.SQL(
            "INSERT INTO {}.auth_sessions(token_hash,user_id,authenticated_at,expires_at) VALUES (%s,%s,NOW(),NOW()+INTERVAL '1 hour')"
        ).format(s),(other_session,other_user))
        other_approval_id = self._issue_approval_ticket(other_session,self.tenant,post_id,content_hash)
        cross_member = self._as_executor(
            query,
            (other_session,self.tenant,post_id,content_hash,None,"Capability test",
             "Approved publication content",scheduled,other_approval_id),
        )
        self.assertIsNone(cross_member[0])
        self.assertTrue(cross_member[3])

        other_post_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,client_post_id,content_hash,
                 post_number,title,content,scheduled_for,status)
            VALUES (%s,%s,%s,%s,2,'Other member post','Other member approved content',%s,'aguardando_conexao')
        """).format(s),(
            self.tenant,other_user,other_post_id,
            hashlib.sha256(b"other member content").hexdigest(),scheduled,
        ))

        listed = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,100),
        )
        self.assertTrue(listed[0])
        self.assertEqual(listed[1],post_id)
        self.assertEqual(listed[2],created[0])
        own_count = self._as_executor(
            sql.SQL("SELECT count(*) FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s) WHERE client_post_id IS NOT NULL").format(s),
            (self.session_hash,self.tenant,100),
        )
        self.assertEqual(own_count[0],1)

        other_listed = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s)").format(s),
            (other_session,self.tenant,100),
        )
        self.assertTrue(other_listed[0])
        self.assertEqual(other_listed[1],other_post_id)
        other_count = self._as_executor(
            sql.SQL("SELECT count(*) FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s) WHERE client_post_id IS NOT NULL").format(s),
            (other_session,self.tenant,100),
        )
        self.assertEqual(other_count[0],1)

        unauthorized = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.other_tenant,100),
        )
        self.assertFalse(unauthorized[0])
        self.assertIsNone(unauthorized[1])

    def test_reserved_post_number_collision_returns_conflict(self):
        s = self.schema
        scheduled = __import__("datetime").datetime.now(__import__("datetime").timezone.utc) + __import__("datetime").timedelta(days=1)
        query = sql.SQL(
            "SELECT * FROM {}.kappa_create_linkedin_publication_for_session(%s,%s,%s,%s,%s,%s,%s,%s,%s)"
        ).format(s)
        first_post_id = uuid.uuid4()
        first_hash = hashlib.sha256(b"first").hexdigest()
        first_approval_id = self._issue_approval_ticket(self.session_hash,self.tenant,first_post_id,first_hash)
        first = self._as_executor(
            query,
            (self.session_hash,self.tenant,first_post_id,first_hash,
             42,"First","Approved first publication",scheduled,first_approval_id),
        )
        self.assertTrue(first[2])
        second_post_id = uuid.uuid4()
        second_hash = hashlib.sha256(b"second").hexdigest()
        second_approval_id = self._issue_approval_ticket(self.session_hash,self.tenant,second_post_id,second_hash)
        second = self._as_executor(
            query,
            (self.session_hash,self.tenant,second_post_id,second_hash,
             42,"Second","Approved second publication",scheduled,second_approval_id),
        )
        self.assertIsNone(second[0])
        self.assertTrue(second[3])

    def test_api_executor_has_capability_execution_without_direct_queue_access(self):
        s = self.schema
        for table in ("linkedin_publish_queue","external_connections","linkedin_publication_approvals"):
            for privilege in ("SELECT","INSERT","UPDATE","DELETE"):
                self.assertFalse(
                    self.conn.execute(
                        "SELECT has_table_privilege(%s,%s,%s)",
                        (self.executor,f"{self.schema_name}.{table}",privilege),
                    ).fetchone()[0],
                    f"API executor unexpectedly has direct {privilege} on {table}",
                )
        column_grants = self.conn.execute("""
            SELECT EXISTS (
                SELECT 1 FROM information_schema.column_privileges
                 WHERE table_schema=%s
                   AND table_name IN ('linkedin_publish_queue','external_connections','linkedin_publication_approvals')
                   AND grantee IN (%s,%s)
            )
        """,(self.schema_name,self.executor,self.worker)).fetchone()[0]
        self.assertFalse(column_grants,"runtime executors unexpectedly have column-level table grants")
        api_functions = (
            ("kappa_create_linkedin_publication_approval_for_session","text,uuid,uuid,text"),
            ("kappa_create_linkedin_publication_for_session",
             "text,uuid,uuid,text,integer,text,text,timestamptz,uuid"),
            ("kappa_list_linkedin_publications_for_session","text,uuid,integer"),
        )
        for name,signature in api_functions:
            function_name=f"{self.schema_name}.{name}({signature})"
            self.assertTrue(self.conn.execute(
                "SELECT has_function_privilege(%s,%s,'EXECUTE')",
                (self.executor,function_name),
            ).fetchone()[0])
            self.assertFalse(self.conn.execute(
                "SELECT has_function_privilege(%s,%s,'EXECUTE')",
                (self.worker,function_name),
            ).fetchone()[0])
            self.assertFalse(self.conn.execute("""
                SELECT EXISTS (
                    SELECT 1 FROM pg_proc p
                    CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f'::pg_catalog."char",p.proowner))) acl
                    WHERE p.oid=%s::regprocedure AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
                )
            """,(function_name,)).fetchone()[0])
            security=self.conn.execute(
                "SELECT pg_get_userbyid(proowner),prosecdef,proconfig FROM pg_proc WHERE oid=%s::regprocedure",
                (function_name,),
            ).fetchone()
            self.assertEqual(security[0],self.owner)
            self.assertTrue(security[1])
            self.assertIn("search_path=pg_catalog",security[2])

        legacy_signature=f"{self.schema_name}.kappa_create_linkedin_publication_for_session(text,uuid,uuid,text,integer,text,text,timestamptz)"
        for role in (self.executor,self.worker):
            self.assertFalse(self.conn.execute(
                "SELECT has_function_privilege(%s,%s,'EXECUTE')",(role,legacy_signature)
            ).fetchone()[0], "legacy queue capability without approval ticket must be revoked")
        self.assertFalse(self.conn.execute("""
            SELECT EXISTS (
                SELECT 1 FROM pg_proc p
                CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f'::pg_catalog."char",p.proowner))) acl
                WHERE p.oid=%s::regprocedure AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
            )
        """,(legacy_signature,)).fetchone()[0])

    def test_session_bound_start_callback_ticket_status_and_revoke(self):
        s = self.schema
        started = self._as_executor(
            sql.SQL("SELECT {}.kappa_create_linkedin_oauth_state_for_session(%s,%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,self.state_hash,300),
        )
        self.assertTrue(started[0])
        state_valid = self._as_executor(
            sql.SQL("SELECT {}.kappa_linkedin_oauth_state_valid_for_callback(%s)").format(s),
            (self.state_hash,),
        )
        self.assertTrue(state_valid[0])

        completed = self._as_executor(
            sql.SQL("SELECT {}.kappa_complete_linkedin_oauth_for_state(%s,%s,%s,%s,%s,%s,%s,%s,%s)").format(s),
            (self.state_hash,self.ticket_hash,uuid.uuid4(),"linkedin-subject-123",
             "LinkedIn account",["openid","profile","w_member_social"],b"encrypted-access-token",
             None if False else __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
                 + __import__("datetime").timedelta(hours=1),600),
        )
        self.assertTrue(completed[0])

        consumed = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_consume_linkedin_oauth_ticket_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,self.ticket_hash),
        )
        connection_id = consumed[0]
        self.assertIsNotNone(connection_id)
        # Completion tickets are one-time capabilities. A retry/replay from
        # the same authenticated session must not return the connection again.
        replayed = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_consume_linkedin_oauth_ticket_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,self.ticket_hash),
        )
        self.assertIsNone(replayed)

        status = self._as_executor(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_connection_status_for_session(%s,%s)").format(s),
            (self.session_hash,self.tenant),
        )
        self.assertEqual(status[0],connection_id)
        self.assertEqual(status[4],"active")
        self.assertNotIn(b"encrypted-access-token",status)

        revoked = self._as_executor(
            sql.SQL("SELECT {}.kappa_revoke_linkedin_connection_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,connection_id),
        )
        self.assertTrue(revoked[0])
        row = self.conn.execute(sql.SQL(
            "SELECT status,access_token_ciphertext FROM {}.external_connections WHERE id=%s"
        ).format(s),(connection_id,)).fetchone()
        self.assertEqual(row,("revoked",None))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'After revoke','Approved text content',
                    NOW()-INTERVAL '1 minute','aguardando_conexao',0)
        """).format(s),(self.tenant,self.user))
        claim_after_revoke=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(claim_after_revoke)

    def test_legacy_tenant_queue_row_without_approval_is_never_claimed(self):
        s = self.schema
        self.conn.execute("SELECT pg_catalog.set_config('kappa.test_legacy_approval','on',true)")
        queue_id = self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Legacy unapproved row','Text without approval',
                    NOW()-INTERVAL '1 minute','agendado',0)
            RETURNING id
        """).format(s), (self.tenant,self.user)).fetchone()[0]
        self.conn.execute("SELECT pg_catalog.set_config('kappa.test_legacy_approval','off',true)")
        self.conn.commit()
        approval_id = self.conn.execute(sql.SQL(
            "SELECT approval_id FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s), (queue_id,)).fetchone()[0]
        self.assertIsNone(approval_id)
        claimed = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(claimed)
        status = self.conn.execute(sql.SQL(
            "SELECT status FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s), (queue_id,)).fetchone()[0]
        self.assertEqual(status,"agendado")

    def test_worker_rejects_revoked_or_payload_mismatched_approval_ticket(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-revoked-approval','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Approval must remain valid','Approved text content',
                    NOW()-INTERVAL '1 minute','agendado',0) RETURNING id
        """).format(s),(self.tenant,self.user)).fetchone()[0]
        approval_id=self.conn.execute(sql.SQL(
            "SELECT approval_id FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()[0]
        self.assertIsNotNone(approval_id)

        self.conn.execute(sql.SQL(
            "UPDATE {}.linkedin_publication_approvals SET revoked_at=NOW() WHERE approval_id=%s"
        ).format(s),(approval_id,))
        revoked_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(revoked_claim)

        self.conn.execute(sql.SQL(
            "UPDATE {}.linkedin_publication_approvals SET revoked_at=NULL,content_hash=%s WHERE approval_id=%s"
        ).format(s),(hashlib.sha256(b"different payload").hexdigest(),approval_id))
        mismatched_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(mismatched_claim)
        status=self.conn.execute(sql.SQL(
            "SELECT status,locked_at FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()
        self.assertEqual(status,("agendado",None))

    def test_worker_accepts_consumed_approval_after_ticket_expiry(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-expired-approval','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Already approved','Approved text content',
                    NOW()-INTERVAL '1 minute','agendado',0) RETURNING id
        """).format(s),(self.tenant,self.user)).fetchone()[0]
        approval_id=self.conn.execute(sql.SQL(
            "SELECT approval_id FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()[0]
        self.conn.execute(sql.SQL(
            "UPDATE {}.linkedin_publication_approvals SET expires_at=NOW()-INTERVAL '1 hour' WHERE approval_id=%s"
        ).format(s),(approval_id,))
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNotNone(claimed)
        self.assertEqual(claimed[0],queue_id)

    def test_worker_claims_same_tenant_owner_and_finalizes_with_lease(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Test','Approved text content',NOW()-INTERVAL '1 minute',
                    'aguardando_conexao',0)
        """).format(s),(self.tenant,self.user))
        lease=uuid.uuid4()
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertIsNotNone(claimed)
        queue_id=claimed[0]
        self.assertEqual(claimed[1],self.tenant)
        self.assertEqual(claimed[2],self.user)
        self.assertEqual(claimed[3],connection_id)
        token=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (queue_id,lease),
        )
        self.assertEqual(token[0],connection_id)
        self.assertEqual(token[5],b"ciphertext")
        finalized=self._as_worker(
            sql.SQL("SELECT {}.kappa_finalize_linkedin_publication_success(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"urn:li:share:123","https://www.linkedin.com/feed/update/urn:li:share:123"),
        )
        self.assertTrue(finalized[0])
        status=self.conn.execute(
            sql.SQL("SELECT status,linkedin_post_id FROM {}.linkedin_publish_queue WHERE id=%s").format(s),
            (queue_id,),
        ).fetchone()
        self.assertEqual(status,("publicado","urn:li:share:123"))

    def test_concurrent_workers_claim_distinct_rows_with_skip_locked(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-skip-locked','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_ids=[]
        for title in ("Concurrent worker A","Concurrent worker B"):
            queue_id=self.conn.execute(sql.SQL("""
                INSERT INTO {}.linkedin_publish_queue
                    (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
                VALUES (%s,%s,%s,'Approved text content',NOW()-INTERVAL '1 minute',
                        'agendado',0) RETURNING id
            """).format(s),(self.tenant,self.user,title)).fetchone()[0]
            queue_ids.append(queue_id)
        self.conn.commit()

        barrier=threading.Barrier(2)
        claimed_ids=[]
        failures=[]

        def claim_one():
            try:
                with psycopg.connect(DATABASE_URL) as worker_conn:
                    worker_conn.execute("SET statement_timeout='20s'")
                    worker_conn.execute("SET ROLE " + self.worker)
                    barrier.wait(timeout=10)
                    row=worker_conn.execute(
                        sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
                        (uuid.uuid4(),120),
                    ).fetchone()
                    worker_conn.commit()
                    claimed_ids.append(row[0] if row else None)
            except Exception as exc:
                failures.append(repr(exc))

        workers=[threading.Thread(target=claim_one) for _ in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=25)

        self.assertFalse(any(worker.is_alive() for worker in workers), "worker claim thread timed out")
        self.assertEqual(failures, [])
        self.assertEqual(len(claimed_ids),2)
        self.assertEqual(set(claimed_ids),set(queue_ids))
        states=self.conn.execute(sql.SQL("""
            SELECT id,status FROM {}.linkedin_publish_queue
             WHERE id=ANY(%s) ORDER BY id
        """).format(s),(queue_ids,)).fetchall()
        self.assertEqual(states,[(queue_ids[0],"processando"),(queue_ids[1],"processando")])

    def test_concurrent_revocation_waits_for_committed_dispatch_intent(self):
        """A real second connection must wait on the connection-row lock held by token read."""
        s = self.schema
        connection_id = uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-concurrent','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s), (connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Concurrent dispatch intent','Approved text content',
                    NOW()-INTERVAL '1 minute','agendado',0)
        """).format(s), (self.tenant,self.user))
        lease = uuid.uuid4()
        claimed = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertIsNotNone(claimed)
        queue_id = claimed[0]
        # Commit fixture and lease so the independent revocation connection can see them.
        self.conn.commit()

        token = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (queue_id,lease),
        )
        self.assertIsNotNone(token)
        self.assertEqual(token[5],b"ciphertext")
        intent_at = self.conn.execute(sql.SQL(
            "SELECT dispatch_intent_at FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()[0]
        self.assertIsNotNone(intent_at)

        application_name = "kappa_linkedin_revoke_" + uuid.uuid4().hex[:16]
        started = threading.Event()
        results = []
        errors = []

        def revoke_on_second_connection():
            try:
                with psycopg.connect(DATABASE_URL, application_name=application_name) as revoker:
                    revoker.execute("SET lock_timeout = '5s'")
                    revoker.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
                    started.set()
                    result = revoker.execute(
                        sql.SQL("SELECT {}.kappa_revoke_linkedin_connection_for_session(%s,%s,%s)").format(s),
                        (self.session_hash,self.tenant,connection_id),
                    ).fetchone()
                    revoker.commit()
                    results.append(result)
            except Exception as exc:  # surfaced in the main test thread
                errors.append(exc)
                started.set()

        thread = threading.Thread(target=revoke_on_second_connection,daemon=True)
        thread.start()
        self.assertTrue(started.wait(timeout=5),"revocation worker did not start")

        # Observe PostgreSQL itself reporting a lock wait; do not infer concurrency
        # from thread scheduling or rely on an arbitrary sleep.
        wait_observed = False
        deadline = time.monotonic() + 5
        with psycopg.connect(DATABASE_URL) as observer:
            while time.monotonic() < deadline:
                activity = observer.execute("""
                    SELECT wait_event_type,state
                      FROM pg_stat_activity
                     WHERE application_name=%s
                """,(application_name,)).fetchone()
                if activity and activity[0] == "Lock" and activity[1] == "active":
                    wait_observed = True
                    break
                if errors or not thread.is_alive():
                    break
                time.sleep(0.01)

        self.assertTrue(wait_observed,"revocation did not enter a PostgreSQL lock wait")
        # The token-read transaction owns the connection row lock until this commit.
        self.conn.commit()
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive(),"revocation remained blocked after dispatch-intent commit")
        self.assertEqual(errors,[])
        self.assertEqual(results,[(True,)])

        state = self.conn.execute(sql.SQL("""
            SELECT q.dispatch_intent_at,c.status,c.access_token_ciphertext
              FROM {}.linkedin_publish_queue q
              JOIN {}.external_connections c ON c.id=q.external_connection_id
             WHERE q.id=%s
        """).format(s,s),(queue_id,)).fetchone()
        self.assertIsNotNone(state[0])
        self.assertEqual(state[1],"revoked")
        self.assertIsNone(state[2])

    def test_revocation_after_dispatch_intent_is_serialized_and_auditable(self):
        s = self.schema
        connection_id = uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-intent','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s), (connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Dispatch intent','Approved text content',
                    NOW()-INTERVAL '1 minute','agendado',0)
        """).format(s), (self.tenant,self.user))
        lease = uuid.uuid4()
        claimed = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertIsNotNone(claimed)
        token = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (claimed[0],lease),
        )
        self.assertIsNotNone(token)
        self.assertEqual(token[5],b"ciphertext")
        intent_at = self.conn.execute(sql.SQL(
            "SELECT dispatch_intent_at FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(claimed[0],)).fetchone()[0]
        self.assertIsNotNone(intent_at)
        # The worker commits this capability transaction before making HTTP.
        self.conn.commit()
        revoked = self._as_executor(
            sql.SQL("SELECT {}.kappa_revoke_linkedin_connection_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,connection_id),
        )
        self.assertTrue(revoked[0])
        state = self.conn.execute(sql.SQL("""
            SELECT q.dispatch_intent_at,c.status,c.access_token_ciphertext
              FROM {}.linkedin_publish_queue q
              JOIN {}.external_connections c ON c.id=q.external_connection_id
             WHERE q.id=%s
        """).format(s,s),(claimed[0],)).fetchone()
        self.assertIsNotNone(state[0])
        self.assertEqual(state[1],"revoked")
        self.assertIsNone(state[2])
        # Revocation after the durable dispatch boundary must not permit a
        # second token read; the worker may only finish the already-authorized
        # in-flight attempt and reconcile/finalize its outcome.
        token_after_revoke=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (claimed[0],lease),
        )
        self.assertIsNone(token_after_revoke)
        late_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(late_claim)

    def test_revocation_after_claim_blocks_worker_token_read(self):
        s = self.schema
        connection_id = uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-revoke-race','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s), (connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Revoke race','Approved text content',
                    NOW()-INTERVAL '1 minute','agendado',0)
        """).format(s), (self.tenant,self.user))
        lease = uuid.uuid4()
        claimed = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertIsNotNone(claimed)

        revoked = self._as_executor(
            sql.SQL("SELECT {}.kappa_revoke_linkedin_connection_for_session(%s,%s,%s)").format(s),
            (self.session_hash,self.tenant,connection_id),
        )
        self.assertTrue(revoked[0])

        token_after_revoke = self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (claimed[0],lease),
        )
        self.assertIsNone(token_after_revoke)

    def test_uncertain_capability_refuses_pre_dispatch_lease_and_accepts_dispatch_intent(self):
        s=self.schema
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,
                 attempts,lease_token,lease_expires_at)
            VALUES (%s,%s,'Pre-dispatch exception','Approved text content',
                    NOW()-INTERVAL '1 minute','processando',1,%s,NOW()+INTERVAL '2 minutes')
            RETURNING id
        """).format(s),(self.tenant,self.user,uuid.uuid4())).fetchone()[0]
        lease=self.conn.execute(sql.SQL(
            "SELECT lease_token FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()[0]

        before_intent=self._as_worker(
            sql.SQL("SELECT {}.kappa_mark_linkedin_publication_uncertain(%s,%s,%s)").format(s),
            (queue_id,lease,"linkedin_worker_unexpected_error"),
        )
        self.assertFalse(before_intent[0])
        state=self.conn.execute(sql.SQL("""
            SELECT status,reconciliation_required_at,dispatch_intent_at
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state,("processando",None,None))

        self.conn.execute(sql.SQL("""
            UPDATE {}.linkedin_publish_queue
               SET dispatch_intent_at=NOW()
             WHERE id=%s
        """).format(s),(queue_id,))
        after_intent=self._as_worker(
            sql.SQL("SELECT {}.kappa_mark_linkedin_publication_uncertain(%s,%s,%s)").format(s),
            (queue_id,lease,"linkedin_network_outcome_unknown"),
        )
        self.assertTrue(after_intent[0])
        state=self.conn.execute(sql.SQL("""
            SELECT status,reconciliation_required_at,dispatch_intent_at
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state[0],"incerto")
        self.assertIsNotNone(state[1])
        self.assertIsNotNone(state[2])

    def test_expired_pre_dispatch_lease_is_safely_requeued_without_consuming_attempt(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-pre-dispatch','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Test','Approved text content',NOW()-INTERVAL '1 minute',
                    'agendado',0) RETURNING id
        """).format(s),(self.tenant,self.user)).fetchone()[0]
        lease=uuid.uuid4()
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertEqual(claimed[0],queue_id)
        self.conn.execute(sql.SQL("""
            UPDATE {}.linkedin_publish_queue
               SET lease_expires_at=NOW()-INTERVAL '1 second'
             WHERE id=%s
        """).format(s),(queue_id,))
        recovered=self._as_worker(
            sql.SQL("SELECT {}.kappa_recover_expired_linkedin_publication_leases()").format(s),
            (),
        )
        self.assertEqual(recovered[0],1)
        state=self.conn.execute(sql.SQL("""
            SELECT status,reconciliation_required_at,attempts,dispatch_intent_at,
                   scheduled_for>NOW(),last_error_code
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state[0],"agendado")
        self.assertIsNone(state[1])
        self.assertEqual(state[2],0)
        self.assertIsNone(state[3])
        self.assertTrue(state[4])
        self.assertEqual(state[5],"worker_interrupted_before_dispatch")
        stale_finalize=self._as_worker(
            sql.SQL("SELECT {}.kappa_finalize_linkedin_publication_success(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"urn:li:share:late","https://www.linkedin.com/feed/update/urn:li:share:late"),
        )
        self.assertFalse(stale_finalize[0])
        stale_token=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (queue_id,lease),
        )
        self.assertIsNone(stale_token)
        stale_retry=self._as_worker(
            sql.SQL("SELECT {}.kappa_retry_linkedin_publication(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"late_retry",30),
        )
        self.assertFalse(stale_retry[0])
        stale_fail=self._as_worker(
            sql.SQL("SELECT {}.kappa_fail_linkedin_publication(%s,%s,%s)").format(s),
            (queue_id,lease,"late_failure"),
        )
        self.assertFalse(stale_fail[0])
        stale_uncertain=self._as_worker(
            sql.SQL("SELECT {}.kappa_mark_linkedin_publication_uncertain(%s,%s,%s)").format(s),
            (queue_id,lease,"late_uncertain"),
        )
        self.assertFalse(stale_uncertain[0])
        final_state=self.conn.execute(sql.SQL("""
            SELECT status,attempts,last_error_code
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(final_state,("agendado",0,"worker_interrupted_before_dispatch"))
        # Simulate a later worker process after the recovery delay: the safe
        # pre-dispatch item is claimable again and the refunded attempt is reused.
        self.conn.execute(sql.SQL("""
            UPDATE {}.linkedin_publish_queue SET scheduled_for=NOW()-INTERVAL '1 second'
             WHERE id=%s
        """).format(s),(queue_id,))
        restarted_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertEqual(restarted_claim[0],queue_id)
        self.assertEqual(restarted_claim[6],1)

    def test_fifth_retryable_attempt_transitions_to_terminal_failure(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-attempt-cap','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Attempt cap','Approved text content',NOW()-INTERVAL '1 minute',
                    'agendado',4) RETURNING id
        """).format(s),(self.tenant,self.user)).fetchone()[0]
        lease=uuid.uuid4()
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertEqual(claimed[0],queue_id)
        self.assertEqual(claimed[6],5)
        retried=self._as_worker(
            sql.SQL("SELECT {}.kappa_retry_linkedin_publication(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"linkedin_rate_limited",30),
        )
        self.assertTrue(retried[0])
        state=self.conn.execute(sql.SQL("""
            SELECT status,attempts,last_error_code,lease_token,lease_expires_at
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state,("falhou",5,"linkedin_rate_limited",None,None))
        stale_retry=self._as_worker(
            sql.SQL("SELECT {}.kappa_retry_linkedin_publication(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"late_retry_after_terminal",30),
        )
        self.assertFalse(stale_retry[0])
        stale_fail=self._as_worker(
            sql.SQL("SELECT {}.kappa_fail_linkedin_publication(%s,%s,%s)").format(s),
            (queue_id,lease,"late_failure_after_terminal"),
        )
        self.assertFalse(stale_fail[0])
        stale_finalize=self._as_worker(
            sql.SQL("SELECT {}.kappa_finalize_linkedin_publication_success(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"urn:li:share:late-terminal","https://www.linkedin.com/feed/update/urn:li:share:late-terminal"),
        )
        self.assertFalse(stale_finalize[0])
        terminal_state=self.conn.execute(sql.SQL("""
            SELECT status,attempts,last_error_code FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(terminal_state,("falhou",5,"linkedin_rate_limited"))
        no_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(no_claim)

    def test_expired_post_dispatch_lease_becomes_uncertain_not_retryable(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-post-dispatch','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        queue_id=self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES (%s,%s,'Test','Approved text content',NOW()-INTERVAL '1 minute',
                    'agendado',0) RETURNING id
        """).format(s),(self.tenant,self.user)).fetchone()[0]
        lease=uuid.uuid4()
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (lease,120),
        )
        self.assertEqual(claimed[0],queue_id)
        token=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (queue_id,lease),
        )
        self.assertIsNotNone(token)
        self.conn.commit()
        self.conn.execute(sql.SQL("""
            UPDATE {}.linkedin_publish_queue
               SET lease_expires_at=NOW()-INTERVAL '1 second'
             WHERE id=%s
        """).format(s),(queue_id,))
        recovered=self._as_worker(
            sql.SQL("SELECT {}.kappa_recover_expired_linkedin_publication_leases()").format(s),
            (),
        )
        self.assertEqual(recovered[0],1)
        state=self.conn.execute(sql.SQL("""
            SELECT status,reconciliation_required_at,attempts,dispatch_intent_at
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state[0],"incerto")
        self.assertIsNotNone(state[1])
        self.assertEqual(state[2],1)
        self.assertIsNotNone(state[3])
        stale_finalize=self._as_worker(
            sql.SQL("SELECT {}.kappa_finalize_linkedin_publication_success(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"urn:li:share:late","https://www.linkedin.com/feed/update/urn:li:share:late"),
        )
        self.assertFalse(stale_finalize[0])
        stale_token=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_read_linkedin_token_for_publication(%s,%s)").format(s),
            (queue_id,lease),
        )
        self.assertIsNone(stale_token)
        stale_retry=self._as_worker(
            sql.SQL("SELECT {}.kappa_retry_linkedin_publication(%s,%s,%s,%s)").format(s),
            (queue_id,lease,"late_retry_after_dispatch",30),
        )
        self.assertFalse(stale_retry[0])
        stale_fail=self._as_worker(
            sql.SQL("SELECT {}.kappa_fail_linkedin_publication(%s,%s,%s)").format(s),
            (queue_id,lease,"late_failure_after_dispatch"),
        )
        self.assertFalse(stale_fail[0])
        stale_uncertain=self._as_worker(
            sql.SQL("SELECT {}.kappa_mark_linkedin_publication_uncertain(%s,%s,%s)").format(s),
            (queue_id,lease,"late_uncertain_after_dispatch"),
        )
        self.assertFalse(stale_uncertain[0])
        final_state=self.conn.execute(sql.SQL("""
            SELECT status,attempts,reconciliation_required_at IS NOT NULL
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(final_state,("incerto",1,True))
        # A restarted worker must never reclaim a post whose dispatch outcome
        # is ambiguous; only the reconciliation workflow may resolve it.
        restarted_claim=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(restarted_claim)

    def test_recent_authentication_is_required_to_start_oauth(self):
        s=self.schema
        stale_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.auth_sessions(token_hash,user_id,authenticated_at,expires_at)
            VALUES (%s,%s,NOW()-INTERVAL '30 minutes',NOW()+INTERVAL '1 hour')
        """).format(s),(stale_hash,self.user))
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        try:
            with self.assertRaises(psycopg.Error):
                self.conn.execute(sql.SQL(
                    "SELECT {}.kappa_create_linkedin_oauth_state_for_session(%s,%s,%s,%s)"
                ).format(s),(stale_hash,self.tenant,hashlib.sha256(uuid.uuid4().bytes).hexdigest(),300))
        finally:
            # An expected SQL exception aborts the current transaction; rollback
            # also resets SET ROLE before the next test.
            self.conn.rollback()

    def test_cross_tenant_session_cannot_consume_completion_ticket(self):
        s=self.schema
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.auth_sessions(token_hash,user_id,authenticated_at,expires_at)
            VALUES (%s,%s,NOW(),NOW()+INTERVAL '1 hour')
        """).format(s),(hashlib.sha256(uuid.uuid4().bytes).hexdigest(),self.other_user))
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject','Test account',
                    ARRAY['w_member_social']::text[],%s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.client_linkedin_oauth_tickets
                (ticket_hash,user_id,tenant_id,external_connection_id,expires_at)
            VALUES (%s,%s,%s,%s,NOW()+INTERVAL '5 minutes')
        """).format(s),(self.ticket_hash,self.user,self.tenant,connection_id))
        # A different tenant selector cannot resolve the first user's session.
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        try:
            with self.assertRaises(psycopg.Error):
                self.conn.execute(sql.SQL(
                    "SELECT * FROM {}.kappa_consume_linkedin_oauth_ticket_for_session(%s,%s,%s)"
                ).format(s),(self.session_hash,self.other_tenant,self.ticket_hash)).fetchone()
        finally:
            self.conn.rollback()


    def test_worker_never_claims_legacy_or_future_scheduled_rows(self):
        s=self.schema
        connection_id=uuid.uuid4()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.external_connections
                (id,user_id,tenant_id,provider,external_account_id,account_label,
                 granted_scopes,access_token_ciphertext,token_expires_at,status,connection_purpose)
            VALUES (%s,%s,%s,'linkedin','member-subject-future','Test account',
                    ARRAY['email','openid','profile','w_member_social']::text[],
                    %s,NOW()+INTERVAL '1 hour','active',NULL)
        """).format(s),(connection_id,self.user,self.tenant,b"ciphertext"))
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,attempts)
            VALUES
                (NULL,NULL,'Legacy','Legacy queue row',NOW()-INTERVAL '1 hour','agendado',0),
                (%s,%s,'Future','Future tenant row',NOW()+INTERVAL '1 day','agendado',0)
        """).format(s),(self.tenant,self.user))
        claimed=self._as_worker(
            sql.SQL("SELECT * FROM {}.kappa_claim_linkedin_publication_for_worker(%s,%s)").format(s),
            (uuid.uuid4(),120),
        )
        self.assertIsNone(claimed)

    def test_revoked_session_cannot_start_linkedin_oauth(self):
        s=self.schema
        revoked_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        self.conn.execute(sql.SQL("""
            INSERT INTO {}.auth_sessions(token_hash,user_id,authenticated_at,expires_at,revoked_at)
            VALUES (%s,%s,NOW(),NOW()+INTERVAL '1 hour',NOW())
        """).format(s),(revoked_hash,self.user))
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        rejected=False
        try:
            self.conn.execute(sql.SQL(
                "SELECT {}.kappa_create_linkedin_oauth_state_for_session(%s,%s,%s,%s)"
            ).format(s),(revoked_hash,self.tenant,hashlib.sha256(uuid.uuid4().bytes).hexdigest(),300))
        except psycopg.Error:
            rejected=True
        finally:
            self.conn.rollback()
        self.assertTrue(rejected)



    def _create_uncertain_queue_row(self, *, tenant=None, user=None):
        s=self.schema
        return self.conn.execute(sql.SQL("""
            INSERT INTO {}.linkedin_publish_queue
                (tenant_id,requested_by_user_id,title,content,scheduled_for,status,
                 attempts,reconciliation_required_at,last_error_code,error_message)
            VALUES (%s,%s,'Uncertain post','Approved text content',
                    NOW()-INTERVAL '1 minute','incerto',1,NOW(),
                    'linkedin_network_outcome_unknown','linkedin_network_outcome_unknown')
            RETURNING id
        """).format(s),(tenant or self.tenant,user or self.user)).fetchone()[0]

    def test_uncertain_reconciliation_confirm_published_is_session_bound_and_audited(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        result=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'confirm_published',%s,%s,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,"urn:li:share:confirmed",
             "https://www.linkedin.com/feed/update/urn:li:share:confirmed",
             "Verified post visible in the member profile"),
        )
        self.assertEqual(result,(True,True,"publicado"))
        state=self.conn.execute(sql.SQL("""
            SELECT status,linkedin_post_id,linkedin_post_url,reconciliation_required_at
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state,("publicado","urn:li:share:confirmed",
            "https://www.linkedin.com/feed/update/urn:li:share:confirmed",None))
        audit=self.conn.execute(sql.SQL("""
            SELECT tenant_id,actor_user_id,decision,linkedin_post_id,evidence_note
              FROM {}.linkedin_publication_reconciliation_audit WHERE queue_id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(audit,(self.tenant,self.user,"confirm_published",
            "urn:li:share:confirmed","Verified post visible in the member profile"))

    def test_uncertain_reconciliation_rejects_url_without_post_identifier(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        with self.assertRaises(psycopg.Error):
            self._as_executor(
                sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                    %s,%s,%s,'confirm_published',%s,%s,%s)""").format(s),
                (self.session_hash,self.tenant,queue_id,"urn:li:share:missing-url-id",
                 "https://www.linkedin.com/feed/update/",
                 "URL must include the actual post path identifier"),
            )
        self.conn.rollback()
        state=self.conn.execute(sql.SQL(
            "SELECT status FROM {}.linkedin_publish_queue WHERE id=%s"
        ).format(s),(queue_id,)).fetchone()
        self.assertEqual(state[0],"incerto")

    def test_uncertain_reconciliation_rejects_dot_segments_in_post_url(self):
        s=self.schema
        for invalid_url in (
            "https://www.linkedin.com/feed/update/../other",
            "https://www.linkedin.com/posts/./other",
            "https://www.linkedin.com/feed/update/..",
        ):
            queue_id=self._create_uncertain_queue_row()
            with self.assertRaises(psycopg.Error):
                self._as_executor(
                    sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                        %s,%s,%s,'confirm_published',%s,%s,%s)""").format(s),
                    (self.session_hash,self.tenant,queue_id,"urn:li:share:dot-segment",
                     invalid_url,"Dot path segments are not valid post identifiers"),
                )
            self.conn.rollback()
            state=self.conn.execute(sql.SQL(
                "SELECT status FROM {}.linkedin_publish_queue WHERE id=%s"
            ).format(s),(queue_id,)).fetchone()
            self.assertEqual(state[0],"incerto")

    def test_uncertain_reconciliation_rejects_untrusted_post_url_authorities_and_suffixes(self):
        s=self.schema
        invalid_urls=(
            "https://linkedin.com.evil.example/feed/update/urn:li:share:x",
            "https://www.linkedin.com.evil.example/feed/update/urn:li:share:x",
            "https://www.linkedin.com:8443/feed/update/urn:li:share:x",
            "https://user@www.linkedin.com/feed/update/urn:li:share:x",
            "https://www.linkedin.com/feed/update/urn:li:share:x?redirect=https://evil.example",
            "https://www.linkedin.com/feed/update/urn:li:share:x#fragment",
            "https://www.linkedin.com/feed/update/urn:li:share:x trailing",
        )
        for invalid_url in invalid_urls:
            queue_id=self._create_uncertain_queue_row()
            with self.assertRaises(psycopg.Error):
                self._as_executor(
                    sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                        %s,%s,%s,'confirm_published',%s,%s,%s)""").format(s),
                    (self.session_hash,self.tenant,queue_id,"urn:li:share:untrusted-url",
                     invalid_url,"URL authority and path must be canonical LinkedIn post URL"),
                )
            self.conn.rollback()
            state=self.conn.execute(sql.SQL(
                "SELECT status,reconciliation_required_at FROM {}.linkedin_publish_queue WHERE id=%s"
            ).format(s),(queue_id,)).fetchone()
            self.assertEqual(state[0],"incerto")
            self.assertIsNotNone(state[1])

    def test_uncertain_reconciliation_close_never_requeues(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        result=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,
             "Checked member profile and confirmed no post exists"),
        )
        self.assertEqual(result,(True,True,"falhou"))
        state=self.conn.execute(sql.SQL("""
            SELECT status,reconciliation_required_at,scheduled_for,last_error_code
              FROM {}.linkedin_publish_queue WHERE id=%s
        """).format(s),(queue_id,)).fetchone()
        self.assertEqual(state[0],"falhou")
        self.assertIsNone(state[1])
        self.assertEqual(state[3],"reconciliation_closed_not_published")
        self.assertEqual(self.conn.execute(sql.SQL("""
            SELECT count(*) FROM {}.linkedin_publication_reconciliation_audit
             WHERE queue_id=%s
        """).format(s),(queue_id,)).fetchone()[0],1)

    def test_uncertain_reconciliation_denies_cross_tenant_and_replay(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        denied=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.other_tenant,queue_id,
             "Unauthorized tenant attempt rejected"),
        )
        self.assertEqual(denied,(False,False,None))
        accepted=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,
             "Checked member profile and confirmed no post exists"),
        )
        self.assertEqual(accepted,(True,True,"falhou"))
        replay=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,
             "Repeated resolution must not be accepted"),
        )
        self.assertEqual(replay,(True,False,None))
        self.assertEqual(self.conn.execute(sql.SQL("""
            SELECT count(*) FROM {}.linkedin_publication_reconciliation_audit WHERE queue_id=%s
        """).format(s),(queue_id,)).fetchone()[0],1)

    def test_concurrent_uncertain_resolutions_serialize_to_one_audit_event(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        self.conn.commit()
        first=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,
             "First resolution closes the ambiguous attempt"),
        )
        self.assertEqual(first,(True,True,"falhou"))

        application_name="kappa_linkedin_reconcile_"+uuid.uuid4().hex[:12]
        started=threading.Event()
        results=[]
        errors=[]

        def resolve_on_second_connection():
            try:
                with psycopg.connect(DATABASE_URL,application_name=application_name) as second:
                    second.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
                    started.set()
                    result=second.execute(sql.SQL("""
                        SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                            %s,%s,%s,'close_not_published',NULL,NULL,%s)
                    """).format(s),(
                        self.session_hash,self.tenant,queue_id,
                        "Second concurrent resolution must lose",
                    )).fetchone()
                    second.commit()
                    results.append(result)
            except Exception as exc:
                errors.append(exc)
                started.set()

        thread=threading.Thread(target=resolve_on_second_connection,daemon=True)
        thread.start()
        self.assertTrue(started.wait(timeout=5),"second resolution did not start")
        wait_observed=False
        deadline=time.monotonic()+5
        with psycopg.connect(DATABASE_URL) as observer:
            while time.monotonic()<deadline:
                activity=observer.execute("""
                    SELECT wait_event_type,state FROM pg_stat_activity
                     WHERE application_name=%s
                """,(application_name,)).fetchone()
                if activity and activity[0]=="Lock" and activity[1]=="active":
                    wait_observed=True
                    break
                if errors or not thread.is_alive():
                    break
                time.sleep(0.01)
        self.assertTrue(wait_observed,"second resolver did not wait on the queue row lock")
        self.conn.commit()
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive(),"second resolver remained blocked after first commit")
        self.assertEqual(errors,[])
        self.assertEqual(results,[(True,False,None)])
        self.assertEqual(self.conn.execute(sql.SQL("""
            SELECT count(*) FROM {}.linkedin_publication_reconciliation_audit WHERE queue_id=%s
        """).format(s),(queue_id,)).fetchone()[0],1)

    def test_uncertain_reconciliation_rejects_invalid_decision_and_audit_mutation(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        try:
            with self.assertRaises(psycopg.Error):
                self.conn.execute(sql.SQL("""
                    SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                        %s,%s,%s,NULL,NULL,NULL,%s)
                """).format(s),(self.session_hash,self.tenant,queue_id,
                    "Invalid decision must not mutate state"))
        finally:
            self.conn.rollback()
        # API executor has EXECUTE but no direct audit table privileges.
        self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        try:
            with self.assertRaises(psycopg.Error):
                self.conn.execute(sql.SQL(
                    "SELECT * FROM {}.linkedin_publication_reconciliation_audit"
                ).format(s))
        finally:
            self.conn.rollback()


    def test_reconciliation_audit_rejects_update_delete_and_truncate_even_for_owner(self):
        s=self.schema
        queue_id=self._create_uncertain_queue_row()
        result=self._as_executor(
            sql.SQL("""SELECT * FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(
                %s,%s,%s,'close_not_published',NULL,NULL,%s)""").format(s),
            (self.session_hash,self.tenant,queue_id,
             "Confirmed absence of post in the member profile"),
        )
        self.assertEqual(result,(True,True,"falhou"))
        self.conn.commit()

        audit_table=sql.SQL("{}.linkedin_publication_reconciliation_audit").format(s)
        mutation_statements=(
            sql.SQL("UPDATE {} SET evidence_note='tampered evidence' WHERE queue_id=%s").format(audit_table),
            sql.SQL("DELETE FROM {} WHERE queue_id=%s").format(audit_table),
            sql.SQL("TRUNCATE TABLE {}").format(audit_table),
        )
        for statement in mutation_statements:
            self.conn.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.owner)))
            try:
                with self.assertRaises(psycopg.Error):
                    if "%s" in statement.as_string(self.conn):
                        self.conn.execute(statement,(queue_id,))
                    else:
                        self.conn.execute(statement)
            finally:
                self.conn.rollback()

        remaining=self.conn.execute(sql.SQL(
            "SELECT count(*) FROM {} WHERE queue_id=%s"
        ).format(audit_table),(queue_id,)).fetchone()[0]
        self.assertEqual(remaining,1)


if __name__ == "__main__":
    unittest.main()
