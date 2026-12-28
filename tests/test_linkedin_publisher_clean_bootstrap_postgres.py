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
import time
from pathlib import Path

import psycopg
import global_admin_core
from psycopg import sql


DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
ENABLED = os.environ.get("KAPPA_LINKEDIN_CLEAN_BOOTSTRAP") == "1"
ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "migrations" / "profiles" / "linkedin_publisher" / "manifest.json"
ROLE_NAMES = (
    "kappa_oauth_capability_owner",
    "kappa_api_oauth_executor",
    "kappa_api_identity_executor",
    "kappa_identity_capability_owner",
    "kappa_otp_outbox_capability_owner",
    "kappa_otp_outbox_worker_executor",
    "kappa_linkedin_publish_worker_executor",
)
API_RUNTIME_LOGIN = "kappa_web_runtime_login"
OTP_RUNTIME_LOGIN = "kappa_otp_worker_runtime_login"


@unittest.skipUnless(DATABASE_URL and ENABLED, "Enable the disposable LinkedIn clean-bootstrap PostgreSQL harness")
class LinkedInPublisherCleanBootstrapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        cls.schema_name = "linkedin_profile_" + uuid.uuid4().hex
        cls.admin = psycopg.connect(DATABASE_URL, autocommit=True)
        cls.created_roles = []
        for role in ROLE_NAMES:
            if _ensure_role(cls.admin, role, "NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"):
                cls.created_roles.append(role)
        for role in (API_RUNTIME_LOGIN, OTP_RUNTIME_LOGIN):
            if not cls.admin.execute(
                "SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=%s", (role,)
            ).fetchone():
                cls.created_roles.append(role)
        runtime_login_source = (
            ROOT / "ops" / "homologation" /
            "provision_linkedin_publisher_runtime_logins.sql"
        ).read_text(encoding="utf-8")
        cls.admin.execute(runtime_login_source, prepare=False)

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
                + cls.manifest["otp_capability_migrations"]
                + cls.manifest["profile_foundation_migrations"]
                + cls.manifest["linkedin_capability_migrations"]
            )
            for relative_path in ordered_paths:
                source = (ROOT / relative_path).read_text(encoding="utf-8")
                if relative_path.endswith("0062_account_deletion_global_admin_capability.sql"):
                    isolated_source = source.replace(
                        "public.", f'"{cls.schema_name}".'
                    ).replace(
                        "SCHEMA public", f'SCHEMA "{cls.schema_name}"'
                    ).replace(
                        "'public'", f"'{cls.schema_name}'"
                    )
                    cls.conn.execute(isolated_source, prepare=False)
                elif relative_path.endswith("0045_consent_events_append_only.sql"):
                    isolated_source = source.replace(
                        "public.", f'"{cls.schema_name}".'
                    ).replace(
                        "SCHEMA public", f'SCHEMA "{cls.schema_name}"'
                    ).replace(
                        "'public'", f"'{cls.schema_name}'"
                    )
                    cls.conn.execute(isolated_source, prepare=False)
                elif relative_path in cls.manifest["identity_migrations"]:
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
                    ).replace(
                        "'public'", f"'{cls.schema_name}'"
                    )
                    cls.conn.execute(isolated_source, prepare=False)

            # Simulate the out-of-band runtime membership contract in disposable CI only.
            for executor in ("kappa_api_oauth_executor", "kappa_api_identity_executor"):
                cls.admin.execute(
                    sql.SQL(
                        "GRANT {} TO {} WITH INHERIT TRUE, SET TRUE, ADMIN FALSE"
                    ).format(sql.Identifier(executor), sql.Identifier(API_RUNTIME_LOGIN))
                )

            activation_source = (
                ROOT / "ops" / "homologation" /
                "activate_linkedin_api_oauth_executor_membership.sql"
            ).read_text(encoding="utf-8")
            isolated_activation = activation_source.replace(
                "public.", f'"{cls.schema_name}".'
            ).replace(
                "SCHEMA public", f'SCHEMA "{cls.schema_name}"'
            ).replace(
                "'public'", f"'{cls.schema_name}'"
            )
            cls.conn.execute(isolated_activation, prepare=False)

            cls.admin.execute(
                sql.SQL(
                    "GRANT kappa_otp_outbox_worker_executor TO {} "
                    "WITH INHERIT TRUE, SET FALSE, ADMIN FALSE"
                ).format(sql.Identifier(OTP_RUNTIME_LOGIN))
            )
            otp_activation_source = (
                ROOT / "ops" / "homologation" /
                "activate_otp_outbox_worker_executor_membership.sql"
            ).read_text(encoding="utf-8")
            isolated_otp_activation = otp_activation_source.replace(
                "public.", f'"{cls.schema_name}".'
            ).replace(
                "SCHEMA public", f'SCHEMA "{cls.schema_name}"'
            ).replace(
                "'public'", f"'{cls.schema_name}'"
            )
            cls.conn.execute(isolated_otp_activation, prepare=False)
        except Exception:
            cls.conn.close()
            cls.admin.execute(
                sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(
                    sql.Identifier(cls.schema_name)
                )
            )
            for role in reversed(cls.created_roles):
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
            cls.admin.execute(
                sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(API_RUNTIME_LOGIN))
            )
            cls.admin.execute(
                sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(OTP_RUNTIME_LOGIN))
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
            "consent_events",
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

        consent_decision_check = self.conn.execute(
            """SELECT pg_catalog.pg_get_constraintdef(oid)
                 FROM pg_catalog.pg_constraint
                WHERE conrelid=%s::regclass
                  AND conname='consent_events_decision_check'""",
            (f"{self.schema_name}.consent_events",),
        ).fetchone()[0]
        self.assertIn("acknowledged", consent_decision_check)
        self.assertTrue(
            self.conn.execute(
                """SELECT EXISTS (
                       SELECT 1 FROM pg_catalog.pg_trigger
                        WHERE tgrelid=%s::regclass
                          AND tgname='consent_events_reject_update_delete'
                          AND NOT tgisinternal
                   )""",
                (f"{self.schema_name}.consent_events",),
            ).fetchone()[0]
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
            "kappa_api_identity_executor",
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

    def test_otp_worker_has_only_function_capability_and_exact_runtime_membership(self):
        membership = self.conn.execute(
            """SELECT m.inherit_option,m.set_option,m.admin_option
                 FROM pg_catalog.pg_auth_members m
                 JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member
                 JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=m.roleid
                WHERE member_role.rolname=%s
                  AND granted_role.rolname='kappa_otp_outbox_worker_executor'""",
            (OTP_RUNTIME_LOGIN,),
        ).fetchone()
        self.assertEqual(membership, (True, False, False))

        function_names = (
            "kappa_otp_outbox_expire_due()",
            "kappa_otp_outbox_claim_one()",
            "kappa_otp_outbox_mark_dispatching(uuid,uuid,integer)",
            "kappa_otp_outbox_mark_sent(uuid,uuid,integer,text)",
            "kappa_otp_outbox_mark_failure(uuid,uuid,integer,boolean,text)",
            "kappa_otp_outbox_mark_uncertain(uuid,uuid,integer)",
        )
        for function_name in function_names:
            self.assertTrue(
                self.conn.execute(
                    "SELECT has_function_privilege(%s,%s,'EXECUTE')",
                    (OTP_RUNTIME_LOGIN, f"{self.schema_name}.{function_name}"),
                ).fetchone()[0],
                function_name,
            )

        for relation in (
            "otp_email_outbox",
            "otp_challenges",
            "linkedin_publish_queue",
            "external_connections",
        ):
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                self.assertFalse(
                    self.conn.execute(
                        "SELECT has_table_privilege(%s,%s,%s)",
                        (OTP_RUNTIME_LOGIN, f"{self.schema_name}.{relation}", privilege),
                    ).fetchone()[0],
                    f"{relation}:{privilege}",
                )

        self.assertFalse(
            self.conn.execute(
                "SELECT has_sequence_privilege(%s,%s,'USAGE')",
                (OTP_RUNTIME_LOGIN, f"{self.schema_name}.otp_email_outbox_id_seq"),
            ).fetchone()[0]
        )

    def test_api_identity_runtime_grants_are_minimal_and_global_admin_lock_is_capability_based(self):
        user_id = uuid.uuid4()
        tenant_id = uuid.uuid4()
        challenge_id = uuid.uuid4()
        deletion_id = uuid.uuid4()
        token_hash = "b" * 64
        lookup_hash = b"l" * 32
        code_hash = b"c" * 32

        self.conn.execute("SET ROLE kappa_web_runtime_login")
        self.assertTrue(
            self.conn.execute(
                "SELECT has_schema_privilege(%s,%s,'USAGE')",
                (API_RUNTIME_LOGIN, self.schema_name),
            ).fetchone()[0]
        )
        self.assertFalse(
            self.conn.execute(
                "SELECT has_schema_privilege(%s,%s,'CREATE')",
                (API_RUNTIME_LOGIN, self.schema_name),
            ).fetchone()[0]
        )
        self.assertTrue(
            self.conn.execute(
                "SELECT has_function_privilege(%s,%s,'EXECUTE')",
                (
                    API_RUNTIME_LOGIN,
                    f"{self.schema_name}.kappa_is_global_admin_revoked_for_account_deletion(uuid)",
                ),
            ).fetchone()[0]
        )

        self.conn.execute(
            "INSERT INTO app_users(id,status) VALUES (%s,'active')", (user_id,)
        )
        self.conn.execute(
            """INSERT INTO user_identities
               (id,user_id,identity_type,identity_lookup_hash,identity_value_ciphertext,is_primary)
               VALUES (%s,%s,'email',%s,%s,true)""",
            (uuid.uuid4(), user_id, lookup_hash, b"encrypted-email"),
        )
        self.conn.execute(
            "INSERT INTO tenants(id,tenant_type,display_name) VALUES (%s,'personal','Test')",
            (tenant_id,),
        )
        self.conn.execute(
            """INSERT INTO tenant_memberships(tenant_id,user_id,role,status)
               VALUES (%s,%s,'owner','active')""",
            (tenant_id, user_id),
        )
        self.conn.execute(
            """INSERT INTO auth_sessions(token_hash,user_id,authenticated_at,expires_at)
               VALUES (%s,%s,now(),now()+interval '1 hour')""",
            (token_hash, user_id),
        )
        self.conn.execute(
            """UPDATE auth_sessions SET last_seen_at=now()
               WHERE token_hash=%s""",
            (token_hash,),
        )
        self.conn.execute(
            """INSERT INTO otp_challenges
               (id,user_id,identity_type,identity_lookup_hash,purpose,code_hash,
                expires_at,max_attempts,delivery_status)
               VALUES (%s,%s,'email',%s,'login',%s,now()+interval '10 minutes',5,'pending')""",
            (challenge_id, user_id, lookup_hash, code_hash),
        )
        self.conn.execute(
            "UPDATE otp_challenges SET failed_attempts=failed_attempts+1 WHERE id=%s",
            (challenge_id,),
        )
        self.conn.execute(
            """INSERT INTO otp_request_limits
               (dimension_type,dimension_hash,purpose,window_started_at,request_count,last_requested_at)
               VALUES ('identity',%s,'login',now(),1,now())
               ON CONFLICT (dimension_type,dimension_hash,purpose)
               DO UPDATE SET request_count=otp_request_limits.request_count+1,
                             last_requested_at=now()""",
            (lookup_hash,),
        )
        self.conn.execute(
            """INSERT INTO otp_email_outbox
               (challenge_id,payload_ciphertext,status,attempts,available_at)
               VALUES (%s,'encrypted-payload','pending',0,now())""",
            (challenge_id,),
        )
        self.conn.execute(
            """INSERT INTO consent_events
               (id,user_id,tenant_id,purpose,policy_version,decision,source,metadata)
               VALUES (%s,%s,%s,'terms_of_service','v1','granted','signup','{}'::jsonb)""",
            (uuid.uuid4(), user_id, tenant_id),
        )
        self.conn.execute(
            """INSERT INTO audit_events
               (id,actor_user_id,tenant_id,action,result,metadata)
               VALUES (%s,%s,%s,'identity.signup','success','{}'::jsonb)""",
            (uuid.uuid4(), user_id, tenant_id),
        )
        self.conn.execute(
            """INSERT INTO account_deletion_requests
               (id,user_id,receipt_hash,status,requested_at,receipt_expires_at)
               VALUES (%s,%s,%s,'requested',now(),now()+interval '90 days')""",
            (deletion_id, user_id, "d" * 64),
        )
        self.conn.execute(
            """INSERT INTO account_deletion_steps(request_id,system_key)
               VALUES (%s,'primary_database')""",
            (deletion_id,),
        )

        self.assertEqual(
            self.conn.execute(
                "SELECT status FROM app_users WHERE id=%s", (user_id,)
            ).fetchone()[0],
            "active",
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM account_deletion_steps WHERE request_id=%s",
                (deletion_id,),
            ).fetchone()[0],
            1,
        )

        # Admin row is seeded as the test administrator, then inspected by the
        # web role through the SECURITY DEFINER lock/check capability.
        self.conn.execute("RESET ROLE")
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM consent_events WHERE user_id=%s", (user_id,)
            ).fetchone()[0],
            1,
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM audit_events WHERE actor_user_id=%s", (user_id,)
            ).fetchone()[0],
            1,
        )
        self.conn.execute(
            """INSERT INTO global_administrators(user_id,status,grant_reason)
               VALUES (%s,'active','clean bootstrap test')""",
            (user_id,),
        )
        self.conn.execute("SET ROLE kappa_web_runtime_login")
        self.assertTrue(global_admin_core.is_active_global_admin(self.conn, user_id))
        self.assertFalse(
            self.conn.execute(
                "SELECT kappa_is_global_admin_revoked_for_account_deletion(%s)",
                (user_id,),
            ).fetchone()[0]
        )
        self.conn.execute("SAVEPOINT denied_global_admin_update")
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            self.conn.execute(
                "UPDATE global_administrators SET status='revoked',revoked_at=now() WHERE user_id=%s",
                (user_id,),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT denied_global_admin_update")
        self.conn.execute("RELEASE SAVEPOINT denied_global_admin_update")
        self.conn.execute("RESET ROLE")
        self.conn.execute(
            """UPDATE global_administrators
               SET status='revoked',revoked_at=now() WHERE user_id=%s""",
            (user_id,),
        )
        self.conn.execute("SET ROLE kappa_web_runtime_login")
        self.assertFalse(global_admin_core.is_active_global_admin(self.conn, user_id))
        self.assertTrue(
            self.conn.execute(
                "SELECT kappa_is_global_admin_revoked_for_account_deletion(%s)",
                (user_id,),
            ).fetchone()[0]
        )

        denied_statements = (
            ("SELECT identity_value_ciphertext FROM user_identities WHERE user_id=%s", (user_id,)),
            ("SELECT payload_ciphertext FROM otp_email_outbox", ()),
            ("SELECT * FROM external_connections", ()),
            ("SELECT * FROM linkedin_publish_queue", ()),
            ("CREATE TABLE api_runtime_forbidden(id integer)", ()),
        )
        for statement, params in denied_statements:
            with self.subTest(statement=statement):
                self.conn.execute("SAVEPOINT denied_api_privilege")
                with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                    self.conn.execute(statement, params)
                self.conn.execute("ROLLBACK TO SAVEPOINT denied_api_privilege")
                self.conn.execute("RELEASE SAVEPOINT denied_api_privilege")

    def test_android_consent_sync_is_idempotent_ordered_and_server_enforced(self):
        user_id = uuid.uuid4()
        tenant_id = uuid.uuid4()
        token_hash = "c" * 64
        self.conn.execute(
            "INSERT INTO app_users(id,status) VALUES (%s,'active')", (user_id,)
        )
        self.conn.execute("INSERT INTO tenants(id) VALUES (%s)", (tenant_id,))
        self.conn.execute(
            """INSERT INTO tenant_memberships(tenant_id,user_id,role,status)
               VALUES (%s,%s,'owner','active')""",
            (tenant_id, user_id),
        )
        self.conn.execute(
            """INSERT INTO auth_sessions(token_hash,user_id,authenticated_at,expires_at)
               VALUES (%s,%s,now(),now()+interval '1 hour')""",
            (token_hash, user_id),
        )

        now_ms = int(time.time() * 1000)
        latest_grant = {
            "event_id": str(uuid.uuid4()),
            "document_id": "linkedin-publish",
            "version": "1.0",
            "decision": "granted",
            "decided_at": now_ms - 1000,
        }
        older_denial = {
            "event_id": str(uuid.uuid4()),
            "document_id": "linkedin-publish",
            "version": "1.0",
            "decision": "denied",
            "decided_at": now_ms - 2000,
        }
        privacy_acknowledgement = {
            "event_id": str(uuid.uuid4()),
            "document_id": "privacy-notice",
            "version": "1.0",
            "decision": "acknowledged",
            "decided_at": now_ms - 500,
        }
        batch = [latest_grant, older_denial, privacy_acknowledgement]

        self.conn.execute("SET ROLE kappa_web_runtime_login")
        self.assertTrue(
            self.conn.execute(
                "SELECT has_function_privilege(%s,%s,'EXECUTE')",
                (
                    API_RUNTIME_LOGIN,
                    f"{self.schema_name}.kappa_sync_consent_events_for_session(text,uuid,jsonb)",
                ),
            ).fetchone()[0]
        )
        self.assertFalse(
            self.conn.execute(
                "SELECT has_table_privilege(%s,%s,'SELECT')",
                (API_RUNTIME_LOGIN, f"{self.schema_name}.consent_events"),
            ).fetchone()[0]
        )

        processed = self.conn.execute(
            f"SELECT {self.schema_name}.kappa_sync_consent_events_for_session(%s,%s,%s::jsonb)",
            (token_hash, tenant_id, json.dumps(batch)),
        ).fetchone()[0]
        self.assertEqual(processed, 3)
        self.assertTrue(
            self.conn.execute(
                f"SELECT {self.schema_name}.kappa_linkedin_publish_consent_is_granted_for_session(%s,%s)",
                (token_hash, tenant_id),
            ).fetchone()[0]
        )

        # Retrying the same client batch must not duplicate or mutate ledger rows.
        retried = self.conn.execute(
            f"SELECT {self.schema_name}.kappa_sync_consent_events_for_session(%s,%s,%s::jsonb)",
            (token_hash, tenant_id, json.dumps(batch)),
        ).fetchone()[0]
        self.assertEqual(retried, 3)

        self.conn.execute("RESET ROLE")
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM consent_events WHERE user_id=%s AND purpose='linkedin-publish'",
                (user_id,),
            ).fetchone()[0],
            2,
        )

        newer_revocation = {
            "event_id": str(uuid.uuid4()),
            "document_id": "linkedin-publish",
            "version": "1.0",
            "decision": "denied",
            "decided_at": now_ms + 1,
        }
        self.conn.execute("SET ROLE kappa_web_runtime_login")
        self.conn.execute(
            f"SELECT {self.schema_name}.kappa_sync_consent_events_for_session(%s,%s,%s::jsonb)",
            (token_hash, tenant_id, json.dumps([newer_revocation])),
        )
        self.assertFalse(
            self.conn.execute(
                f"SELECT {self.schema_name}.kappa_linkedin_publish_consent_is_granted_for_session(%s,%s)",
                (token_hash, tenant_id),
            ).fetchone()[0]
        )
        self.conn.execute("RESET ROLE")

    def test_android_consent_sync_rejects_cross_tenant_session(self):
        user_id = uuid.uuid4()
        tenant_id = uuid.uuid4()
        other_tenant_id = uuid.uuid4()
        token_hash = "d" * 64
        self.conn.execute(
            "INSERT INTO app_users(id,status) VALUES (%s,'active')", (user_id,)
        )
        self.conn.execute("INSERT INTO tenants(id) VALUES (%s)", (tenant_id,))
        self.conn.execute("INSERT INTO tenants(id) VALUES (%s)", (other_tenant_id,))
        self.conn.execute(
            """INSERT INTO tenant_memberships(tenant_id,user_id,role,status)
               VALUES (%s,%s,'owner','active')""",
            (tenant_id, user_id),
        )
        self.conn.execute(
            """INSERT INTO auth_sessions(token_hash,user_id,authenticated_at,expires_at)
               VALUES (%s,%s,now(),now()+interval '1 hour')""",
            (token_hash, user_id),
        )
        event = {
            "event_id": str(uuid.uuid4()),
            "document_id": "linkedin-publish",
            "version": "1.0",
            "decision": "granted",
            "decided_at": int(time.time() * 1000),
        }
        self.conn.execute("SET ROLE kappa_web_runtime_login")
        self.conn.execute("SAVEPOINT denied_cross_tenant_consent_sync")
        with self.assertRaises(psycopg.errors.InvalidAuthorizationSpecification):
            self.conn.execute(
                f"SELECT {self.schema_name}.kappa_sync_consent_events_for_session(%s,%s,%s::jsonb)",
                (token_hash, other_tenant_id, json.dumps([event])),
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT denied_cross_tenant_consent_sync")
        self.conn.execute("RELEASE SAVEPOINT denied_cross_tenant_consent_sync")
        self.conn.execute("RESET ROLE")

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
