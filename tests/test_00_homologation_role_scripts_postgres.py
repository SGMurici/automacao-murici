"""CI-only validation for the no-secret homologation role preparation scripts."""
import os
import unittest
from pathlib import Path

import psycopg
from psycopg import sql


DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = (
    ROOT / "ops" / "homologation" / "provision_kappa_capability_roles.sql",
    ROOT / "ops" / "homologation" / "provision_runtime_login_roles.sql",
)
CAPABILITY_ROLE_NAMES = (
    "kappa_event_capability_owner",
    "kappa_event_worker_executor",
    "kappa_event_push_notifications_executor",
    "kappa_event_calendar_sync_executor",
    "kappa_event_gmail_integrations_executor",
    "kappa_event_analytics_executor",
    "kappa_event_lyla_assistant_executor",
    "kappa_otp_outbox_capability_owner",
    "kappa_otp_outbox_worker_executor",
    "kappa_oauth_capability_owner",
    "kappa_api_oauth_executor",
    "kappa_api_identity_executor",
    "kappa_identity_capability_owner",
    "kappa_linkedin_publish_worker_executor",
)
RUNTIME_ROLE_NAMES = (
    "kappa_web_runtime_login",
    "kappa_scheduler_runtime_login",
    "kappa_otp_worker_runtime_login",
    "kappa_analytics_runtime_login",
    "kappa_gmail_integrations_runtime_login",
    "kappa_linkedin_publish_worker_runtime_login",
)
ROLE_NAMES = CAPABILITY_ROLE_NAMES + RUNTIME_ROLE_NAMES


@unittest.skipUnless(DATABASE_URL, "TEST_DATABASE_URL não configurado")
class HomologationRoleScriptTests(unittest.TestCase):
    def _create_linkedin_api_capability_stubs(self):
        # Mirrors migration 0050's schema-level prerequisite for the API executor.
        self.conn.execute(
            "GRANT USAGE ON SCHEMA public TO kappa_api_oauth_executor"
        )
        self.conn.execute(
            "GRANT USAGE ON SCHEMA public TO kappa_api_identity_executor"
        )
        self.conn.execute(
            """CREATE TABLE public.global_administrators(
                   user_id uuid PRIMARY KEY,
                   status text NOT NULL,
                   revoked_at timestamptz
               )"""
        )
        self.conn.execute(
            "GRANT CREATE ON SCHEMA public TO kappa_identity_capability_owner"
        )
        self.conn.execute(
            """CREATE FUNCTION public.kappa_is_global_admin_revoked_for_account_deletion(uuid)
               RETURNS boolean LANGUAGE sql SECURITY DEFINER
               SET search_path=pg_catalog AS 'SELECT true'"""
        )
        self.conn.execute(
            "ALTER FUNCTION public.kappa_is_global_admin_revoked_for_account_deletion(uuid) "
            "OWNER TO kappa_identity_capability_owner"
        )
        self.conn.execute(
            "REVOKE CREATE ON SCHEMA public FROM kappa_identity_capability_owner"
        )
        self.conn.execute(
            "REVOKE ALL ON FUNCTION "
            "public.kappa_is_global_admin_revoked_for_account_deletion(uuid) FROM PUBLIC"
        )
        self.conn.execute(
            "GRANT EXECUTE ON FUNCTION "
            "public.kappa_is_global_admin_revoked_for_account_deletion(uuid) "
            "TO kappa_api_identity_executor"
        )
        signatures = (
            "kappa_create_linkedin_oauth_state_for_session(text,uuid,text,integer)",
            "kappa_linkedin_oauth_state_valid_for_callback(text)",
            "kappa_complete_linkedin_oauth_for_state(text,text,uuid,text,text,text[],bytea,timestamptz,integer)",
            "kappa_consume_linkedin_oauth_ticket_for_session(text,uuid,text)",
            "kappa_read_linkedin_connection_status_for_session(text,uuid)",
            "kappa_revoke_linkedin_connection_for_session(text,uuid,uuid)",
            "kappa_create_linkedin_publication_approval_for_session(text,uuid,uuid,text)",
            "kappa_create_linkedin_publication_for_session(text,uuid,uuid,text,integer,text,text,timestamptz,uuid)",
            "kappa_list_linkedin_publications_for_session(text,uuid,integer)",
        )
        for signature in signatures:
            self.conn.execute(
                f"CREATE FUNCTION public.{signature} RETURNS boolean "
                "LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog "
                "AS 'SELECT true'",
                prepare=False,
            )
            self.conn.execute(
                f"REVOKE ALL ON FUNCTION public.{signature} FROM PUBLIC",
                prepare=False,
            )
            self.conn.execute(
                f"GRANT EXECUTE ON FUNCTION public.{signature} "
                "TO kappa_api_oauth_executor",
                prepare=False,
            )

    @classmethod
    def setUpClass(cls):
        cls.conn = psycopg.connect(DATABASE_URL)
        cls.conn.execute("SET statement_timeout='20s'")
        cls.conn.execute("SET lock_timeout='5s'")
        existing = cls.conn.execute(
            "SELECT rolname FROM pg_catalog.pg_roles WHERE rolname = ANY(%s)",
            (list(ROLE_NAMES),),
        ).fetchall()
        if existing:
            cls.conn.close()
            raise RuntimeError(
                "Homologation role-script test requires a clean disposable PostgreSQL "
                f"cluster; pre-existing roles: {[row[0] for row in existing]}"
            )
        for script in SCRIPTS:
            cls.conn.execute(script.read_text(encoding="utf-8"), prepare=False)
        cls.conn.commit()

    @classmethod
    def tearDownClass(cls):
        try:
            for role_name in ROLE_NAMES:
                cls.conn.execute(
                    sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role_name))
                )
            cls.conn.commit()
        finally:
            cls.conn.close()

    def test_capability_roles_are_nologin_noinherit_and_non_admin(self):
        rows = self.conn.execute(
            "SELECT rolname,rolcanlogin,rolinherit,rolsuper,rolcreatedb,"
            "rolcreaterole,rolreplication,rolbypassrls "
            "FROM pg_catalog.pg_roles WHERE rolname = ANY(%s)",
            (list(CAPABILITY_ROLE_NAMES),),
        ).fetchall()
        self.assertEqual(len(rows), len(CAPABILITY_ROLE_NAMES))
        for row in rows:
            with self.subTest(role=row[0]):
                self.assertEqual(row[1:], (False, False, False, False, False, False, False))

    def test_runtime_logins_are_non_admin_and_have_no_password_or_membership(self):
        rows = self.conn.execute(
            "SELECT r.rolname,r.rolcanlogin,r.rolinherit,r.rolsuper,r.rolcreatedb,"
            "r.rolcreaterole,r.rolreplication,r.rolbypassrls,a.rolpassword,"
            "EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid) "
            "FROM pg_catalog.pg_roles r JOIN pg_catalog.pg_authid a ON a.oid=r.oid "
            "WHERE r.rolname = ANY(%s)",
            (list(RUNTIME_ROLE_NAMES),),
        ).fetchall()
        self.assertEqual(len(rows), len(RUNTIME_ROLE_NAMES))
        for row in rows:
            with self.subTest(role=row[0]):
                expected_inherit = row[0] != "kappa_linkedin_publish_worker_runtime_login"
                self.assertEqual(
                    row[1:8],
                    (True, expected_inherit, False, False, False, False, False),
                )
                self.assertIsNone(row[8])
                self.assertFalse(row[9])

    def test_existing_linkedin_runtime_login_with_inherit_is_rejected(self):
        self.conn.execute("SAVEPOINT unsafe_runtime_login")
        self.conn.execute(
            "ALTER ROLE kappa_linkedin_publish_worker_runtime_login INHERIT"
        )
        with self.assertRaisesRegex(
            psycopg.Error, "violates the no-secret/no-membership/no-direct-grant contract"
        ):
            self.conn.execute(
                (ROOT / "ops" / "homologation" / "provision_runtime_login_roles.sql")
                .read_text(encoding="utf-8"),
                prepare=False,
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT unsafe_runtime_login")
        self.conn.execute("RELEASE SAVEPOINT unsafe_runtime_login")

    def test_existing_runtime_login_with_direct_table_grant_is_rejected(self):
        self.conn.execute("SAVEPOINT direct_privilege_runtime_login")
        self.conn.execute(
            "CREATE TEMP TABLE runtime_login_guard_probe(id integer)"
        )
        self.conn.execute(
            "GRANT SELECT ON TABLE pg_temp.runtime_login_guard_probe "
            "TO kappa_linkedin_publish_worker_runtime_login"
        )
        with self.assertRaisesRegex(
            psycopg.Error, "violates the no-secret/no-membership/no-direct-grant contract"
        ):
            self.conn.execute(
                (ROOT / "ops" / "homologation" / "provision_runtime_login_roles.sql")
                .read_text(encoding="utf-8"),
                prepare=False,
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT direct_privilege_runtime_login")
        self.conn.execute("RELEASE SAVEPOINT direct_privilege_runtime_login")

    def test_linkedin_api_oauth_membership_activation_is_explicit_and_least_privilege(self):
        activation_path = (
            ROOT / "ops" / "homologation"
            / "activate_linkedin_api_oauth_executor_membership.sql"
        )
        activation = activation_path.read_text(encoding="utf-8")
        self.assertIn("GRANT kappa_api_oauth_executor TO kappa_web_runtime_login", activation)
        self.assertIn("GRANT kappa_api_identity_executor TO kappa_web_runtime_login", activation)
        self.assertIn("WITH INHERIT TRUE, SET TRUE, ADMIN FALSE", activation)
        self.assertNotIn("PASSWORD =", activation.upper())
        self.assertNotIn("GRANT EXECUTE", activation.upper())
        self.assertNotIn("GRANT SELECT", activation.upper())

        self.conn.execute("SAVEPOINT linkedin_api_executor_activation")
        try:
            self._create_linkedin_api_capability_stubs()
            self.conn.execute(activation, prepare=False)
            membership = self.conn.execute(
                """
                SELECT granted_role.rolname,m.inherit_option,m.set_option,m.admin_option
                  FROM pg_catalog.pg_auth_members m
                  JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member
                  JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=m.roleid
                 WHERE member_role.rolname='kappa_web_runtime_login'
                   AND granted_role.rolname IN (
                       'kappa_api_oauth_executor',
                       'kappa_api_identity_executor'
                   )
                 ORDER BY granted_role.rolname
                """
            ).fetchall()
            self.assertEqual(
                membership,
                [("kappa_api_identity_executor", True, True, False),
                 ("kappa_api_oauth_executor", True, True, False)],
            )
        finally:
            self.conn.execute("ROLLBACK TO SAVEPOINT linkedin_api_executor_activation")
            self.conn.execute("RELEASE SAVEPOINT linkedin_api_executor_activation")

    def test_linkedin_api_oauth_membership_activation_is_idempotent(self):
        activation = (
            ROOT / "ops" / "homologation"
            / "activate_linkedin_api_oauth_executor_membership.sql"
        ).read_text(encoding="utf-8")
        self.conn.execute("SAVEPOINT linkedin_api_executor_idempotency")
        try:
            self._create_linkedin_api_capability_stubs()
            self.conn.execute(activation, prepare=False)
            self.conn.execute(activation, prepare=False)
            membership = self.conn.execute(
                """
                SELECT granted_role.rolname,m.inherit_option,m.set_option,m.admin_option
                  FROM pg_catalog.pg_auth_members m
                  JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member
                  JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=m.roleid
                 WHERE member_role.rolname='kappa_web_runtime_login'
                   AND granted_role.rolname IN (
                       'kappa_api_oauth_executor',
                       'kappa_api_identity_executor'
                   )
                 ORDER BY granted_role.rolname
                """
            ).fetchall()
            self.assertEqual(
                membership,
                [("kappa_api_identity_executor", True, True, False),
                 ("kappa_api_oauth_executor", True, True, False)],
            )
        finally:
            self.conn.execute("ROLLBACK TO SAVEPOINT linkedin_api_executor_idempotency")
            self.conn.execute("RELEASE SAVEPOINT linkedin_api_executor_idempotency")

    def test_linkedin_api_oauth_activation_rejects_preexisting_unsafe_membership(self):
        activation = (
            ROOT / "ops" / "homologation"
            / "activate_linkedin_api_oauth_executor_membership.sql"
        ).read_text(encoding="utf-8")
        self.conn.execute("SAVEPOINT linkedin_api_executor_unsafe_membership")
        try:
            self._create_linkedin_api_capability_stubs()
            self.conn.execute(
                "GRANT kappa_api_oauth_executor TO kappa_web_runtime_login "
                "WITH INHERIT FALSE, SET TRUE, ADMIN FALSE"
            )
            with self.assertRaisesRegex(
                psycopg.Error, "Existing OAuth executor membership has unsafe options"
            ):
                self.conn.execute(activation, prepare=False)
        finally:
            self.conn.execute("ROLLBACK TO SAVEPOINT linkedin_api_executor_unsafe_membership")
            self.conn.execute("RELEASE SAVEPOINT linkedin_api_executor_unsafe_membership")

    def test_linkedin_api_oauth_activation_rejects_unexpected_runtime_membership(self):
        activation = (
            ROOT / "ops" / "homologation"
            / "activate_linkedin_api_oauth_executor_membership.sql"
        ).read_text(encoding="utf-8")
        self.conn.execute("SAVEPOINT linkedin_api_executor_extra_membership")
        try:
            self._create_linkedin_api_capability_stubs()
            self.conn.execute(
                "GRANT kappa_event_worker_executor TO kappa_web_runtime_login "
                "WITH INHERIT TRUE, SET TRUE, ADMIN FALSE"
            )
            with self.assertRaisesRegex(
                psycopg.Error, "unexpected role membership"
            ):
                self.conn.execute(activation, prepare=False)
        finally:
            self.conn.execute("ROLLBACK TO SAVEPOINT linkedin_api_executor_extra_membership")
            self.conn.execute("RELEASE SAVEPOINT linkedin_api_executor_extra_membership")

    def test_linkedin_api_oauth_activation_rejects_direct_queue_table_grant(self):
        activation = (
            ROOT / "ops" / "homologation"
            / "activate_linkedin_api_oauth_executor_membership.sql"
        ).read_text(encoding="utf-8")
        self.conn.execute("SAVEPOINT linkedin_api_executor_direct_table_grant")
        try:
            self._create_linkedin_api_capability_stubs()
            self.conn.execute(
                "CREATE TABLE public.linkedin_publish_queue(id bigint)"
            )
            self.conn.execute(
                "GRANT SELECT ON public.linkedin_publish_queue "
                "TO kappa_web_runtime_login"
            )
            with self.assertRaisesRegex(
                psycopg.Error, "Web runtime has direct table/column/sequence ACL entries"
            ):
                self.conn.execute(activation, prepare=False)
        finally:
            self.conn.execute("ROLLBACK TO SAVEPOINT linkedin_api_executor_direct_table_grant")
            self.conn.execute("RELEASE SAVEPOINT linkedin_api_executor_direct_table_grant")

    def test_linkedin_api_oauth_activation_rejects_direct_function_grant(self):
        activation = (
            ROOT / "ops" / "homologation"
            / "activate_linkedin_api_oauth_executor_membership.sql"
        ).read_text(encoding="utf-8")
        self.conn.execute("SAVEPOINT linkedin_api_executor_direct_function_grant")
        try:
            self._create_linkedin_api_capability_stubs()
            self.conn.execute(
                "GRANT EXECUTE ON FUNCTION "
                "public.kappa_create_linkedin_oauth_state_for_session(text,uuid,text,integer) "
                "TO kappa_web_runtime_login"
            )
            with self.assertRaisesRegex(
                psycopg.Error, "PUBLIC or direct EXECUTE grant instead of inherited capability"
            ):
                self.conn.execute(activation, prepare=False)
        finally:
            self.conn.execute("ROLLBACK TO SAVEPOINT linkedin_api_executor_direct_function_grant")
            self.conn.execute("RELEASE SAVEPOINT linkedin_api_executor_direct_function_grant")

    def test_linkedin_api_oauth_activation_rejects_public_execute_grant(self):
        activation = (
            ROOT / "ops" / "homologation"
            / "activate_linkedin_api_oauth_executor_membership.sql"
        ).read_text(encoding="utf-8")
        self.conn.execute("SAVEPOINT linkedin_api_executor_public_function_grant")
        try:
            self._create_linkedin_api_capability_stubs()
            self.conn.execute(
                "GRANT EXECUTE ON FUNCTION "
                "public.kappa_create_linkedin_oauth_state_for_session(text,uuid,text,integer) "
                "TO PUBLIC"
            )
            with self.assertRaisesRegex(
                psycopg.Error, "PUBLIC or direct EXECUTE grant"
            ):
                self.conn.execute(activation, prepare=False)
        finally:
            self.conn.execute("ROLLBACK TO SAVEPOINT linkedin_api_executor_public_function_grant")
            self.conn.execute("RELEASE SAVEPOINT linkedin_api_executor_public_function_grant")

    def test_linkedin_api_oauth_activation_rejects_public_schema_create(self):
        activation = (
            ROOT / "ops" / "homologation"
            / "activate_linkedin_api_oauth_executor_membership.sql"
        ).read_text(encoding="utf-8")
        self.conn.execute("SAVEPOINT linkedin_api_executor_schema_create")
        try:
            self._create_linkedin_api_capability_stubs()
            self.conn.execute(
                "GRANT CREATE ON SCHEMA public TO kappa_web_runtime_login"
            )
            with self.assertRaisesRegex(
                psycopg.Error, "schema privileges violate the usage-only contract"
            ):
                self.conn.execute(activation, prepare=False)
        finally:
            self.conn.execute("ROLLBACK TO SAVEPOINT linkedin_api_executor_schema_create")
            self.conn.execute("RELEASE SAVEPOINT linkedin_api_executor_schema_create")

    def test_linkedin_api_oauth_activation_rejects_direct_approval_table_grant(self):
        activation = (
            ROOT / "ops" / "homologation"
            / "activate_linkedin_api_oauth_executor_membership.sql"
        ).read_text(encoding="utf-8")
        self.conn.execute("SAVEPOINT linkedin_api_executor_approval_table_grant")
        try:
            self._create_linkedin_api_capability_stubs()
            self.conn.execute(
                "CREATE TABLE public.linkedin_publication_approvals(approval_id uuid)"
            )
            self.conn.execute(
                "GRANT SELECT ON public.linkedin_publication_approvals "
                "TO kappa_web_runtime_login"
            )
            with self.assertRaisesRegex(
                psycopg.Error, "Web runtime has direct table/column/sequence ACL entries"
            ):
                self.conn.execute(activation, prepare=False)
        finally:
            self.conn.execute("ROLLBACK TO SAVEPOINT linkedin_api_executor_approval_table_grant")
            self.conn.execute("RELEASE SAVEPOINT linkedin_api_executor_approval_table_grant")

    def test_linkedin_api_oauth_activation_rejects_direct_approval_column_grant(self):
        activation = (
            ROOT / "ops" / "homologation"
            / "activate_linkedin_api_oauth_executor_membership.sql"
        ).read_text(encoding="utf-8")
        self.conn.execute("SAVEPOINT linkedin_api_executor_approval_column_grant")
        try:
            self._create_linkedin_api_capability_stubs()
            self.conn.execute(
                "CREATE TABLE public.linkedin_publication_approvals(approval_id uuid, content_hash char(64))"
            )
            self.conn.execute(
                "GRANT SELECT (approval_id) ON public.linkedin_publication_approvals "
                "TO kappa_web_runtime_login"
            )
            with self.assertRaisesRegex(
                psycopg.Error, "Web runtime has direct table/column/sequence ACL entries"
            ):
                self.conn.execute(activation, prepare=False)
        finally:
            self.conn.execute("ROLLBACK TO SAVEPOINT linkedin_api_executor_approval_column_grant")
            self.conn.execute("RELEASE SAVEPOINT linkedin_api_executor_approval_column_grant")

    def test_linkedin_api_oauth_activation_rejects_direct_token_table_grant(self):
        activation = (
            ROOT / "ops" / "homologation"
            / "activate_linkedin_api_oauth_executor_membership.sql"
        ).read_text(encoding="utf-8")
        self.conn.execute("SAVEPOINT linkedin_api_executor_token_table_grant")
        try:
            self._create_linkedin_api_capability_stubs()
            self.conn.execute(
                "CREATE TABLE public.external_connections(id bigint)"
            )
            self.conn.execute(
                "GRANT SELECT ON public.external_connections "
                "TO kappa_web_runtime_login"
            )
            with self.assertRaisesRegex(
                psycopg.Error, "Web runtime has direct table/column/sequence ACL entries"
            ):
                self.conn.execute(activation, prepare=False)
        finally:
            self.conn.execute("ROLLBACK TO SAVEPOINT linkedin_api_executor_token_table_grant")
            self.conn.execute("RELEASE SAVEPOINT linkedin_api_executor_token_table_grant")

    def test_linkedin_api_oauth_activation_rejects_direct_token_column_grant(self):
        activation = (
            ROOT / "ops" / "homologation"
            / "activate_linkedin_api_oauth_executor_membership.sql"
        ).read_text(encoding="utf-8")
        self.conn.execute("SAVEPOINT linkedin_api_executor_token_column_grant")
        try:
            self._create_linkedin_api_capability_stubs()
            self.conn.execute(
                "CREATE TABLE public.external_connections(id bigint, access_token_ciphertext bytea)"
            )
            self.conn.execute(
                "GRANT SELECT (access_token_ciphertext) "
                "ON public.external_connections TO kappa_web_runtime_login"
            )
            with self.assertRaisesRegex(
                psycopg.Error, "Web runtime has direct table/column/sequence ACL entries"
            ):
                self.conn.execute(activation, prepare=False)
        finally:
            self.conn.execute("ROLLBACK TO SAVEPOINT linkedin_api_executor_token_column_grant")
            self.conn.execute("RELEASE SAVEPOINT linkedin_api_executor_token_column_grant")

    def test_linkedin_api_oauth_activation_rejects_direct_queue_column_grant(self):
        activation = (
            ROOT / "ops" / "homologation"
            / "activate_linkedin_api_oauth_executor_membership.sql"
        ).read_text(encoding="utf-8")
        self.conn.execute("SAVEPOINT linkedin_api_executor_queue_column_grant")
        try:
            self._create_linkedin_api_capability_stubs()
            self.conn.execute(
                "CREATE TABLE public.linkedin_publish_queue(id bigint, content text)"
            )
            self.conn.execute(
                "GRANT SELECT (content) "
                "ON public.linkedin_publish_queue TO kappa_web_runtime_login"
            )
            with self.assertRaisesRegex(
                psycopg.Error, "Web runtime has direct table/column/sequence ACL entries"
            ):
                self.conn.execute(activation, prepare=False)
        finally:
            self.conn.execute("ROLLBACK TO SAVEPOINT linkedin_api_executor_queue_column_grant")
            self.conn.execute("RELEASE SAVEPOINT linkedin_api_executor_queue_column_grant")

    def test_linkedin_api_oauth_activation_rejects_direct_queue_sequence_grant(self):
        activation = (
            ROOT / "ops" / "homologation"
            / "activate_linkedin_api_oauth_executor_membership.sql"
        ).read_text(encoding="utf-8")
        self.conn.execute("SAVEPOINT linkedin_api_executor_sequence_grant")
        try:
            self._create_linkedin_api_capability_stubs()
            self.conn.execute(
                "CREATE SEQUENCE public.linkedin_publish_queue_id_seq"
            )
            self.conn.execute(
                "GRANT USAGE ON SEQUENCE public.linkedin_publish_queue_id_seq "
                "TO kappa_web_runtime_login"
            )
            with self.assertRaisesRegex(
                psycopg.Error, "Web runtime has direct table/column/sequence ACL entries"
            ):
                self.conn.execute(activation, prepare=False)
        finally:
            self.conn.execute("ROLLBACK TO SAVEPOINT linkedin_api_executor_sequence_grant")
            self.conn.execute("RELEASE SAVEPOINT linkedin_api_executor_sequence_grant")

    def test_linkedin_api_oauth_activation_rejects_other_executor_member(self):
        activation = (
            ROOT / "ops" / "homologation"
            / "activate_linkedin_api_oauth_executor_membership.sql"
        ).read_text(encoding="utf-8")
        self.conn.execute("SAVEPOINT linkedin_api_executor_other_member")
        try:
            self._create_linkedin_api_capability_stubs()
            self.conn.execute(
                "GRANT kappa_api_oauth_executor TO kappa_event_worker_executor "
                "WITH INHERIT TRUE, SET TRUE, ADMIN FALSE"
            )
            with self.assertRaisesRegex(
                psycopg.Error, "unexpected role membership"
            ):
                self.conn.execute(activation, prepare=False)
        finally:
            self.conn.execute("ROLLBACK TO SAVEPOINT linkedin_api_executor_other_member")
            self.conn.execute("RELEASE SAVEPOINT linkedin_api_executor_other_member")

    def test_runtime_login_with_own_default_acl_is_rejected(self):
        self.conn.execute("SAVEPOINT own_default_acl_runtime_login")
        self.conn.execute(
            "ALTER DEFAULT PRIVILEGES FOR ROLE "
            "kappa_linkedin_publish_worker_runtime_login "
            "GRANT SELECT ON TABLES TO PUBLIC"
        )
        with self.assertRaisesRegex(
            psycopg.Error, "violates the no-secret/no-membership/no-direct-grant contract"
        ):
            self.conn.execute(
                (ROOT / "ops" / "homologation" / "provision_runtime_login_roles.sql")
                .read_text(encoding="utf-8"),
                prepare=False,
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT own_default_acl_runtime_login")
        self.conn.execute("RELEASE SAVEPOINT own_default_acl_runtime_login")

    def test_runtime_login_as_default_acl_grantee_is_rejected(self):
        self.conn.execute("SAVEPOINT default_acl_grantee_runtime_login")
        self.conn.execute(
            "ALTER DEFAULT PRIVILEGES FOR ROLE CURRENT_USER "
            "GRANT SELECT ON TABLES TO kappa_linkedin_publish_worker_runtime_login"
        )
        with self.assertRaisesRegex(
            psycopg.Error, "violates the no-secret/no-membership/no-direct-grant contract"
        ):
            self.conn.execute(
                (ROOT / "ops" / "homologation" / "provision_runtime_login_roles.sql")
                .read_text(encoding="utf-8"),
                prepare=False,
            )
        self.conn.execute("ROLLBACK TO SAVEPOINT default_acl_grantee_runtime_login")
        self.conn.execute("RELEASE SAVEPOINT default_acl_grantee_runtime_login")

    def test_linkedin_worker_membership_activation_is_explicit_and_non_inheriting(self):
        activation = (
            ROOT / "ops" / "homologation"
            / "activate_linkedin_worker_executor_membership.sql"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "GRANT kappa_linkedin_publish_worker_executor", activation
        )
        self.assertIn("WITH INHERIT FALSE, SET TRUE, ADMIN FALSE", activation)
        self.assertIn("rolcanlogin AND NOT rolinherit", activation)
        self.assertIn("NOT rolcanlogin AND NOT rolinherit", activation)
        self.assertIn("pg_catalog.pg_auth_members", activation)
        self.assertIn("executor_membership_extra", activation)
        self.assertIn("executor_granted_to_other_role", activation)
        self.assertIn("kappa_linkedin_publish_worker_runtime_login", activation)
        self.assertNotIn("PASSWORD =", activation.upper())
        self.assertNotIn("GRANT EXECUTE", activation.upper())
        self.assertNotIn("GRANT SELECT", activation.upper())

    def test_linkedin_worker_activation_rejects_unsafe_role_attributes_and_memberships(self):
        activation = (
            ROOT / "ops" / "homologation"
            / "activate_linkedin_worker_executor_membership.sql"
        ).read_text(encoding="utf-8")
        cases = (
            ("executor_inherit", "ALTER ROLE kappa_linkedin_publish_worker_executor INHERIT"),
            ("login_inherit", "ALTER ROLE kappa_linkedin_publish_worker_runtime_login INHERIT"),
            ("executor_member_extra", "GRANT kappa_event_worker_executor TO kappa_linkedin_publish_worker_executor"),
            ("executor_granted_to_other", "GRANT kappa_linkedin_publish_worker_executor TO kappa_event_worker_executor"),
            ("login_member_extra", "GRANT kappa_event_worker_executor TO kappa_linkedin_publish_worker_runtime_login"),
            ("login_granted_to_other", "GRANT kappa_linkedin_publish_worker_runtime_login TO kappa_event_worker_executor"),
            ("unsafe_expected_membership", "GRANT kappa_linkedin_publish_worker_executor TO kappa_linkedin_publish_worker_runtime_login WITH INHERIT TRUE, SET TRUE, ADMIN FALSE"),
        )
        for name, mutation in cases:
            with self.subTest(case=name):
                savepoint = "unsafe_worker_" + name
                self.conn.execute(sql.SQL("SAVEPOINT {}").format(sql.Identifier(savepoint)))
                self.conn.execute(mutation)
                with self.assertRaises(psycopg.Error):
                    self.conn.execute(activation, prepare=False)
                self.conn.execute(
                    sql.SQL("ROLLBACK TO SAVEPOINT {}").format(sql.Identifier(savepoint))
                )
                self.conn.execute(
                    sql.SQL("RELEASE SAVEPOINT {}").format(sql.Identifier(savepoint))
                )

    def test_linkedin_worker_activation_is_idempotent_for_exact_membership(self):
        activation = (
            ROOT / "ops" / "homologation"
            / "activate_linkedin_worker_executor_membership.sql"
        ).read_text(encoding="utf-8")
        self.conn.execute(activation, prepare=False)
        self.conn.execute(activation, prepare=False)
        row = self.conn.execute(
            "SELECT m.inherit_option,m.set_option,m.admin_option "
            "FROM pg_catalog.pg_auth_members m "
            "JOIN pg_catalog.pg_roles login ON login.oid=m.member "
            "JOIN pg_catalog.pg_roles executor ON executor.oid=m.roleid "
            "WHERE login.rolname='kappa_linkedin_publish_worker_runtime_login' "
            "AND executor.rolname='kappa_linkedin_publish_worker_executor'"
        ).fetchone()
        self.assertEqual(row, (False, True, False))
        self.conn.execute(
            "REVOKE kappa_linkedin_publish_worker_executor "
            "FROM kappa_linkedin_publish_worker_runtime_login"
        )

    def test_role_scripts_do_not_grant_table_privileges_or_memberships(self):
        memberships = self.conn.execute(
            "SELECT count(*) FROM pg_catalog.pg_auth_members "
            "WHERE member IN (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = ANY(%s))",
            (list(ROLE_NAMES),),
        ).fetchone()[0]
        self.assertEqual(memberships, 0)
        direct_privileges = self.conn.execute(
            """
            SELECT count(*)
              FROM information_schema.role_table_grants
             WHERE grantee = ANY(%s)
            """,
            (list(ROLE_NAMES),),
        ).fetchone()[0]
        self.assertEqual(direct_privileges, 0)


if __name__ == "__main__":
    unittest.main()
