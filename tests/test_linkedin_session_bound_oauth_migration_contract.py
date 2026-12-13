"""Static security-contract checks for the forward LinkedIn OAuth migration.

The PostgreSQL execution/role test is still required before this migration can
be considered validated. These checks only prevent obvious contract drift.
"""
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "migrations" / "0050_linkedin_session_bound_oauth_capabilities.sql"
MINIMAL_SCOPE_MIGRATION = ROOT / "migrations" / "0064_linkedin_minimal_oauth_scopes.sql"


class LinkedInSessionBoundOAuthMigrationContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sql = MIGRATION.read_text(encoding="utf-8")
        cls.minimal_scope_sql = MINIMAL_SCOPE_MIGRATION.read_text(encoding="utf-8")

    def test_all_runtime_capabilities_are_security_definer_with_pinned_search_path(self):
        self.assertEqual(self.sql.count("LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog"), 6)

    def test_principal_is_derived_from_live_session_not_caller_gucs(self):
        self.assertIn("kappa_resolve_session_tenant_context", self.sql)
        self.assertIn("kappa_linkedin_oauth_state_valid_for_callback", self.sql)
        self.assertIn("p_session_token_hash", self.sql)
        self.assertNotIn("current_setting('app.user_id'", self.sql)
        self.assertNotIn("current_setting('app.tenant_id'", self.sql)
        self.assertNotIn("current_setting('app.actor_role'", self.sql)

    def test_callback_consumes_state_and_persists_connection_and_ticket_atomically(self):
        callback = self.sql.split("CREATE OR REPLACE FUNCTION public.kappa_complete_linkedin_oauth_for_state", 1)[1]
        callback = callback.split("CREATE OR REPLACE FUNCTION public.kappa_consume_linkedin_oauth_ticket_for_session", 1)[0]
        self.assertIn("UPDATE public.client_linkedin_oauth_states", callback)
        self.assertIn("INSERT INTO public.external_connections", callback)
        self.assertIn("INSERT INTO public.client_linkedin_oauth_tickets", callback)
        self.assertIn("w_member_social", callback)
        self.assertIn("access_token_ciphertext", callback)

    def test_forward_migration_reduces_to_minimal_oidc_scope_without_rewriting_history(self):
        self.assertIn("ARRAY['openid','w_member_social']::text[]", self.minimal_scope_sql)
        self.assertNotIn("ARRAY['openid','profile','email','w_member_social']", self.minimal_scope_sql)
        self.assertNotIn("ARRAY['openid','profile','w_member_social']", self.minimal_scope_sql)
        self.assertNotIn("ARRAY['email','openid','profile','w_member_social']", self.minimal_scope_sql)
        self.assertIn("kappa_complete_linkedin_oauth_for_state", self.minimal_scope_sql)
        self.assertIn("kappa_read_linkedin_token_for_publication", self.minimal_scope_sql)
        self.assertIn("p_external_account_id !~ '^[0-9a-f]{64}        callback = self.minimal_scope_sql.split(
            "CREATE OR REPLACE FUNCTION public.kappa_complete_linkedin_oauth_for_state", 1
        )[1].split(
            "CREATE OR REPLACE FUNCTION public.kappa_read_linkedin_token_for_publication", 1
        )[0]
        token_read = self.minimal_scope_sql.split(
            "CREATE OR REPLACE FUNCTION public.kappa_read_linkedin_token_for_publication", 1
        )[1].split("DO $kappa$", 1)[0]
        self.assertNotIn("profile", callback + token_read)
        self.assertNotIn("email", callback + token_read)
        self.assertIn("OWNER TO kappa_oauth_capability_owner", self.sql)
        # Historical migration 0050 remains unchanged for auditability.
        self.assertIn("ARRAY['openid','profile','email','w_member_social']::text[]", self.sql)

    def test_ticket_is_bound_to_session_owner_tenant_and_active_linkedin_connection(self):
        consumer = self.sql.split("CREATE OR REPLACE FUNCTION public.kappa_consume_linkedin_oauth_ticket_for_session", 1)[1]
        consumer = consumer.split("CREATE OR REPLACE FUNCTION public.kappa_read_linkedin_connection_status_for_session", 1)[0]
        for expected in (
            "t.user_id=v_user_id",
            "t.tenant_id=v_tenant_id",
            "t.external_provider='linkedin'",
            "c.provider='linkedin'",
            "c.status='active'",
            "t.consumed_at IS NULL",
            "t.expires_at>pg_catalog.now()",
        ):
            self.assertIn(expected, consumer)

    def test_status_does_not_return_token_material_and_revocation_clears_it(self):
        status = self.sql.split("CREATE OR REPLACE FUNCTION public.kappa_read_linkedin_connection_status_for_session", 1)[1]
        status = status.split("CREATE OR REPLACE FUNCTION public.kappa_revoke_linkedin_connection_for_session", 1)[0]
        self.assertNotIn("access_token_ciphertext", status)
        revoke = self.sql.split("CREATE OR REPLACE FUNCTION public.kappa_revoke_linkedin_connection_for_session", 1)[1]
        self.assertIn("access_token_ciphertext=NULL", revoke)
        self.assertIn("status='revoked'", revoke)

    def test_legacy_linkedin_capabilities_are_revoked_when_present(self):
        for legacy in (
            "kappa_create_linkedin_oauth_state",
            "kappa_consume_linkedin_oauth_state",
            "kappa_consume_linkedin_oauth_ticket",
            "kappa_upsert_linkedin_connection",
            "kappa_revoke_linkedin_connection",
        ):
            self.assertIn(legacy, self.sql)
        self.assertIn("FROM PUBLIC,kappa_api_oauth_executor", self.sql)

    def test_capabilities_are_not_public_and_are_granted_only_to_oauth_executor(self):
        self.assertGreaterEqual(self.sql.count("FROM PUBLIC"), 5)
        self.assertGreaterEqual(self.sql.count("TO kappa_api_oauth_executor"), 5)
        self.assertIn("ALTER FUNCTION public.kappa_complete_linkedin_oauth_for_state", self.sql)
        self.assertIn("OWNER TO kappa_oauth_capability_owner", self.sql)


if __name__ == "__main__":
    unittest.main()
", self.minimal_scope_sql)
        self.assertIn("p_account_label IS DISTINCT FROM 'LinkedIn member'", self.minimal_scope_sql)
        callback = self.minimal_scope_sql.split(
            "CREATE OR REPLACE FUNCTION public.kappa_complete_linkedin_oauth_for_state", 1
        )[1].split(
            "CREATE OR REPLACE FUNCTION public.kappa_read_linkedin_token_for_publication", 1
        )[0]
        token_read = self.minimal_scope_sql.split(
            "CREATE OR REPLACE FUNCTION public.kappa_read_linkedin_token_for_publication", 1
        )[1].split("DO $kappa$", 1)[0]
        self.assertNotIn("profile", callback + token_read)
        self.assertNotIn("email", callback + token_read)
        self.assertIn("OWNER TO kappa_oauth_capability_owner", self.sql)
        # Historical migration 0050 remains unchanged for auditability.
        self.assertIn("ARRAY['openid','profile','email','w_member_social']::text[]", self.sql)

    def test_ticket_is_bound_to_session_owner_tenant_and_active_linkedin_connection(self):
        consumer = self.sql.split("CREATE OR REPLACE FUNCTION public.kappa_consume_linkedin_oauth_ticket_for_session", 1)[1]
        consumer = consumer.split("CREATE OR REPLACE FUNCTION public.kappa_read_linkedin_connection_status_for_session", 1)[0]
        for expected in (
            "t.user_id=v_user_id",
            "t.tenant_id=v_tenant_id",
            "t.external_provider='linkedin'",
            "c.provider='linkedin'",
            "c.status='active'",
            "t.consumed_at IS NULL",
            "t.expires_at>pg_catalog.now()",
        ):
            self.assertIn(expected, consumer)

    def test_status_does_not_return_token_material_and_revocation_clears_it(self):
        status = self.sql.split("CREATE OR REPLACE FUNCTION public.kappa_read_linkedin_connection_status_for_session", 1)[1]
        status = status.split("CREATE OR REPLACE FUNCTION public.kappa_revoke_linkedin_connection_for_session", 1)[0]
        self.assertNotIn("access_token_ciphertext", status)
        revoke = self.sql.split("CREATE OR REPLACE FUNCTION public.kappa_revoke_linkedin_connection_for_session", 1)[1]
        self.assertIn("access_token_ciphertext=NULL", revoke)
        self.assertIn("status='revoked'", revoke)

    def test_legacy_linkedin_capabilities_are_revoked_when_present(self):
        for legacy in (
            "kappa_create_linkedin_oauth_state",
            "kappa_consume_linkedin_oauth_state",
            "kappa_consume_linkedin_oauth_ticket",
            "kappa_upsert_linkedin_connection",
            "kappa_revoke_linkedin_connection",
        ):
            self.assertIn(legacy, self.sql)
        self.assertIn("FROM PUBLIC,kappa_api_oauth_executor", self.sql)

    def test_capabilities_are_not_public_and_are_granted_only_to_oauth_executor(self):
        self.assertGreaterEqual(self.sql.count("FROM PUBLIC"), 5)
        self.assertGreaterEqual(self.sql.count("TO kappa_api_oauth_executor"), 5)
        self.assertIn("ALTER FUNCTION public.kappa_complete_linkedin_oauth_for_state", self.sql)
        self.assertIn("OWNER TO kappa_oauth_capability_owner", self.sql)


if __name__ == "__main__":
    unittest.main()
