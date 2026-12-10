"""Static contract checks for session-bound LinkedIn queue API capabilities."""
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "migrations" / "0052_linkedin_publication_api_capabilities.sql"
API = ROOT / "linkedin_publications_api.py"


class LinkedInPublicationApiCapabilityContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sql = MIGRATION.read_text(encoding="utf-8")
        cls.api = API.read_text(encoding="utf-8")

    def test_api_capabilities_are_security_definer_with_pinned_search_path(self):
        self.assertEqual(
            self.sql.count("LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog"),
            2,
        )
        self.assertEqual(self.sql.count("OWNER TO kappa_oauth_capability_owner"), 2)

    def test_create_capability_derives_principal_from_live_session_and_tenant(self):
        create = self.sql.split(
            "CREATE OR REPLACE FUNCTION public.kappa_create_linkedin_publication_for_session", 1
        )[1].split(
            "CREATE OR REPLACE FUNCTION public.kappa_list_linkedin_publications_for_session", 1
        )[0]
        self.assertIn("kappa_resolve_session_tenant_context", create)
        self.assertIn("p_session_token_hash", create)
        self.assertIn("v_user_id", create)
        self.assertIn("requested_by_user_id", create)
        self.assertIn("p_content_hash", create)
        self.assertIn("ON CONFLICT (tenant_id,client_post_id)", create)
        self.assertIn("DO NOTHING", create)
        self.assertIn("q.content_hash=p_content_hash", create)
        self.assertIn("q.requested_by_user_id=v_user_id", create)
        self.assertNotIn("DO UPDATE", create)

    def test_list_capability_is_tenant_bound_and_returns_explicit_authorization(self):
        listing = self.sql.split(
            "CREATE OR REPLACE FUNCTION public.kappa_list_linkedin_publications_for_session", 1
        )[1]
        self.assertIn("kappa_resolve_session_tenant_context", listing)
        self.assertIn("q.tenant_id=v_tenant_id", listing)
        self.assertIn("RETURN QUERY SELECT false", listing)
        self.assertIn("p_limit NOT BETWEEN 1 AND 100", listing)

    def test_only_api_executor_can_execute_and_no_runtime_gets_direct_table_grants(self):
        self.assertIn("FROM PUBLIC,kappa_linkedin_publish_worker_executor", self.sql)
        self.assertEqual(self.sql.count("TO kappa_api_oauth_executor"), 2)
        self.assertNotIn("TO kappa_api_oauth_executor", self.sql.split("GRANT INSERT", 1)[1].split("REVOKE ALL", 1)[0])
        self.assertIn("REVOKE ALL ON TABLE public.linkedin_publish_queue", self.sql)
        self.assertIn("REVOKE ALL ON TABLE public.external_connections", self.sql)
        self.assertEqual(self.sql.count("DO $$"), 3)
        self.assertIn("has_table_privilege", self.sql)
        self.assertIn("has_column_privilege", self.sql)
        self.assertIn("FOREACH privilege_name IN ARRAY ARRAY['SELECT','INSERT','UPDATE','REFERENCES']", self.sql)
        self.assertIn("has effective column privilege", self.sql)
        self.assertIn("GRANT INSERT", self.sql)
        self.assertIn("GRANT SELECT (id,tenant_id,requested_by_user_id,client_post_id,content_hash,\n              status,scheduled_for,linkedin_post_url,updated_at)", self.sql)
        self.assertNotIn("GRANT UPDATE ON public.linkedin_publish_queue", self.sql)
        self.assertNotIn("GRANT SELECT,INSERT,UPDATE ON TABLE public.linkedin_publish_queue", self.sql)
        self.assertIn("TO kappa_oauth_capability_owner", self.sql)
        self.assertIn("GRANT USAGE,SELECT ON SEQUENCE", self.sql)

    def test_flask_adapter_uses_capabilities_not_direct_queue_table_access(self):
        self.assertIn("kappa_create_linkedin_publication_for_session", self.api)
        self.assertIn("kappa_list_linkedin_publications_for_session", self.api)
        self.assertNotIn("INSERT INTO linkedin_publish_queue", self.api)
        self.assertNotIn("FROM linkedin_publish_queue", self.api)
        self.assertNotIn("JOIN auth_sessions", self.api)


if __name__ == "__main__":
    unittest.main()
