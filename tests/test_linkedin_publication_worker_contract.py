"""Security-contract checks for the tenant-scoped LinkedIn publication worker."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = (ROOT / "migrations" / "0051_linkedin_tenant_publication_worker.sql").read_text(encoding="utf-8")
WORKER = (ROOT / "linkedin_publish_worker.py").read_text(encoding="utf-8")
RECOVERY_MIGRATION = (ROOT / "migrations" / "0055_linkedin_pre_dispatch_lease_recovery.sql").read_text(encoding="utf-8")
UNCERTAIN_INTENT_MIGRATION = (ROOT / "migrations" / "0056_linkedin_uncertain_requires_dispatch_intent.sql").read_text(encoding="utf-8")
PREFLIGHT_MIGRATION = (ROOT / "migrations" / "0065_linkedin_userinfo_preflight_before_dispatch_intent.sql").read_text(encoding="utf-8")


class LinkedInPublicationWorkerContractTests(unittest.TestCase):
    def test_worker_capabilities_are_security_definer_with_pinned_search_path(self):
        self.assertEqual(MIGRATION.count("LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog"), 8)
        self.assertEqual(MIGRATION.count("OWNER TO kappa_oauth_capability_owner"), 16)

    def test_claim_is_tenant_and_creator_scoped_and_uses_skip_locked(self):
        claim = MIGRATION.split("CREATE OR REPLACE FUNCTION public.kappa_claim_linkedin_publication_for_worker", 1)[1]
        claim = claim.split("CREATE OR REPLACE FUNCTION public.kappa_read_linkedin_token_for_publication", 1)[0]
        for expected in (
            "q.tenant_id IS NOT NULL",
            "q.requested_by_user_id IS NOT NULL",
            "c.user_id=q.requested_by_user_id",
            "c.tenant_id=q.tenant_id",
            "c.provider='linkedin'",
            "c.status='active'",
            "FOR UPDATE OF q SKIP LOCKED",
            "q.status IN ('aguardando_conexao','agendado')",
        ):
            self.assertIn(expected, claim)

    def test_token_read_requires_current_queue_lease_and_exact_connection_scope(self):
        read = MIGRATION.split("CREATE OR REPLACE FUNCTION public.kappa_read_linkedin_token_for_publication", 1)[1]
        read = read.split("CREATE OR REPLACE FUNCTION public.kappa_finalize_linkedin_publication_success", 1)[0]
        for expected in (
            "q.lease_token=p_lease_token",
            "q.lease_expires_at>pg_catalog.now()",
            "c.id=q.external_connection_id",
            "c.user_id=q.requested_by_user_id",
            "c.tenant_id=q.tenant_id",
            "c.provider='linkedin'",
            "c.status='active'",
            "c.granted_scopes=ARRAY['email','openid','profile','w_member_social']::text[]",
        ):
            self.assertIn(expected, read)

    def test_expired_lease_recovery_distinguishes_pre_dispatch_from_post_dispatch(self):
        self.assertIn("WHEN q.dispatch_intent_at IS NULL THEN 'agendado'", RECOVERY_MIGRATION)
        self.assertIn("ELSE 'incerto'", RECOVERY_MIGRATION)
        self.assertIn("GREATEST(q.attempts-1,0)", RECOVERY_MIGRATION)
        self.assertIn("INTERVAL '30 seconds'", RECOVERY_MIGRATION)
        self.assertIn("lease_expired_outcome_unknown", RECOVERY_MIGRATION)
        self.assertIn("test_expired_pre_dispatch_lease_is_safely_requeued_without_consuming_attempt", (ROOT / "tests" / "test_linkedin_session_bound_oauth_postgres.py").read_text(encoding="utf-8"))

    def test_pre_dispatch_generic_error_waits_for_lease_recovery(self):
        self.assertIn('"recovery_pending"', WORKER)
        self.assertIn("test_unexpected_pre_dispatch_error_is_left_for_lease_recovery", (ROOT / "tests" / "test_linkedin_publish_worker_orchestration.py").read_text(encoding="utf-8"))

    def test_uncertain_quarantine_requires_durable_dispatch_intent(self):
        self.assertIn("q.dispatch_intent_at IS NOT NULL", UNCERTAIN_INTENT_MIGRATION)
        self.assertIn("test_uncertain_capability_refuses_pre_dispatch_lease_and_accepts_dispatch_intent", (ROOT / "tests" / "test_linkedin_session_bound_oauth_postgres.py").read_text(encoding="utf-8"))

    def test_userinfo_preflight_is_separate_from_durable_dispatch_intent(self):
        read = PREFLIGHT_MIGRATION.split(
            "CREATE OR REPLACE FUNCTION public.kappa_read_linkedin_token_for_publication", 1
        )[1].split(
            "CREATE OR REPLACE FUNCTION public.kappa_mark_linkedin_publication_dispatch_intent", 1
        )[0]
        intent = PREFLIGHT_MIGRATION.split(
            "CREATE OR REPLACE FUNCTION public.kappa_mark_linkedin_publication_dispatch_intent", 1
        )[1]
        self.assertIn("q.dispatch_intent_at IS NULL", read)
        self.assertIn("ARRAY['openid','w_member_social']::text[]", read)
        self.assertNotIn("SET dispatch_intent_at", read)
        self.assertIn("FOR UPDATE OF c", read)
        self.assertIn("FOR UPDATE OF c", intent)
        self.assertIn("SET dispatch_intent_at=pg_catalog.clock_timestamp()", intent)
        self.assertIn("TO kappa_linkedin_publish_worker_executor", PREFLIGHT_MIGRATION)
        self.assertIn("FROM PUBLIC,kappa_api_oauth_executor", PREFLIGHT_MIGRATION)

        process = WORKER.split("def process_one(", 1)[1].split("def run_forever(", 1)[0]
        self.assertLess(process.index("_get_linkedin_member_subject"), process.index("capabilities.mark_dispatch_intent"))
        self.assertLess(process.index("capabilities.mark_dispatch_intent"), process.index("_provider_publish"))
        self.assertNotIn('token_data["external_account_id"]', process)

    def test_worker_never_uses_legacy_global_credential_or_retries_ambiguous_post(self):
        self.assertNotIn("PUBLISH_SECRET", WORKER)
        self.assertIn("LINKEDIN_WORKER_DATABASE_URL", WORKER)
        self.assertNotIn("os.environ[\"DATABASE_URL\"]", WORKER)
        self.assertIn("AmbiguousLinkedInOutcome", WORKER)
        self.assertIn("linkedin_network_outcome_unknown", WORKER)
        self.assertIn("linkedin_provider_5xx", WORKER)
        self.assertIn("kappa_mark_linkedin_publication_uncertain", (ROOT / "linkedin_publish_capabilities.py").read_text(encoding="utf-8"))

    def test_linkedin_provider_requests_reject_redirects(self):
        http = (ROOT / "linkedin_http.py").read_text(encoding="utf-8")
        oauth = (ROOT / "linkedin_oauth.py").read_text(encoding="utf-8")
        self.assertIn("class _RejectRedirects(HTTPRedirectHandler)", http)
        self.assertIn("return None", http)
        self.assertIn("build_opener(_RejectRedirects())", http)
        self.assertIn("open_no_redirect(req", oauth)
        self.assertIn("open_no_redirect(req", WORKER)

    def test_worker_executor_has_function_grants_but_no_direct_table_grants(self):
        self.assertIn("TO kappa_linkedin_publish_worker_executor", MIGRATION)
        self.assertIn("FROM PUBLIC,kappa_api_oauth_executor", MIGRATION)
        self.assertNotIn("ON public.linkedin_publish_queue TO kappa_linkedin_publish_worker_executor", MIGRATION)
        self.assertNotIn("ON public.external_connections TO kappa_linkedin_publish_worker_executor", MIGRATION)

    def test_worker_validates_encryption_key_and_api_version_before_claim(self):
        process = WORKER.split("def process_one(", 1)[1]
        process = process.split("def run_forever(", 1)[0]
        self.assertLess(process.index("cipher = _fernet(token_encryption_key)"), process.index("capabilities.claim_one"))
        self.assertLess(process.index("fullmatch(r\"[0-9]{4}(0[1-9]|1[0-2])\""), process.index("capabilities.claim_one"))
        self.assertIn('os.environ.get("LINKEDIN_API_VERSION")', process)
        self.assertNotIn('os.environ.get("LINKEDIN_API_VERSION", "202608")', process)
        main = WORKER.split("def main(", 1)[1]
        self.assertIn('os.environ.get("LINKEDIN_API_VERSION")', main)
        self.assertIn("linkedin_api_version=api_version", main)
        self.assertIn('parser.add_argument(', main)
        self.assertIn('"--once"', main)
        self.assertIn("run_once(", main)
        self.assertIn("run_forever(", main)


if __name__ == "__main__":
    unittest.main()
