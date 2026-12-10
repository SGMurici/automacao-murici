"""Static security-contract checks for LinkedIn dispatch-intent serialization."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKER = (ROOT / "linkedin_publish_worker.py").read_text(encoding="utf-8")
MIGRATION = (ROOT / "migrations" / "0053_linkedin_dispatch_intent_revocation_serialization.sql").read_text(encoding="utf-8")
BASE_WORKER_MIGRATION = (ROOT / "migrations" / "0051_linkedin_tenant_publication_worker.sql").read_text(encoding="utf-8")


class LinkedInDispatchIntentMigrationContractTests(unittest.TestCase):
    def test_dispatch_intent_is_durable_and_column_access_is_limited_to_capability_owner(self):
        self.assertIn("ADD COLUMN IF NOT EXISTS dispatch_intent_at timestamptz", MIGRATION)
        self.assertIn("GRANT SELECT (dispatch_intent_at)", MIGRATION)
        self.assertIn("GRANT UPDATE (dispatch_intent_at)", MIGRATION)
        self.assertIn("dispatch_intent_at=pg_catalog.clock_timestamp()", MIGRATION)
        self.assertIn("q.lease_expires_at>pg_catalog.clock_timestamp()", MIGRATION)

    def test_token_read_serializes_against_revocation_before_returning_ciphertext(self):
        read = MIGRATION.split("CREATE OR REPLACE FUNCTION public.kappa_read_linkedin_token_for_publication", 1)[1]
        read = read.split("CREATE OR REPLACE FUNCTION public.kappa_claim_linkedin_publication_for_worker", 1)[0]
        self.assertIn("FOR UPDATE OF c", read)
        self.assertIn("c.status='active'", read)
        self.assertIn("dispatch_intent_at IS NOT NULL", read)
        self.assertLess(read.index("FOR UPDATE OF c"), read.index("dispatch_intent_at=pg_catalog.clock_timestamp()"))

    def test_retry_and_new_claim_require_a_fresh_intent_but_uncertain_outcome_keeps_evidence(self):
        claim = MIGRATION.split("CREATE OR REPLACE FUNCTION public.kappa_claim_linkedin_publication_for_worker", 1)[1]
        claim = claim.split("CREATE OR REPLACE FUNCTION public.kappa_retry_linkedin_publication", 1)[0]
        retry = MIGRATION.split("CREATE OR REPLACE FUNCTION public.kappa_retry_linkedin_publication", 1)[1]
        self.assertIn("dispatch_intent_at=NULL", claim)
        self.assertIn("dispatch_intent_at=NULL", retry)
        uncertain = BASE_WORKER_MIGRATION.split("CREATE OR REPLACE FUNCTION public.kappa_mark_linkedin_publication_uncertain", 1)[1]
        uncertain = uncertain.split("CREATE OR REPLACE FUNCTION public.kappa_retry_linkedin_publication", 1)[0]
        self.assertNotIn("dispatch_intent_at=NULL", uncertain)

    def test_worker_commits_dispatch_intent_before_provider_http(self):
        read = WORKER.index("token_data = capabilities.read_token")
        commit = WORKER.index("conn.commit()", read)
        provider = WORKER.index("_provider_publish(", commit)
        self.assertLess(read, commit)
        self.assertLess(commit, provider)

    def test_capabilities_remain_security_definer_and_worker_only(self):
        self.assertIn("OWNER TO kappa_oauth_capability_owner", MIGRATION)
        self.assertIn("TO kappa_linkedin_publish_worker_executor", MIGRATION)
        self.assertIn("FROM PUBLIC,kappa_api_oauth_executor", MIGRATION)
        self.assertIn("search_path=pg_catalog", MIGRATION)


if __name__ == "__main__":
    unittest.main()
