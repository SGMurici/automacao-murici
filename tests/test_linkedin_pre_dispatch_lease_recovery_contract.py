"""Static security-contract checks for intent-aware expired lease recovery."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = (ROOT / "migrations" / "0055_linkedin_pre_dispatch_lease_recovery.sql").read_text(encoding="utf-8")
POSTGRES_TESTS = (ROOT / "tests" / "test_linkedin_session_bound_oauth_postgres.py").read_text(encoding="utf-8")


class LinkedInPreDispatchLeaseRecoveryContractTests(unittest.TestCase):
    def test_pre_dispatch_expiry_is_requeued_and_claim_attempt_is_refunded(self):
        self.assertIn("WHEN q.dispatch_intent_at IS NULL THEN 'agendado'", MIGRATION)
        self.assertIn("WHEN q.dispatch_intent_at IS NULL THEN GREATEST(q.attempts-1,0)", MIGRATION)
        self.assertIn("worker_interrupted_before_dispatch", MIGRATION)
        self.assertIn("INTERVAL '30 seconds'", MIGRATION)

    def test_post_dispatch_expiry_remains_uncertain_and_is_not_retried(self):
        self.assertIn("WHEN q.dispatch_intent_at IS NULL THEN NULL", MIGRATION)
        self.assertIn("ELSE 'incerto'", MIGRATION)
        self.assertIn("lease_expired_outcome_unknown", MIGRATION)
        self.assertIn("test_expired_post_dispatch_lease_becomes_uncertain_not_retryable", POSTGRES_TESTS)

    def test_recovery_capability_is_worker_only_and_pinned(self):
        self.assertIn("SECURITY DEFINER SET search_path = pg_catalog", MIGRATION)
        self.assertIn("OWNER TO kappa_oauth_capability_owner", MIGRATION)
        self.assertIn("TO kappa_linkedin_publish_worker_executor", MIGRATION)
        self.assertIn("FROM PUBLIC,kappa_api_oauth_executor", MIGRATION)
        self.assertIn("REVOKE CREATE ON SCHEMA public FROM kappa_oauth_capability_owner", MIGRATION)


if __name__ == "__main__":
    unittest.main()
