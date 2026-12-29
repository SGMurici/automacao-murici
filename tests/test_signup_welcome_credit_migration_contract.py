"""Contract tests for the atomic, idempotent signup welcome-credit grant."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = (ROOT / "migrations" / "0076_signup_welcome_ai_credits.sql").read_text(encoding="utf-8")
IDENTITY_AUTH = (ROOT / "identity_auth_core.py").read_text(encoding="utf-8")


class SignupWelcomeCreditMigrationContractTests(unittest.TestCase):
    def test_grant_is_exactly_fifteen_and_idempotent_per_user_tenant(self):
        self.assertIn("'welcome_credit',15,'welcome_signup'", MIGRATION)
        self.assertIn("'welcome-signup:'||p_tenant_id::text||':'||p_user_id::text", MIGRATION)
        self.assertIn("ON CONFLICT (idempotency_key) DO NOTHING", MIGRATION)
        self.assertIn("'already_granted'", MIGRATION)
        self.assertIn("SET balance=b.balance+15", MIGRATION)

    def test_grant_requires_active_personal_tenant_owner_membership(self):
        self.assertIn("u.status='active'", MIGRATION)
        self.assertIn("t.tenant_type='personal'", MIGRATION)
        self.assertIn("m.role='owner'", MIGRATION)
        self.assertIn("m.status='active'", MIGRATION)
        self.assertIn("c.purpose='signup'", MIGRATION)
        self.assertIn("c.consumed_at IS NOT NULL", MIGRATION)

    def test_signup_activation_calls_grant_inside_the_signup_transaction(self):
        activation = IDENTITY_AUTH.split("def activate_verified_signup(", 1)[1]
        activation = activation.split("\ndef ", 1)[0]
        self.assertIn("kappa_grant_signup_welcome_credits", activation)
        self.assertIn("signup_challenge_id", activation)
        self.assertIn('{"granted", "already_granted"}', activation)

    def test_only_api_capability_can_execute_and_cannot_write_ledger_directly(self):
        self.assertIn("OWNER TO kappa_oauth_capability_owner", MIGRATION)
        self.assertIn("ON public.otp_challenges TO kappa_oauth_capability_owner", MIGRATION)
        self.assertIn("ON public.tenants TO kappa_oauth_capability_owner", MIGRATION)
        self.assertIn("FROM PUBLIC,kappa_linkedin_publish_worker_executor", MIGRATION)
        self.assertIn("TO kappa_api_oauth_executor", MIGRATION)
        self.assertIn("kappa_grant_signup_welcome_credits(uuid,uuid,uuid)", MIGRATION)
        self.assertNotIn("kappa_grant_signup_welcome_credits(uuid,uuid)", MIGRATION)
        self.assertIn("API executor must use the welcome-credit capability", MIGRATION)


if __name__ == "__main__":
    unittest.main()
