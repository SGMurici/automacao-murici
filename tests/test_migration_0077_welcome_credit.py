"""Regression guard for migration 0077's welcome-credit SQL contract."""

from pathlib import Path
import unittest


MIGRATION = (
    Path(__file__).resolve().parents[1]
    / "migrations"
    / "0077_fix_welcome_credit_returning_alias.sql"
)


class WelcomeCreditMigration0077Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sql = MIGRATION.read_text(encoding="utf-8").lower()

    def test_initial_grant_is_fifteen_credits_and_returns_qualified_balance(self):
        self.assertIn("values (p_tenant_id,p_user_id,15)", self.sql)
        self.assertIn("returning b.balance into v_balance", self.sql)
        self.assertIn("return query select true,v_balance,'granted'", self.sql)

    def test_grant_is_idempotent_per_tenant_and_user(self):
        self.assertIn(
            "'welcome-signup:'||p_tenant_id::text||':'||p_user_id::text",
            self.sql,
        )
        self.assertIn("on conflict (idempotency_key) do nothing", self.sql)
        self.assertIn("'already_granted'", self.sql)
        self.assertIn("'idempotency_conflict'", self.sql)
        self.assertIn("credits=15", self.sql)

    def test_function_signature_and_security_boundary_are_preserved(self):
        self.assertIn(
            "kappa_grant_signup_welcome_credits(\n"
            "    p_user_id uuid,\n"
            "    p_tenant_id uuid,\n"
            "    p_signup_challenge_id uuid",
            self.sql,
        )
        self.assertIn("security definer", self.sql)
        self.assertIn("set search_path to 'pg_catalog'", self.sql)


if __name__ == "__main__":
    unittest.main()
