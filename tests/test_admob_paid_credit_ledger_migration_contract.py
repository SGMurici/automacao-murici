"""Static security and idempotency contract checks for the paid AI credit ledger migration."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = (ROOT / "migrations" / "0071_admob_ssv_paid_ai_credit_ledger.sql").read_text(encoding="utf-8")
NORMALIZED_MIGRATION = " ".join(MIGRATION.split())


class AdMobPaidCreditLedgerMigrationContractTests(unittest.TestCase):
    def test_reward_credit_is_one_time_and_transaction_bound(self):
        reward = MIGRATION.split(
            "CREATE OR REPLACE FUNCTION public.kappa_apply_admob_ssv_reward", 1
        )[1].split(
            "CREATE OR REPLACE FUNCTION public.kappa_debit_paid_ai_credit_for_session", 1
        )[0]
        self.assertIn("FOR UPDATE", reward)
        self.assertIn("external_transaction_id=p_transaction_id", reward)
        self.assertIn("v_intent.ad_unit_id<>p_ad_unit_id", reward)
        self.assertIn("v_intent.reward_item<>p_reward_item", reward)
        self.assertIn("v_intent.reward_amount<>p_reward_amount", reward)
        self.assertIn("ON CONFLICT DO NOTHING", reward)
        self.assertIn("SET balance=b.balance+EXCLUDED.balance", reward)

    def test_paid_debit_is_session_bound_idempotent_and_cannot_overdraw(self):
        debit = MIGRATION.split(
            "CREATE OR REPLACE FUNCTION public.kappa_debit_paid_ai_credit_for_session", 1
        )[1].split(
            "CREATE OR REPLACE FUNCTION public.kappa_refund_paid_ai_credit_for_session", 1
        )[0]
        self.assertIn("kappa_resolve_session_tenant_context", debit)
        self.assertIn("ai-debit:", debit)
        self.assertIn("FOR UPDATE", debit)
        self.assertIn("IF v_balance<p_credits", debit)
        self.assertIn("SET balance=b.balance-p_credits", debit)

    def test_refund_is_limited_to_the_matching_debit_and_is_idempotent(self):
        refund = MIGRATION.split(
            "CREATE OR REPLACE FUNCTION public.kappa_refund_paid_ai_credit_for_session", 1
        )[1].split(
            "CREATE OR REPLACE FUNCTION public.kappa_get_paid_ai_credit_balance_for_session", 1
        )[0]
        self.assertIn("kappa_resolve_session_tenant_context", refund)
        self.assertIn("ai-debit:", refund)
        self.assertIn("ai-refund:", refund)
        self.assertIn("v_debit_type<>'ai_debit' OR v_debit_credits<>p_credits", refund)
        self.assertIn("FOR UPDATE", refund)
        self.assertIn("'already_refunded'", refund)
        self.assertIn("ON CONFLICT DO NOTHING", refund)
        self.assertIn("SET balance=b.balance+p_credits", refund)

    def test_credit_tables_and_capabilities_are_not_directly_granted_to_runtime_workers(self):
        self.assertIn("REVOKE ALL ON public.kappa_ai_credit_balances", MIGRATION)
        self.assertIn("FROM PUBLIC,kappa_api_oauth_executor,kappa_linkedin_publish_worker_executor", MIGRATION)
        self.assertIn(
            "ALTER FUNCTION public.kappa_refund_paid_ai_credit_for_session(text,uuid,uuid,integer) OWNER TO kappa_oauth_capability_owner",
            NORMALIZED_MIGRATION,
        )
        self.assertIn(
            "GRANT EXECUTE ON FUNCTION public.kappa_refund_paid_ai_credit_for_session(text,uuid,uuid,integer) TO kappa_api_oauth_executor",
            NORMALIZED_MIGRATION,
        )
        self.assertIn(
            "FROM PUBLIC,kappa_linkedin_publish_worker_executor",
            NORMALIZED_MIGRATION,
        )

    def test_all_plpgsql_function_bodies_have_balanced_dollar_quotes(self):
        self.assertEqual(
            NORMALIZED_MIGRATION.count("AS $$") + NORMALIZED_MIGRATION.count("DO $$"),
            NORMALIZED_MIGRATION.count("$$;"),
        )
        self.assertEqual(
            NORMALIZED_MIGRATION.count("CREATE OR REPLACE FUNCTION public.kappa_refund_paid_ai_credit_for_session"),
            1,
        )



if __name__ == "__main__":
    unittest.main()
