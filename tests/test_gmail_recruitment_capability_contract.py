from pathlib import Path
import unittest


class GmailRecruitmentCapabilityContractTests(unittest.TestCase):
    def test_migration_pins_security_definer_search_path_and_exact_scopes(self):
        sql = (Path(__file__).resolve().parents[1] / "migrations" /
               "0074_gmail_recruitment_compose_capability.sql").read_text(encoding="utf-8")
        self.assertIn("SECURITY DEFINER SET search_path=pg_catalog", sql)
        self.assertIn("kappa_oauth_capability_owner", sql)
        self.assertIn("kappa_api_oauth_executor", sql)
        self.assertIn("https://www.googleapis.com/auth/gmail.readonly", sql)
        self.assertIn("https://www.googleapis.com/auth/gmail.compose", sql)
        self.assertIn("gmail-recruitment-draft-v1", sql)
        self.assertNotIn("GRANT SELECT ON public.kappa_gmail_recruitment_connections TO kappa_api_oauth_executor", sql)
        self.assertNotIn("GRANT SELECT ON public.kappa_gmail_recruitment_oauth_states TO kappa_api_oauth_executor", sql)

    def test_migration_uses_named_balanced_dollar_quote_delimiters(self):
        sql = (Path(__file__).resolve().parents[1] / "migrations" /
               "0074_gmail_recruitment_compose_capability.sql").read_text(encoding="utf-8")
        for tag in ("bootstrap", "prerequisites", "consent", "record", "create_state",
                    "read_pkce", "complete", "read_token", "update_token", "ownership", "acl"):
            self.assertEqual(sql.count("$" + tag + "$"), 2, tag)

    def test_api_is_draft_only_and_never_calls_messages_send(self):
        source = (Path(__file__).resolve().parents[1] / "gmail_recruitment_api.py").read_text(encoding="utf-8")
        self.assertIn('"/drafts"', source)
        self.assertIn('"sent":False', source)
        self.assertNotIn('"/messages/send"', source)
        self.assertNotIn('"/send"', source)


if __name__ == "__main__":
    unittest.main()
