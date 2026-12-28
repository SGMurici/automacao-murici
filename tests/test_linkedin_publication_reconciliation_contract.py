"""Static security contract for uncertain LinkedIn publication reconciliation."""
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "migrations" / "0054_linkedin_publication_uncertain_reconciliation.sql"
API = ROOT / "linkedin_publications_api.py"


class LinkedInPublicationReconciliationContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sql = MIGRATION.read_text(encoding="utf-8")
        cls.api = API.read_text(encoding="utf-8")

    def test_resolution_is_session_and_tenant_bound(self):
        self.assertIn("kappa_resolve_session_tenant_context", self.sql)
        self.assertIn("q.tenant_id=v_tenant_id", self.sql)
        self.assertIn("q.requested_by_user_id=v_user_id", self.sql)
        self.assertIn("q.status='incerto'", self.sql)
        self.assertIn("FOR UPDATE", self.sql)

    def test_resolution_has_only_two_terminal_decisions_and_never_requeues(self):
        self.assertIn("confirm_published", self.sql)
        self.assertIn("close_not_published", self.sql)
        self.assertIn("status='publicado'", self.sql)
        self.assertIn("status='falhou'", self.sql)
        self.assertNotIn("status='agendado'", self.sql)
        self.assertNotIn("status='aguardando_conexao'", self.sql)

    def test_audit_is_append_only_and_runtime_access_is_capability_only(self):
        self.assertIn("BEFORE UPDATE OR DELETE", self.sql)
        self.assertIn("BEFORE TRUNCATE", self.sql)
        self.assertIn("queue_id bigint NOT NULL UNIQUE", self.sql)
        self.assertIn("GRANT EXECUTE", self.sql)
        self.assertIn("TO kappa_api_oauth_executor", self.sql)
        self.assertIn("kappa_linkedin_publish_worker_executor", self.sql)
        self.assertIn("search_path = pg_catalog", self.sql)

    def test_sql_capability_requires_nonempty_post_path_identifier(self):
        self.assertIn(r"(feed/update/|posts/)[^/[:space:]?#]", self.sql)

    def test_http_adapter_validates_evidence_and_official_linkedin_host(self):
        self.assertIn("/reconciliation", self.api)
        self.assertIn("evidence_note", self.api)
        self.assertIn('("linkedin.com", "www.linkedin.com")', self.api)
        self.assertIn("kappa_resolve_linkedin_publication_uncertain_for_session", self.api)


if __name__ == "__main__":
    unittest.main()
