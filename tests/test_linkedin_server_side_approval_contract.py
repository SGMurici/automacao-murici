"""Static fail-closed contracts for server-side LinkedIn editorial approval."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APPROVAL = (ROOT / "migrations" / "0057_linkedin_server_side_editorial_approval.sql").read_text(encoding="utf-8")
WORKER = (ROOT / "migrations" / "0058_linkedin_worker_requires_server_approval.sql").read_text(encoding="utf-8")
ACCOUNT_STATE = (ROOT / "migrations" / "0059_linkedin_dispatch_requires_active_account.sql").read_text(encoding="utf-8")
API = (ROOT / "linkedin_publications_api.py").read_text(encoding="utf-8")
ACTIVATION = (ROOT / "ops" / "homologation" / "activate_linkedin_api_oauth_executor_membership.sql").read_text(encoding="utf-8")


class LinkedInServerSideApprovalContractTests(unittest.TestCase):
    def test_approval_ticket_is_bound_to_live_session_user_tenant_post_and_hash(self):
        self.assertIn("kappa_resolve_session_tenant_context", APPROVAL)
        self.assertIn("p_client_post_id", APPROVAL)
        self.assertIn("p_content_hash", APPROVAL)
        self.assertIn("v_user_id", APPROVAL)
        self.assertIn("INTERVAL '15 minutes'", APPROVAL)
        self.assertIn("pg_advisory_xact_lock", APPROVAL)

    def test_queue_insert_consumes_ticket_in_same_transaction_and_rejects_replay(self):
        create = APPROVAL.split("CREATE OR REPLACE FUNCTION public.kappa_create_linkedin_publication_for_session", 1)[1]
        self.assertIn("p_approval_id uuid", create)
        self.assertIn("FOR UPDATE", create)
        self.assertIn("v_approval.consumed_at IS NOT NULL", create)
        self.assertIn("v_approval.expires_at<=pg_catalog.clock_timestamp()", create)
        self.assertIn("approval_id", create)
        self.assertIn("SET consumed_at=pg_catalog.clock_timestamp()", create)
        self.assertIn("q.approval_id=EXCLUDED.approval_id", create)

    def test_old_unapproved_create_capability_is_revoked(self):
        self.assertIn("kappa_create_linkedin_publication_for_session(text,uuid,uuid,text,integer,text,text,timestamptz)", APPROVAL)
        self.assertIn("FROM PUBLIC,kappa_api_oauth_executor,kappa_linkedin_publish_worker_executor", APPROVAL)

    def test_worker_claim_requires_consumed_matching_nonrevoked_ticket(self):
        claim = WORKER.split("CREATE OR REPLACE FUNCTION public.kappa_claim_linkedin_publication_for_worker", 1)[1]
        self.assertIn("a.approval_id=q.approval_id", claim)
        self.assertIn("a.tenant_id=q.tenant_id", claim)
        self.assertIn("a.user_id=q.requested_by_user_id", claim)
        self.assertIn("a.client_post_id=q.client_post_id", claim)
        self.assertIn("a.content_hash=q.content_hash", claim)
        self.assertIn("a.consumed_at IS NOT NULL", claim)
        self.assertIn("a.revoked_at IS NULL", claim)
        self.assertIn("q.approval_id IS NOT NULL", claim)

    def test_worker_dispatch_is_blocked_during_account_deletion_or_inactive_membership(self):
        claim = ACCOUNT_STATE.split("CREATE OR REPLACE FUNCTION public.kappa_claim_linkedin_publication_for_worker", 1)[1]
        token_read = ACCOUNT_STATE.split("CREATE OR REPLACE FUNCTION public.kappa_read_linkedin_token_for_publication", 1)[1]
        self.assertIn("u.status='active'", claim)
        self.assertIn("u.deleted_at IS NULL", claim)
        self.assertIn("m.status='active'", claim)
        self.assertIn("u.status='active'", token_read)
        self.assertIn("FOR SHARE OF u,m", token_read)
        self.assertIn("dispatch_intent_at=pg_catalog.clock_timestamp()", token_read)
        self.assertIn("GRANT UPDATE (updated_at) ON public.app_users", ACCOUNT_STATE)
        self.assertIn("GRANT UPDATE (updated_at) ON public.tenant_memberships", ACCOUNT_STATE)

    def test_http_api_computes_hash_and_requires_server_ticket_for_enqueue(self):
        self.assertIn("/api/v1/linkedin/publications/approvals", API)
        self.assertIn("kappa_create_linkedin_publication_approval_for_session", API)
        self.assertIn('approval_id = str(uuid.UUID(str(data.get(\"approval_id\", \"\"))))', API)
        self.assertIn("kappa_create_linkedin_publication_for_session(%s,%s,%s,%s,%s,%s,%s,%s,%s)", API)

    def test_homologation_activation_requires_ticketed_capabilities_and_protects_approval_ledger(self):
        self.assertIn("kappa_create_linkedin_publication_approval_for_session(text,uuid,uuid,text)", ACTIVATION)
        self.assertIn("kappa_create_linkedin_publication_for_session(text,uuid,uuid,text,integer,text,text,timestamptz,uuid)", ACTIVATION)
        self.assertNotIn("kappa_create_linkedin_publication_for_session(text,uuid,uuid,text,integer,text,text,timestamptz)'::regprocedure", ACTIVATION)
        self.assertIn("public.linkedin_publication_approvals", ACTIVATION)
        self.assertIn("'linkedin_publish_queue','linkedin_publication_approvals','external_connections'", ACTIVATION)
        self.assertIn("direct LinkedIn approval-table privileges", ACTIVATION)

    def test_approval_retry_reuses_only_live_consumed_tickets(self):
        approval = APPROVAL.split("CREATE OR REPLACE FUNCTION public.kappa_create_linkedin_publication_approval_for_session", 1)[1]
        approval = approval.split("CREATE OR REPLACE FUNCTION public.kappa_create_linkedin_publication_for_session", 1)[0]
        self.assertGreaterEqual(approval.count("a.consumed_at IS NOT NULL"), 2)
        self.assertGreaterEqual(approval.count("a.revoked_at IS NULL"), 2)


if __name__ == "__main__":
    unittest.main()
