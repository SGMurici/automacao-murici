import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class KappaSyncOperationStatusContractTests(unittest.TestCase):
    def test_status_route_requires_authenticated_tenant_and_returns_no_payload(self):
        source = (ROOT / "kappa_sync_api.py").read_text(encoding="utf-8")
        self.assertIn('@blueprint.get("/api/v1/sync/operations/<uuid:operation_id>")', source)
        self.assertIn("authenticated_tenant(conn)", source)
        self.assertIn("kappa_get_android_sync_operation_status_for_session", source)
        self.assertNotIn('"payload"', source[source.index("def get_sync_operation_status"):source.index("return blueprint")])

    def test_status_capability_is_scoped_to_tenant_and_user(self):
        sql = (ROOT / "migrations" / "0070_android_sync_operation_status.sql").read_text(encoding="utf-8")
        self.assertIn("operation_row.tenant_id=v_tenant_id", sql)
        self.assertIn("operation_row.user_id=v_user_id", sql)
        self.assertIn("domain_row.user_id=operation_row.user_id", sql)
        self.assertIn("FROM PUBLIC,kappa_linkedin_publish_worker_executor,kappa_sync_worker_executor", sql)


if __name__ == "__main__":
    unittest.main()
