import unittest
from unittest.mock import patch
from uuid import UUID

from app import app as flask_app


TENANT_ID = "00000000-0000-0000-0000-000000000001"
USER_ID = UUID("00000000-0000-0000-0000-000000000002")


class ConsentSyncRouteTests(unittest.TestCase):
    def test_sync_uses_kappa_app_routine_and_returns_processed_count(self):
        captured = {}

        class FakeCursor:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def execute(self, sql, params):
                captured["sql"] = sql
                captured["params"] = params
            def fetchone(self):
                return (1,)

        class FakeConnection:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def cursor(self):
                return FakeCursor()
            def commit(self):
                return None

        events = [{
            "event_id": "00000000-0000-0000-0000-000000000003",
            "document_id": "privacy-notice",
            "version": "v1",
            "decision": "acknowledged",
            "decided_at": 1798761600000,
        }]
        with patch("app.get_db_connection", return_value=FakeConnection()), \
             patch("app.identity_core.validate_session", return_value=USER_ID), \
             patch("app.authorization_core.active_tenant_role", return_value=True), \
             patch("app.authorization_core.record_audit_event"):
            response = flask_app.test_client().post(
                "/api/v1/consents/sync",
                json={"events": events},
                headers={
                    "Authorization": "Bearer unit-test-session",
                    "X-Tenant-ID": TENANT_ID,
                },
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["synced_events"], 1)
        self.assertIn("kappa_app.kappa_sync_consent_events_for_session", captured["sql"])
        self.assertEqual(captured["params"][1], UUID(TENANT_ID))
        self.assertEqual(captured["params"][2], __import__("json").dumps(events, separators=(",", ":")))

    def test_sync_rejects_empty_batch_before_database_access(self):
        with patch("app.get_db_connection") as database:
            response = flask_app.test_client().post(
                "/api/v1/consents/sync",
                json={"events": []},
                headers={
                    "Authorization": "Bearer unit-test-session",
                    "X-Tenant-ID": TENANT_ID,
                },
            )
        self.assertEqual(response.status_code, 400)
        database.assert_not_called()


if __name__ == "__main__":
    unittest.main()
