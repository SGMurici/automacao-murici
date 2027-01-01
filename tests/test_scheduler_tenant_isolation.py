"""Regression tests that the legacy dispatcher cannot consume tenant queue rows."""
import unittest
from unittest.mock import MagicMock, patch

import app as application


class SchedulerTenantIsolationTests(unittest.TestCase):
    def setUp(self):
        self.publication_flag = patch.dict("os.environ", {"LINKEDIN_AUTOMATIC_PUBLISHING_ENABLED": "true"}, clear=False)
        self.publication_flag.start()
        self.addCleanup(self.publication_flag.stop)

    def test_legacy_dispatch_selects_only_unscoped_queue_rows(self):
        lock_connection = MagicMock()
        lock_cursor = MagicMock()
        lock_cursor.__enter__.return_value = lock_cursor
        lock_cursor.__exit__.return_value = False
        lock_cursor.fetchone.return_value = (True,)
        lock_connection.cursor.return_value = lock_cursor

        queue_connection = MagicMock()
        queue_cursor = MagicMock()
        queue_cursor.__enter__.return_value = queue_cursor
        queue_cursor.__exit__.return_value = False
        queue_cursor.fetchone.return_value = None
        queue_connection.__enter__.return_value = queue_connection
        queue_connection.__exit__.return_value = False
        queue_connection.cursor.return_value = queue_cursor

        with (
            patch.object(application, "require_scheduler_schema"),
            patch.object(application, "scheduler_recover_expired_processing", return_value=0),
            patch.object(
                application,
                "get_db_connection",
                side_effect=[lock_connection, queue_connection],
            ),
        ):
            result = application.scheduler_publish_one()

        self.assertEqual(result["status"], "idle")
        selection = queue_cursor.execute.call_args[0][0]
        self.assertIn("tenant_id IS NULL", selection)
        lock_connection.close.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
