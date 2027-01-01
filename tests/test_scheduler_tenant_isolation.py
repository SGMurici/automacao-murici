"""Regression tests that the legacy dispatcher cannot consume tenant queue rows."""
import unittest
from unittest.mock import MagicMock, patch

import app as application


class SchedulerTenantIsolationTests(unittest.TestCase):
    def setUp(self):
        self.publication_flag = patch.dict("os.environ", {"LINKEDIN_AUTOMATIC_PUBLISHING_ENABLED": "true"}, clear=False)
        self.publication_flag.start()
        self.addCleanup(self.publication_flag.stop)

    def test_legacy_dispatch_is_retired_even_when_global_flag_is_true(self):
        with patch.object(application, "get_db_connection") as database:
            result = application.scheduler_publish_one()

        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["code"], "linkedin_legacy_path_requires_human_approval")
        database.assert_not_called()


if __name__ == "__main__":
    unittest.main()
