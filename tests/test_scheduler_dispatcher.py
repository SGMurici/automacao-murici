"""Tests that web scheduling never executes the dedicated OTP worker."""
import unittest
from unittest.mock import patch

import app as application


class SchedulerDispatcherTests(unittest.TestCase):
    def test_disabled_global_gate_blocks_legacy_scheduler_before_database_access(self):
        with patch.dict("os.environ", {}, clear=True), \
             patch.object(application, "get_db_connection") as database, \
             self.assertLogs("kappa.linkedin.publication_gate", level="WARNING"):
            result = application.scheduler_publish_one()
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["code"], "linkedin_legacy_path_requires_human_approval")
        database.assert_not_called()

    def test_scheduler_delegates_otp_and_continues_cleanup_and_editorial(self):
        events = []

        def cleanup():
            events.append("cleanup")
            return 2

        def publish():
            events.append("editorial")
            return {"status": "publicado", "post_number": 12}

        with (
            patch.object(application, "cleanup_expired_pending_signups", side_effect=cleanup),
            patch.object(application, "scheduler_publish_one", side_effect=publish),
        ):
            result = application.scheduler_run_cycle()

        self.assertEqual(events, ["cleanup", "editorial"])
        self.assertEqual(result["status"], "publicado")
        self.assertEqual(result["otp_delivery"], {"status": "delegated_to_dedicated_worker"})
        self.assertEqual(result["pending_signup_cleanup"]["removed"], 2)
        self.assertFalse(hasattr(application, "otp_email_outbox_worker"))

    def test_cleanup_failure_does_not_block_editorial_or_otp_delegation(self):
        with (
            patch.object(
                application,
                "cleanup_expired_pending_signups",
                side_effect=RuntimeError("cleanup unavailable"),
            ),
            patch.object(application, "scheduler_publish_one", return_value={"status": "idle"}),
        ):
            result = application.scheduler_run_cycle()

        self.assertEqual(result["status"], "idle")
        self.assertEqual(result["otp_delivery"], {"status": "delegated_to_dedicated_worker"})
        self.assertEqual(result["pending_signup_cleanup"], {"status": "error"})

    def test_editorial_failure_preserves_otp_delegation_status(self):
        with (
            patch.object(application, "cleanup_expired_pending_signups", return_value=0),
            patch.object(
                application,
                "scheduler_publish_one",
                side_effect=RuntimeError("LinkedIn unavailable"),
            ),
        ):
            result = application.scheduler_run_cycle()

        self.assertEqual(result["status"], "error")
        self.assertEqual(result["otp_delivery"], {"status": "delegated_to_dedicated_worker"})

    def test_scheduler_route_keeps_existing_uncertain_status_code(self):
        payload = {
            "status": "incerto",
            "mensagem": "Verifique o resultado externo antes de tentar novamente.",
            "queue_id": 17,
            "reconciliacao_manual": True,
            "otp_delivery": {"status": "delegated_to_dedicated_worker"},
            "pending_signup_cleanup": {"status": "completed", "removed": 0},
        }
        with (
            patch.object(application, "require_publish_secret", return_value=None),
            patch.object(application, "scheduler_run_cycle", return_value=payload),
        ):
            response = application.app.test_client().post("/scheduler/run")

        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.get_json()["status"], "incerto")
        self.assertEqual(
            response.get_json()["otp_delivery"]["status"],
            "delegated_to_dedicated_worker",
        )


if __name__ == "__main__":
    unittest.main()
