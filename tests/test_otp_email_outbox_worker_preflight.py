"""Read-only preflight contract for the isolated OTP delivery worker."""
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import Mock, patch

import otp_email_outbox_worker as worker


class OtpEmailOutboxWorkerPreflightTests(unittest.TestCase):
    def test_check_validates_key_smtp_and_database_identity_without_dispatch(self):
        connection = Mock()
        stdout = io.StringIO()
        env = {"OTP_WORKER_DATABASE_URL": "postgresql://otp-worker.invalid/db"}

        with (
            patch.dict("os.environ", env, clear=True),
            patch.object(worker.otp_email_outbox, "validate_key_configuration") as key_check,
            patch.object(worker.email_delivery, "validate_email_config") as smtp_check,
            patch.object(worker, "connect_worker", return_value=connection) as connect,
            patch.object(worker, "run_once") as run_once,
            redirect_stdout(stdout),
        ):
            result = worker.main(["--check"])

        self.assertEqual(result, 0)
        key_check.assert_called_once_with()
        smtp_check.assert_called_once_with()
        connect.assert_called_once_with(env["OTP_WORKER_DATABASE_URL"])
        connection.close.assert_called_once_with()
        run_once.assert_not_called()
        self.assertEqual(json.loads(stdout.getvalue()), {"status": "ready"})

    def test_check_fails_closed_on_missing_smtp_configuration(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        env = {"OTP_WORKER_DATABASE_URL": "postgresql://otp-worker.invalid/db"}

        with (
            patch.dict("os.environ", env, clear=True),
            patch.object(worker.otp_email_outbox, "validate_key_configuration"),
            patch.object(
                worker.email_delivery,
                "validate_email_config",
                side_effect=worker.email_delivery.EmailDeliveryError("missing SMTP"),
            ),
            patch.object(worker, "connect_worker") as connect,
            patch.object(worker, "run_once") as run_once,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            result = worker.main(["--check"])

        self.assertEqual(result, 1)
        connect.assert_not_called()
        run_once.assert_not_called()
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("Falha ao executar worker", stderr.getvalue())
        self.assertNotIn("missing SMTP", stderr.getvalue())

    def test_missing_database_url_does_not_run_preflight_or_worker(self):
        stdout = io.StringIO()
        stderr = io.StringIO()

        with (
            patch.dict("os.environ", {}, clear=True),
            patch.object(worker.otp_email_outbox, "validate_key_configuration") as key_check,
            patch.object(worker.email_delivery, "validate_email_config") as smtp_check,
            patch.object(worker, "connect_worker") as connect,
            patch.object(worker, "run_once") as run_once,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            result = worker.main(["--check"])

        self.assertEqual(result, 2)
        key_check.assert_not_called()
        smtp_check.assert_not_called()
        connect.assert_not_called()
        run_once.assert_not_called()
        self.assertIn("OTP_WORKER_DATABASE_URL", stderr.getvalue())

    def test_once_remains_default_and_processes_at_most_one_item(self):
        stdout = io.StringIO()
        env = {"OTP_WORKER_DATABASE_URL": "postgresql://otp-worker.invalid/db"}
        stats = {"claimed": 0, "sent": 0, "retrying": 0, "failed": 0, "uncertain": 0}

        with (
            patch.dict("os.environ", env, clear=True),
            patch.object(worker, "run_once", return_value=stats) as run_once,
            redirect_stdout(stdout),
        ):
            result = worker.main([])

        self.assertEqual(result, 0)
        run_once.assert_called_once()
        self.assertEqual(json.loads(stdout.getvalue()), stats)


if __name__ == "__main__":
    unittest.main()
