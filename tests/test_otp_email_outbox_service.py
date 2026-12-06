"""Tests for the dedicated OTP worker process boundary."""
import unittest
from unittest.mock import Mock

import otp_email_outbox_service
import otp_email_outbox_worker


class StopEvent:
    def __init__(self):
        self.stopped = False
        self.waits = []

    def is_set(self):
        return self.stopped

    def wait(self, seconds):
        self.waits.append(seconds)
        self.stopped = True


class OtpEmailOutboxServiceTests(unittest.TestCase):
    def test_requires_dedicated_database_url_even_when_web_database_url_exists(self):
        with self.assertRaisesRegex(ValueError, "OTP_WORKER_DATABASE_URL"):
            otp_email_outbox_service.load_settings({"DATABASE_URL": "postgresql://web"})

    def test_reads_dedicated_url_and_bounded_poll_interval(self):
        self.assertEqual(
            otp_email_outbox_service.load_settings({
                "DATABASE_URL": "postgresql://web",
                "OTP_WORKER_DATABASE_URL": "postgresql://otp",
                "OTP_WORKER_POLL_INTERVAL_SECONDS": "5",
            }),
            ("postgresql://otp", 5),
        )

    def test_rejects_poll_interval_outside_safe_bounds(self):
        for value in ("0", "61", "bad"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    otp_email_outbox_service.load_settings({
                        "OTP_WORKER_DATABASE_URL": "postgresql://otp",
                        "OTP_WORKER_POLL_INTERVAL_SECONDS": value,
                    })

    def test_idle_worker_waits_and_stops_cleanly(self):
        stop = StopEvent()
        run_once = Mock(return_value={"claimed": 0, "sent": 0})
        otp_email_outbox_service.run_forever(
            Mock(), stop, poll_interval_seconds=3, run_once_fn=run_once
        )
        run_once.assert_called_once()
        self.assertEqual(stop.waits, [3])

    def test_busy_worker_drains_without_idle_sleep(self):
        stop = StopEvent()
        run_once = Mock(side_effect=[
            {"claimed": 1, "sent": 1},
            {"claimed": 0, "sent": 0},
        ])
        otp_email_outbox_service.run_forever(
            Mock(), stop, poll_interval_seconds=2, run_once_fn=run_once
        )
        self.assertEqual(run_once.call_count, 2)
        self.assertEqual(stop.waits, [2])


class FakeCursor:
    def __init__(self, row):
        self.row = row

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, query):
        self.query = query

    def fetchone(self):
        return self.row


class FakeConnection:
    def __init__(self, row):
        self.row = row
        self.closed = False

    def cursor(self):
        return FakeCursor(self.row)

    def close(self):
        self.closed = True


class OtpRuntimePrincipalTests(unittest.TestCase):
    def test_accepts_only_dedicated_non_admin_otp_login_with_exact_membership(self):
        conn = FakeConnection((
            "kappa_otp_worker_runtime_login",
            "kappa_otp_worker_runtime_login",
            True, False, False, False, False, True,
            ["kappa_otp_outbox_worker_executor"],
        ))
        with unittest.mock.patch.object(
            otp_email_outbox_worker.psycopg, "connect", return_value=conn
        ):
            self.assertIs(
                otp_email_outbox_worker.connect_worker("postgresql://dedicated"),
                conn,
            )
        self.assertFalse(conn.closed)

    def test_rejects_owner_or_admin_connection_and_closes_it(self):
        conn = FakeConnection((
            "neondb_owner", "neondb_owner", True, True, True, True, True, True,
            ["neon_superuser"],
        ))
        with unittest.mock.patch.object(
            otp_email_outbox_worker.psycopg, "connect", return_value=conn
        ):
            with self.assertRaisesRegex(RuntimeError, "least-privilege"):
                otp_email_outbox_worker.connect_worker("postgresql://owner")
        self.assertTrue(conn.closed)


if __name__ == "__main__":
    unittest.main()
