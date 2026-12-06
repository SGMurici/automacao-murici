"""Tests for the dedicated OTP worker process boundary."""
import unittest
from unittest.mock import Mock

import otp_email_outbox_service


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


if __name__ == "__main__":
    unittest.main()
