"""Tests for the dedicated OTP worker process boundary."""
import unittest
from types import SimpleNamespace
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
        self.info = SimpleNamespace(ssl_in_use=True)

    def cursor(self):
        return FakeCursor(self.row)

    def close(self):
        self.closed = True


class OtpRuntimePrincipalTests(unittest.TestCase):
    VALID_MEMBERSHIP = (
        "kappa_otp_outbox_worker_executor|inherit=t|set=f|admin=f"
    )

    def _connection(self, **overrides):
        values = {
            "session_user": "kappa_otp_worker_runtime_login",
            "current_user": "kappa_otp_worker_runtime_login",
            "can_login": True,
            "is_superuser": False,
            "can_createdb": False,
            "can_createrole": False,
            "can_replication": False,
            "bypass_rls": False,
            "inherits": True,
            "memberships": [self.VALID_MEMBERSHIP],
            "executor_safe": True,
        }
        values.update(overrides)
        return FakeConnection(tuple(values.values()))

    def _connect(self, conn):
        with unittest.mock.patch.object(
            otp_email_outbox_worker.psycopg, "connect", return_value=conn
        ) as connect:
            result = otp_email_outbox_worker.connect_worker("postgresql://dedicated")
        connect.assert_called_once_with(
            "postgresql://dedicated", connect_timeout=10, sslmode="require"
        )
        return result

    def test_accepts_only_dedicated_login_with_exact_non_escalating_membership(self):
        conn = self._connection()
        self.assertIs(self._connect(conn), conn)
        self.assertFalse(conn.closed)

    def test_rejects_owner_or_admin_connection_and_closes_it(self):
        conn = self._connection(
            session_user="neondb_owner",
            current_user="neondb_owner",
            is_superuser=True,
            can_createdb=True,
            can_createrole=True,
            can_replication=True,
            bypass_rls=True,
            memberships=["neon_superuser|inherit=true|set=true|admin=true"],
        )
        with self.assertRaisesRegex(RuntimeError, "least-privilege"):
            self._connect(conn)
        self.assertTrue(conn.closed)

    def test_rejects_membership_that_allows_set_role(self):
        conn = self._connection(memberships=[
            "kappa_otp_outbox_worker_executor|inherit=true|set=true|admin=false"
        ])
        with self.assertRaisesRegex(RuntimeError, "least-privilege"):
            self._connect(conn)
        self.assertTrue(conn.closed)

    def test_rejects_membership_with_admin_option(self):
        conn = self._connection(memberships=[
            "kappa_otp_outbox_worker_executor|inherit=true|set=false|admin=true"
        ])
        with self.assertRaisesRegex(RuntimeError, "least-privilege"):
            self._connect(conn)
        self.assertTrue(conn.closed)

    def test_rejects_membership_without_inherit(self):
        conn = self._connection(memberships=[
            "kappa_otp_outbox_worker_executor|inherit=false|set=false|admin=false"
        ])
        with self.assertRaisesRegex(RuntimeError, "least-privilege"):
            self._connect(conn)
        self.assertTrue(conn.closed)

    def test_rejects_executor_role_with_escalation_or_nested_membership(self):
        conn = self._connection(executor_safe=False)
        with self.assertRaisesRegex(RuntimeError, "least-privilege"):
            self._connect(conn)
        self.assertTrue(conn.closed)

    def test_rejects_unexpected_direct_memberships(self):
        conn = self._connection(memberships=[
            self.VALID_MEMBERSHIP,
            "kappa_web_executor|inherit=true|set=false|admin=false",
        ])
        with self.assertRaisesRegex(RuntimeError, "least-privilege"):
            self._connect(conn)
        self.assertTrue(conn.closed)


if __name__ == "__main__":
    unittest.main()
