"""Unit tests for Gmail worker process isolation and runtime identity."""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import gmail_event_worker_service as service


class FakeCursor:
    def __init__(self, row):
        self.row = row

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, query, params=None):
        self.query = query
        self.params = params

    def fetchone(self):
        return self.row


class FakeConnection:
    def __init__(self, row):
        self.row = row
        self.closed = False
        self.info = SimpleNamespace(ssl_in_use=True)
        self.cursor_instance = FakeCursor(row)

    def cursor(self):
        return self.cursor_instance

    def close(self):
        self.closed = True


class StopEvent:
    def __init__(self):
        self.stopped = False
        self.waits = []

    def is_set(self):
        return self.stopped

    def wait(self, seconds):
        self.waits.append(seconds)
        self.stopped = True


class GmailWorkerServiceTests(unittest.TestCase):
    def test_requires_dedicated_database_url_and_google_secrets(self):
        with self.assertRaisesRegex(ValueError, "GMAIL_WORKER_DATABASE_URL"):
            service.load_settings({"DATABASE_URL": "postgresql://web"})
        with self.assertRaisesRegex(ValueError, "TOKEN_ENCRYPTION_KEY"):
            service.load_settings({"GMAIL_WORKER_DATABASE_URL": "postgresql://gmail"})

    def test_reads_dedicated_configuration(self):
        result = service.load_settings({
            "DATABASE_URL": "postgresql://web",
            "GMAIL_WORKER_DATABASE_URL": "postgresql://gmail",
            "TOKEN_ENCRYPTION_KEY": "fernet-key",
            "GOOGLE_CLIENT_ID": "client-id",
            "GOOGLE_CLIENT_SECRET": "client-secret",
            "GMAIL_WORKER_POLL_INTERVAL_SECONDS": "5",
        })
        self.assertEqual(
            result,
            ("postgresql://gmail", "fernet-key", "client-id", "client-secret", 5),
        )

    def test_rejects_invalid_poll_interval(self):
        for value in ("0", "61", "invalid"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    service.load_settings({
                        "GMAIL_WORKER_DATABASE_URL": "postgresql://gmail",
                        "TOKEN_ENCRYPTION_KEY": "fernet-key",
                        "GOOGLE_CLIENT_ID": "client-id",
                        "GOOGLE_CLIENT_SECRET": "client-secret",
                        "GMAIL_WORKER_POLL_INTERVAL_SECONDS": value,
                    })

    def test_accepts_exact_non_admin_runtime_login_and_executor_membership(self):
        row = (
            service.EXPECTED_RUNTIME_ROLE,
            service.EXPECTED_RUNTIME_ROLE,
            True, False, False, False, False, False, True,
            [service.EXPECTED_MEMBERSHIP],
            True,
            [service.EXPECTED_RUNTIME_ROLE + "|inherit=t|set=f|admin=f"],
            True,
        )
        conn = FakeConnection(row)
        with patch.object(service.psycopg, "connect", return_value=conn) as connect:
            self.assertIs(service.connect_worker("postgresql://dedicated"), conn)
        connect.assert_called_once_with("postgresql://dedicated", connect_timeout=10, sslmode="require")
        self.assertFalse(conn.closed)
        self.assertEqual(conn.cursor_instance.params, (service.EXPECTED_EXECUTOR_ROLE, service.EXPECTED_EXECUTOR_ROLE))

    def test_rejects_owner_admin_or_extra_membership_and_closes_connection(self):
        cases = [
            (
                "neondb_owner", "neondb_owner", True, True, True, True, True,
                True, True, ["neon_superuser|inherit=t|set=t|admin=t"], True, True,
            ),
            (
                service.EXPECTED_RUNTIME_ROLE, service.EXPECTED_RUNTIME_ROLE,
                True, False, False, False, False, False, True,
                [service.EXPECTED_MEMBERSHIP, "kappa_web_executor|inherit=t|set=f|admin=f"],
                True, True,
            ),
            (
                service.EXPECTED_RUNTIME_ROLE, service.EXPECTED_RUNTIME_ROLE,
                True, False, False, False, False, False, True,
                ["kappa_event_gmail_integrations_executor|inherit=t|set=t|admin=f"],
                True, True,
            ),
            (
                service.EXPECTED_RUNTIME_ROLE, service.EXPECTED_RUNTIME_ROLE,
                True, False, False, False, False, False, True,
                [service.EXPECTED_MEMBERSHIP], True, False,
            ),
            (
                service.EXPECTED_RUNTIME_ROLE, service.EXPECTED_RUNTIME_ROLE,
                True, False, False, False, False, False, True,
                [service.EXPECTED_MEMBERSHIP], False, True,
            ),
        ]
        for row in cases:
            with self.subTest(row=row):
                conn = FakeConnection(row)
                with patch.object(service.psycopg, "connect", return_value=conn):
                    with self.assertRaisesRegex(RuntimeError, "least-privilege"):
                        service.connect_worker("postgresql://untrusted")
                self.assertTrue(conn.closed)

    def test_rejects_database_connection_without_tls(self):
        row = (
            service.EXPECTED_RUNTIME_ROLE, service.EXPECTED_RUNTIME_ROLE,
            True, False, False, False, False, False, True,
            [service.EXPECTED_MEMBERSHIP], True, True,
        )
        conn = FakeConnection(row)
        conn.info.ssl_in_use = False
        with patch.object(service.psycopg, "connect", return_value=conn):
            with self.assertRaisesRegex(RuntimeError, "TLS"):
                service.connect_worker("postgresql://dedicated")
        self.assertTrue(conn.closed)

    def test_idle_service_waits_then_stops(self):
        stop = StopEvent()
        with patch.object(
            service.gmail_event_worker, "run_once",
            return_value={"claimed": 0, "processed": 0},
        ) as run_once:
            service.run_forever(
                Mock(), stop,
                token_encryption_key="key",
                google_client_id="id",
                google_client_secret="secret",
                poll_interval_seconds=3,
            )
        run_once.assert_called_once()
        self.assertEqual(stop.waits, [3])


if __name__ == "__main__":
    unittest.main()
