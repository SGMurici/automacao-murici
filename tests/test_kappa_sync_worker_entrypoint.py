import unittest
from unittest.mock import patch

import run_kappa_sync_consumer as entrypoint


class FakeCursor:
    def __init__(self, row):
        self.row = row
        self.query = None
        self.params = None

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def execute(self, query, params=None):
        self.query, self.params = query, params

    def fetchone(self):
        return self.row


class FakeConnection:
    def __init__(self, row):
        self.cursor_instance = FakeCursor(row)

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def cursor(self):
        return self.cursor_instance


class KappaSyncWorkerReadinessTests(unittest.TestCase):
    def test_readiness_requires_enabled_flag_and_active_versioned_key(self):
        with patch.object(entrypoint, "configured_sync_keyring", return_value={1: "key"}), \
             patch.object(entrypoint, "active_sync_key_version", return_value=1):
            with self.assertRaises(RuntimeError):
                entrypoint.readiness_report(lambda: None, env={"KAPPA_SYNC_CONSUMER_ENABLED": "false"})

    def test_readiness_checks_all_schema_capabilities_and_least_privilege(self):
        flags = [True] * 12
        row = (entrypoint.EXPECTED_RUNTIME_ROLE, True, True, True, *flags)
        connection = FakeConnection(row)
        with patch.object(entrypoint, "configured_sync_keyring", return_value={1: "key", 2: "key2"}), \
             patch.object(entrypoint, "active_sync_key_version", return_value=2):
            report = entrypoint.readiness_report(
                lambda: connection, env={"KAPPA_SYNC_CONSUMER_ENABLED": "true"}
            )
        self.assertTrue(report["ready"])
        self.assertEqual([1, 2], report["key_versions"])
        self.assertEqual(2, report["active_key_version"])
        self.assertEqual(7, connection.cursor_instance.query.count("to_regprocedure"))
        self.assertEqual(5, connection.cursor_instance.query.count("has_function_privilege"))

    def test_readiness_fails_closed_when_any_capability_or_acl_is_missing(self):
        flags = [True] * 12
        flags[7] = False
        connection = FakeConnection((entrypoint.EXPECTED_RUNTIME_ROLE, True, True, True, *flags))
        with patch.object(entrypoint, "configured_sync_keyring", return_value={1: "key"}), \
             patch.object(entrypoint, "active_sync_key_version", return_value=1):
            with self.assertRaises(RuntimeError):
                entrypoint.readiness_report(
                    lambda: connection, env={"KAPPA_SYNC_CONSUMER_ENABLED": "true"}
                )

    def test_readiness_rejects_missing_runtime_role_or_tables(self):
        connection = FakeConnection(("postgres", False, True, False, *([True] * 12)))
        with patch.object(entrypoint, "configured_sync_keyring", return_value={1: "key"}), \
             patch.object(entrypoint, "active_sync_key_version", return_value=1):
            with self.assertRaises(RuntimeError):
                entrypoint.readiness_report(
                    lambda: connection, env={"KAPPA_SYNC_CONSUMER_ENABLED": "true"}
                )


if __name__ == "__main__":
    unittest.main()
