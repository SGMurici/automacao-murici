import unittest

from account_deletion_core import purge_android_sync_data_for_user


class FakeCursor:
    def __init__(self, available):
        self.available = available
        self.calls = []

    def execute(self, query, params=None):
        self.calls.append((query, params))

    def fetchone(self):
        return self.available


class KappaSyncAccountErasureTests(unittest.TestCase):
    def test_erasure_deletes_both_inbox_and_domain_ciphertext(self):
        cursor = FakeCursor((True, True))
        purge_android_sync_data_for_user(cursor, "user-1")
        self.assertEqual(3, len(cursor.calls))
        self.assertIn("kappa_android_sync_operations", cursor.calls[1][0])
        self.assertIn("kappa_android_sync_domain_records", cursor.calls[2][0])
        self.assertEqual(("user-1",), cursor.calls[1][1])
        self.assertEqual(("user-1",), cursor.calls[2][1])

    def test_older_deployment_without_sync_tables_is_compatible(self):
        cursor = FakeCursor((False, False))
        purge_android_sync_data_for_user(cursor, "user-1")
        self.assertEqual(1, len(cursor.calls))

    def test_partial_migration_erases_only_existing_sync_table(self):
        cursor = FakeCursor((True, False))
        purge_android_sync_data_for_user(cursor, "user-1")
        self.assertEqual(2, len(cursor.calls))
        self.assertIn("kappa_android_sync_operations", cursor.calls[1][0])


if __name__ == "__main__":
    unittest.main()
