"""Contract tests for the Python adapter to migration 0032 capabilities."""
import unittest

import otp_email_outbox_capabilities as adapter


class Cursor:
    def __init__(self, rows):
        self.rows = list(rows)
        self.calls = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, query, params=()):
        self.calls.append((query, params))

    def fetchone(self):
        return self.rows.pop(0) if self.rows else None


class Connection:
    def __init__(self, rows):
        self.value = Cursor(rows)

    def cursor(self):
        return self.value


class OtpOutboxCapabilityAdapterTests(unittest.TestCase):
    def test_expire_due_decodes_uncertain_and_failed_counts(self):
        conn = Connection([(2, 3)])
        self.assertEqual(adapter.expire_due(conn), {"uncertain": 2, "failed": 3})
        query, params = conn.value.calls[0]
        self.assertIn("kappa_otp_outbox_expire_due()", query)
        self.assertEqual(params, ())

    def test_expire_due_requires_a_result(self):
        with self.assertRaisesRegex(RuntimeError, "returned no result"):
            adapter.expire_due(Connection([]))

    def test_claim_calls_single_item_capability_and_maps_columns(self):
        conn = Connection([(
            "123e4567-e89b-12d3-a456-426614174000",
            "ciphertext",
            "123e4567-e89b-12d3-a456-426614174001",
            2,
        )])
        jobs = adapter.claim_batch(conn, 1)
        self.assertEqual(jobs, [{
            "challenge_id": "123e4567-e89b-12d3-a456-426614174000",
            "ciphertext": "ciphertext",
            "lease_token": "123e4567-e89b-12d3-a456-426614174001",
            "attempts": 2,
        }])
        query, params = conn.value.calls[0]
        self.assertIn("kappa_otp_outbox_claim_one()", query)
        self.assertEqual(params, ())

    def test_claim_rejects_multi_item_batch(self):
        with self.assertRaisesRegex(ValueError, "exactly one"):
            adapter.claim_batch(Connection([]), 2)

    def test_dispatching_passes_attempts_in_contract_order(self):
        conn = Connection([(True,)])
        result = adapter.mark_dispatching(conn, "challenge", "lease", 3)
        self.assertTrue(result)
        query, params = conn.value.calls[0]
        self.assertIn("kappa_otp_outbox_mark_dispatching(%s, %s, %s)", query)
        self.assertEqual(params, ("challenge", "lease", 3))

    def test_sent_passes_attempts_and_provider_reference(self):
        conn = Connection([(True,)])
        result = adapter.mark_sent(conn, "challenge", "lease", 4, " <mail-id> ")
        self.assertTrue(result)
        query, params = conn.value.calls[0]
        self.assertIn("kappa_otp_outbox_mark_sent(%s, %s, %s, %s)", query)
        self.assertEqual(params, ("challenge", "lease", 4, "<mail-id>"))

    def test_failure_passes_terminal_and_safe_error_code(self):
        conn = Connection([(True,)])
        result = adapter.mark_failure(conn, "challenge", "lease", 2, False, "unsafe/raw")
        self.assertTrue(result)
        query, params = conn.value.calls[0]
        self.assertIn("kappa_otp_outbox_mark_failure(%s, %s, %s, %s, %s)", query)
        self.assertEqual(params, ("challenge", "lease", 2, False, "provider_transient"))

    def test_uncertain_passes_attempts(self):
        conn = Connection([(True,)])
        result = adapter.mark_uncertain(conn, "challenge", "lease", 5)
        self.assertTrue(result)
        query, params = conn.value.calls[0]
        self.assertIn("kappa_otp_outbox_mark_uncertain(%s, %s, %s)", query)
        self.assertEqual(params, ("challenge", "lease", 5))

    def test_attempt_count_rejects_bool_and_out_of_range(self):
        for attempts in (True, 0, 9, "1"):
            with self.subTest(attempts=attempts):
                with self.assertRaises(ValueError):
                    adapter.mark_uncertain(Connection([(True,)]), "challenge", "lease", attempts)

    def test_no_direct_table_dml_is_present_in_adapter(self):
        import inspect
        source = inspect.getsource(adapter)
        self.assertNotIn("INSERT INTO otp_email_outbox", source)
        self.assertNotIn("UPDATE otp_email_outbox", source)
        self.assertNotIn("UPDATE otp_challenges", source)


if __name__ == "__main__":
    unittest.main()
