import unittest
from unittest.mock import patch

import account_deletion_worker as worker
import account_deletion_core


class FakeCursor:
    def __init__(self, rows=None):
        self.rows = list(rows or [])
        self.executed = []
    def __enter__(self):
        return self
    def __exit__(self, exc_type, exc, tb):
        return False
    def execute(self, query, params=None):
        self.executed.append((query, params))
    def fetchone(self):
        return self.rows.pop(0) if self.rows else None
    def fetchall(self):
        return self.rows


class FakeTransaction:
    def __enter__(self):
        return self
    def __exit__(self, exc_type, exc, tb):
        return False


class FakeConnection:
    def __init__(self, lock=True, request_ids=None):
        self.cursor_calls = 0
        self.cursors = [
            FakeCursor([(lock,)]),
            FakeCursor([(value,) for value in (request_ids or [])]),
        ]
        self.unlock_cursor = FakeCursor()
        self.commits = 0
        self.closed = False
        self.transactions = 0
    def cursor(self):
        if self.cursor_calls < len(self.cursors):
            cursor = self.cursors[self.cursor_calls]
            self.cursor_calls += 1
            return cursor
        return self.unlock_cursor
    def commit(self):
        self.commits += 1
    def transaction(self):
        self.transactions += 1
        return FakeTransaction()
    def close(self):
        self.closed = True


class DeletionWorkerTests(unittest.TestCase):
    def test_busy_lock_does_not_query_or_process_requests(self):
        conn = FakeConnection(lock=False)
        result = worker.run_ready_deletions(lambda: conn)
        self.assertEqual(result, {"status": "busy", "processed": 0, "failed": 0})
        self.assertTrue(conn.closed)
        self.assertEqual(conn.cursor_calls, 1)

    def test_processes_only_candidates_returned_by_ready_gate_query(self):
        request_ids = ["request-1", "request-2"]
        conn = FakeConnection(request_ids=request_ids)
        with patch.object(
            worker.account_deletion_core,
            "process_primary_database_deletion",
            side_effect=[True, True],
        ) as purge:
            result = worker.run_ready_deletions(lambda: conn, batch_size=5)

        self.assertEqual(
            result, {"status": "completed", "processed": 2, "failed": 0}
        )
        self.assertEqual(
            [call.args[1] for call in purge.call_args_list], request_ids
        )
        self.assertEqual(conn.transactions, 2)
        self.assertTrue(conn.closed)
        query, params = conn.cursors[1].executed[0]
        self.assertIn("COUNT(*)", query)
        self.assertIn("s.evidence_reference IS NOT NULL", query)
        self.assertIn("BTRIM(s.evidence_reference)", query)
        self.assertIn("s.status IN ('completed', 'not_applicable')", query)
        self.assertEqual(params, (4, 5))

    def test_one_failed_request_does_not_prevent_next_request(self):
        conn = FakeConnection(request_ids=["bad", "good"])
        with patch.object(
            worker.account_deletion_core,
            "process_primary_database_deletion",
            side_effect=[RuntimeError("database failure"), True],
        ):
            result = worker.run_ready_deletions(lambda: conn)

        self.assertEqual(
            result, {"status": "completed_with_errors", "processed": 1, "failed": 1}
        )
        self.assertEqual(conn.transactions, 2)
        self.assertTrue(conn.closed)

    def test_rejects_invalid_batch_size(self):
        for value in (True, 0, -1, 101, "10"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    worker.run_ready_deletions(lambda: self.fail("connection opened"), value)



class StepCursor:
    def __init__(self, rows):
        self.rows = list(rows)
        self.executed = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, query, params=None):
        self.executed.append((query, params))

    def fetchone(self):
        return self.rows.pop(0) if self.rows else None


class StepConnection:
    def __init__(self, rows):
        self.step_cursor = StepCursor(rows)

    def cursor(self):
        return self.step_cursor


class DeletionStepEvidenceTests(unittest.TestCase):
    def test_external_step_requires_opaque_evidence_reference(self):
        conn = StepConnection([])
        with self.assertRaises(ValueError):
            account_deletion_core.complete_deletion_step(
                conn, "request-1", "connected_providers"
            )
        self.assertEqual(conn.step_cursor.executed, [])

    def test_same_terminal_confirmation_is_idempotent(self):
        conn = StepConnection([("completed", "provider-revocation-123", "processing")])
        self.assertTrue(
            account_deletion_core.complete_deletion_step(
                conn,
                "request-1",
                "connected_providers",
                evidence_reference="provider-revocation-123",
            )
        )
        self.assertEqual(len(conn.step_cursor.executed), 1)

    def test_terminal_step_cannot_be_reclassified(self):
        conn = StepConnection([("completed", "provider-revocation-123", "processing")])
        with self.assertRaises(ValueError):
            account_deletion_core.complete_deletion_step(
                conn,
                "request-1",
                "connected_providers",
                evidence_reference="different-evidence",
                not_applicable=True,
            )
        self.assertEqual(len(conn.step_cursor.executed), 1)

    def test_completed_request_rejects_new_step_confirmation(self):
        conn = StepConnection([("pending", None, "completed")])
        with self.assertRaises(ValueError):
            account_deletion_core.complete_deletion_step(
                conn,
                "request-1",
                "backups",
                evidence_reference="backup-tombstone-456",
            )
        self.assertEqual(len(conn.step_cursor.executed), 1)

    def test_pending_step_requires_matching_transition(self):
        conn = StepConnection([("pending", None, "requested"), (123,)])
        self.assertTrue(
            account_deletion_core.complete_deletion_step(
                conn,
                "request-1",
                "backups",
                evidence_reference="backup-tombstone-456",
            )
        )
        update_sql, params = conn.step_cursor.executed[1]
        self.assertIn("status IN ('pending', 'in_progress', 'blocked', 'failed')", update_sql)
        self.assertEqual(params, ("completed", "backup-tombstone-456", "request-1", "backups"))



class CoreGateCursor:
    def __init__(self, one_rows=None, all_rows=None):
        self.one_rows = list(one_rows or [])
        self.all_rows = list(all_rows or [])
        self.executed = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, query, params=None):
        self.executed.append((query, params))

    def fetchone(self):
        return self.one_rows.pop(0) if self.one_rows else None

    def fetchall(self):
        return self.all_rows.pop(0) if self.all_rows else []


class CoreGateConnection:
    def __init__(self, one_rows=None, all_rows=None):
        self.step_cursor = CoreGateCursor(one_rows, all_rows)

    def cursor(self):
        return self.step_cursor


class PrimaryDeletionEvidenceGateTests(unittest.TestCase):
    def test_primary_purge_refuses_external_steps_without_evidence(self):
        conn = CoreGateConnection(
            one_rows=[("user-1", "processing")],
            all_rows=[[
                ("connected_providers", "completed", "provider-revoke-1"),
                ("app_storage", "completed", "device-purge-1"),
                ("backups", "completed", None),
                ("legal_retention", "not_applicable", "retention-review-1"),
            ]],
        )
        self.assertFalse(
            account_deletion_core.process_primary_database_deletion(conn, "request-1")
        )
        self.assertEqual(len(conn.step_cursor.executed), 2)
        self.assertIn("evidence_reference", conn.step_cursor.executed[1][0])

    def test_primary_purge_refuses_blank_evidence(self):
        conn = CoreGateConnection(
            one_rows=[("user-1", "processing")],
            all_rows=[[
                ("connected_providers", "completed", "provider-revoke-1"),
                ("app_storage", "completed", "device-purge-1"),
                ("backups", "completed", "   "),
                ("legal_retention", "not_applicable", "retention-review-1"),
            ]],
        )
        self.assertFalse(
            account_deletion_core.process_primary_database_deletion(conn, "request-1")
        )
        self.assertEqual(len(conn.step_cursor.executed), 2)


    def test_primary_purge_waits_for_linkedin_inflight_or_uncertain_publication(self):
        external_steps = [
            (system, "completed", "evidence-" + system)
            for system in ("connected_providers", "app_storage", "backups", "legal_retention")
        ]
        for queue_state in ("processando", "incerto"):
            with self.subTest(queue_state=queue_state):
                conn = CoreGateConnection(
                    one_rows=[("user-1", "processing"), ("deletion_pending",), (True,), (True,)],
                    all_rows=[[
                        (system, "completed", "evidence-" + system)
                        for system in ("connected_providers", "app_storage", "backups", "legal_retention")
                    ]],
                )
                self.assertFalse(
                    account_deletion_core.process_primary_database_deletion(conn, "request-1")
                )
                queries = [query for query, _ in conn.step_cursor.executed]
                self.assertTrue(any("FOR UPDATE" in query and "app_users" in query for query in queries))
                self.assertTrue(any("linkedin_publish_queue" in query and "status IN" in query for query in queries))
                self.assertFalse(any("DELETE FROM app_users" in query for query in queries))

    def test_primary_purge_requires_account_already_locked_for_deletion(self):
        external_steps = [
            (system, "completed", "evidence-" + system)
            for system in ("connected_providers", "app_storage", "backups", "legal_retention")
        ]
        conn = CoreGateConnection(
            one_rows=[("user-1", "processing"), ("active",)],
            all_rows=[external_steps],
        )
        with self.assertRaises(ValueError):
            account_deletion_core.process_primary_database_deletion(conn, "request-1")
        queries = [query for query, _ in conn.step_cursor.executed]
        self.assertFalse(any("DELETE FROM app_users" in query for query in queries))



if __name__ == "__main__":
    unittest.main()
