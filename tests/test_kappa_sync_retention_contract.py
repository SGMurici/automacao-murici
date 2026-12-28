import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "migrations" / "0069_android_sync_key_rotation_retention.sql"


class KappaSyncRetentionMigrationTests(unittest.TestCase):
    def test_processed_payloads_are_retained_until_configured_audited_deadline(self):
        sql = MIGRATION.read_text(encoding="utf-8")
        purge_start = sql.index("CREATE OR REPLACE FUNCTION public.kappa_purge_android_sync_retention_for_worker()")
        purge_function = sql[purge_start:]
        self.assertIn("payload_retention_days integer NOT NULL DEFAULT 90", sql)
        self.assertIn("metadata_retention_days integer NOT NULL DEFAULT 180", sql)
        self.assertIn("payload_retention_days BETWEEN 1 AND 3650", sql)
        self.assertIn("metadata_retention_days BETWEEN payload_retention_days AND 3650", sql)
        self.assertIn("payload_purge_at=pg_catalog.now()+interval '1 day' * v_payload_retention_days", sql)
        self.assertNotIn("payload_ciphertext=NULL", sql[:purge_start])
        self.assertIn("payload_ciphertext=NULL", purge_function)
        self.assertIn("kappa_android_sync_retention_audit", purge_function)
        self.assertLess(
            purge_function.index("INSERT INTO public.kappa_android_sync_retention_audit"),
            purge_function.index("SET payload_ciphertext=NULL"),
        )
        self.assertIn("v_actual <> v_payloads", purge_function)
        self.assertIn("v_actual <> v_rows", purge_function)

    def test_policy_changes_and_purges_are_audited_without_payload_fields(self):
        sql = MIGRATION.read_text(encoding="utf-8")
        audit_table = sql[sql.index("CREATE TABLE public.kappa_android_sync_retention_audit"):sql.index("ALTER TABLE public.kappa_android_sync_retention_policy OWNER")]
        self.assertIn("POLICY_UPDATED", audit_table)
        self.assertIn("PAYLOAD_PURGE", audit_table)
        self.assertIn("METADATA_PURGE", audit_table)
        self.assertNotIn("payload_ciphertext", audit_table)
        self.assertNotIn("user_id", audit_table)
        self.assertIn("CREATE TRIGGER kappa_android_sync_retention_policy_audit", sql)

    def test_active_domain_snapshots_remain_encrypted_during_key_rotation(self):
        sql = MIGRATION.read_text(encoding="utf-8")
        self.assertIn("kappa_read_android_sync_domain_record_for_rekey", sql)
        self.assertIn("kappa_update_android_sync_domain_record_key_for_worker", sql)
        self.assertIn("encryption_key_version IN (1,2)", sql)
        self.assertIn("server_revision=p_server_revision", sql)

    def test_worker_capabilities_are_not_granted_to_api_or_publisher(self):
        sql = MIGRATION.read_text(encoding="utf-8")
        self.assertIn("TO kappa_sync_worker_executor", sql)
        self.assertIn("FROM PUBLIC", sql)
        self.assertIn("kappa_api_oauth_executor", sql)
        self.assertIn("kappa_linkedin_publish_worker_executor", sql)


if __name__ == "__main__":
    unittest.main()
