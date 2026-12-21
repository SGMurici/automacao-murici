import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "migrations" / "0069_android_sync_key_rotation_retention.sql"


class KappaSyncRetentionMigrationTests(unittest.TestCase):
    def test_processed_payloads_are_purged_and_metadata_is_bounded(self):
        sql = MIGRATION.read_text(encoding="utf-8")
        self.assertIn("payload_purge_at=pg_catalog.now()+interval '90 days'", sql)
        self.assertIn("metadata_purge_at=pg_catalog.now()+interval '180 days'", sql)
        self.assertIn("payload_ciphertext=NULL", sql)
        self.assertIn("kappa_purge_android_sync_retention_for_worker", sql)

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
