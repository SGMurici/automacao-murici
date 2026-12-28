import base64
import json
import os
import unittest
from unittest.mock import patch

from kappa_sync_api import (
    active_sync_key_version,
    decrypt_sync_payload,
    encrypt_sync_payload,
    supported_sync_key_versions,
)


class KappaSyncKeyringTests(unittest.TestCase):
    def setUp(self):
        self.v1 = base64.urlsafe_b64encode(b"A" * 32).decode("ascii")
        self.v2 = base64.urlsafe_b64encode(b"B" * 32).decode("ascii")
        self.keyring = json.dumps({"1": self.v1, "2": self.v2})

    def test_active_version_encrypts_and_round_trips_with_its_tenant_key(self):
        with patch.dict(os.environ, {
            "KAPPA_SYNC_ENCRYPTION_KEYS": self.keyring,
            "KAPPA_SYNC_ENCRYPTION_KEY_VERSION": "2",
        }, clear=True):
            self.assertEqual(2, active_sync_key_version())
            self.assertEqual([1, 2], supported_sync_key_versions())
            encrypted = encrypt_sync_payload(b"career-data", "tenant-1")
            self.assertEqual(b"career-data", decrypt_sync_payload(encrypted, "tenant-1", 2))
            with self.assertRaises(Exception):
                decrypt_sync_payload(encrypted, "tenant-1", 1)

    def test_legacy_single_key_remains_v1_compatible(self):
        with patch.dict(os.environ, {"KAPPA_SYNC_ENCRYPTION_KEY": self.v1}, clear=True):
            encrypted = encrypt_sync_payload(b"legacy", "tenant-2")
            self.assertEqual(b"legacy", decrypt_sync_payload(encrypted, "tenant-2", 1))
            self.assertEqual([1], supported_sync_key_versions())

    def test_missing_old_key_fails_closed_during_rotation(self):
        with patch.dict(os.environ, {
            "KAPPA_SYNC_ENCRYPTION_KEYS": json.dumps({"2": self.v2}),
            "KAPPA_SYNC_ENCRYPTION_KEY_VERSION": "2",
        }, clear=True):
            with self.assertRaises(RuntimeError):
                decrypt_sync_payload(b"ciphertext", "tenant-3", 1)

    def test_same_master_key_derives_distinct_tenant_and_version_keys(self):
        from kappa_sync_api import _tenant_fernet
        one = _tenant_fernet(self.v1, "tenant-a", 1).encrypt(b"payload")
        with self.assertRaises(Exception):
            _tenant_fernet(self.v1, "tenant-b", 1).decrypt(one)
        with self.assertRaises(Exception):
            _tenant_fernet(self.v1, "tenant-a", 2).decrypt(one)


if __name__ == "__main__":
    unittest.main()
