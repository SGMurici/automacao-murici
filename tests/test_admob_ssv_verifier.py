import base64
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import admob_ssv_verifier as verifier


class AdMobSSVVerifierTests(unittest.TestCase):
    def setUp(self):
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        self.public_key = self.private_key.public_key()
        self.key_id = 123456789

    def _signed_query(self, overrides=None):
        params = {
            "ad_network": "5450213213286189855",
            "ad_unit": "2747237135",
            "custom_data": "A" * 43,
            "reward_amount": "1",
            "reward_item": "kappa_ai_credit",
            "timestamp": "1507770365237823",
            "transaction_id": "18fa792de1bca816048293fc71035638",
        }
        params.update(overrides or {})
        signed = "&".join(f"{key}={value}" for key, value in params.items())
        signature = self.private_key.sign(
            signed.encode("ascii"),
            ec.ECDSA(hashes.SHA256()),
        )
        encoded_signature = base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")
        return f"{signed}&signature={encoded_signature}&key_id={self.key_id}".encode("ascii")

    def test_parses_required_callback_parameters_without_reordering_signed_bytes(self):
        raw = self._signed_query()
        parsed = verifier.parse_admob_ssv_query(raw)
        self.assertEqual(parsed["ad_unit"], "2747237135")
        self.assertEqual(parsed["reward_amount"], 1)
        self.assertEqual(parsed["transaction_id"], "18fa792de1bca816048293fc71035638")
        self.assertEqual(parsed["signed_data"], raw.split(b"&signature=", 1)[0])

    def test_accepts_valid_ecdsa_sha256_signature(self):
        raw = self._signed_query()
        with patch.object(verifier, "load_admob_public_keys", return_value={self.key_id: self.public_key}):
            parsed = verifier.verify_admob_ssv_query(raw)
        self.assertEqual(parsed["custom_data"], "A" * 43)
        self.assertEqual(parsed["key_id"], self.key_id)
        self.assertNotIn("signature", parsed)
        self.assertNotIn("signed_data", parsed)

    def test_rejects_modified_signed_query(self):
        raw = self._signed_query().replace(b"reward_amount=1", b"reward_amount=2")
        with patch.object(verifier, "load_admob_public_keys", return_value={self.key_id: self.public_key}):
            with self.assertRaises(verifier.AdMobSSVError):
                verifier.verify_admob_ssv_query(raw)

    def test_refreshes_keys_once_when_key_id_is_not_cached(self):
        raw = self._signed_query()
        with patch.object(
            verifier,
            "load_admob_public_keys",
            side_effect=[{}, {self.key_id: self.public_key}],
        ) as load:
            parsed = verifier.verify_admob_ssv_query(raw)
        self.assertEqual(parsed["key_id"], self.key_id)
        self.assertEqual(load.call_count, 2)
        load.assert_called_with(force_refresh=True)

    def test_rejects_signature_parameters_not_in_final_positions(self):
        raw = self._signed_query()
        query = raw.decode("ascii")
        signature, key_id = query.rsplit("&", 2)[1:]
        reordered = query.rsplit("&", 2)[0] + "&" + key_id + "&" + signature
        with self.assertRaises(verifier.AdMobSSVError):
            verifier.parse_admob_ssv_query(reordered.encode("ascii"))

    def test_rejects_duplicate_reward_parameter(self):
        raw = self._signed_query()
        query = raw.decode("ascii").replace(
            "&signature=",
            "&reward_amount=1&signature=",
        )
        with self.assertRaises(verifier.AdMobSSVError):
            verifier.parse_admob_ssv_query(query.encode("ascii"))

    def test_rejects_missing_custom_data(self):
        raw = self._signed_query()
        query = raw.decode("ascii").replace("custom_data=" + ("A" * 43) + "&", "")
        with self.assertRaises(verifier.AdMobSSVError):
            verifier.parse_admob_ssv_query(query.encode("ascii"))

    def test_rejects_non_ec_or_wrong_curve_public_key(self):
        raw = self._signed_query()
        wrong_key = ec.generate_private_key(ec.SECP384R1()).public_key()
        with patch.object(verifier, "load_admob_public_keys", return_value={self.key_id: wrong_key}):
            with self.assertRaises(verifier.AdMobSSVError):
                verifier.verify_admob_ssv_query(raw)


if __name__ == "__main__":
    unittest.main()
