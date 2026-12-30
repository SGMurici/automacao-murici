"""Regression tests for the Render proxy diagnostic and direct OTP SMTP path."""
import os
import unittest
from unittest.mock import patch

import app as application
import email_delivery


class ProxyDiagnosticTests(unittest.TestCase):
    def test_requires_admin_bootstrap_token(self):
        client = application.app.test_client()
        with patch.dict(os.environ, {"ADMIN_BOOTSTRAP_TOKEN": "test-admin-secret"}, clear=False):
            response = client.get("/internal/admin/proxy-diagnostic")
        self.assertEqual(response.status_code, 401)

    def test_returns_only_masked_peer_and_forwarded_hop_count(self):
        client = application.app.test_client()
        with patch.dict(os.environ, {"ADMIN_BOOTSTRAP_TOKEN": "test-admin-secret"}, clear=False):
            response = client.get(
                "/internal/admin/proxy-diagnostic",
                headers={
                    "X-Admin-Bootstrap-Token": "test-admin-secret",
                    "X-Forwarded-For": "198.51.100.7, 10.0.0.2",
                },
                environ_overrides={"REMOTE_ADDR": "10.22.33.44"},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {
            "remote_addr_cidr": "10.22.33.0/24",
            "forwarded_for_hops": 2,
        })
        self.assertNotIn("198.51.100.7", response.get_data(as_text=True))


class DirectSmtpConfigurationTests(unittest.TestCase):
    def _smtp_env(self, **extra):
        values = {
            "SMTP_HOST": "smtp.example.com",
            "SMTP_PORT": "587",
            "SMTP_FROM": "no-reply@example.com",
            "SMTP_PASSWORD": "not-a-real-password",
            "SMTP_USE_TLS": "true",
            "SMTP_USE_SSL": "false",
        }
        values.update(extra)
        return values

    def test_accepts_legacy_smtp_username(self):
        with patch.dict(os.environ, self._smtp_env(SMTP_USERNAME="legacy-user"), clear=True):
            self.assertEqual(email_delivery._smtp_config()["username"], "legacy-user")

    def test_accepts_smtp_user_when_legacy_name_is_absent(self):
        with patch.dict(os.environ, self._smtp_env(SMTP_USER="new-user"), clear=True):
            self.assertEqual(email_delivery._smtp_config()["username"], "new-user")

    def test_legacy_username_takes_precedence(self):
        with patch.dict(
            os.environ,
            self._smtp_env(SMTP_USERNAME="legacy-user", SMTP_USER="new-user"),
            clear=True,
        ):
            self.assertEqual(email_delivery._smtp_config()["username"], "legacy-user")

    def test_direct_smtp_timeout_defaults_to_five_seconds(self):
        env = self._smtp_env(SMTP_USER="new-user")
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(email_delivery._smtp_config()["timeout"], 5.0)

    @patch("app._dispatch_otp_direct")
    @patch("app.otp_core.create_otp_challenge")
    @patch("app.identity_auth_core.find_email_identity")
    @patch("app.identity_auth_core.reserve_request_limits", return_value=True)
    @patch("app.get_db_connection")
    @patch("app.trusted_auth_client_ip", return_value="203.0.113.9")
    @patch("app.auth_routes_ready", return_value=True)
    def test_signup_request_dispatches_immediately_without_worker_flag(
        self, auth_ready, client_ip, db_connection, reserve_limits,
        find_identity, create_challenge, dispatch,
    ):
        from unittest.mock import MagicMock

        connection = MagicMock()
        db_connection.return_value.__enter__.return_value = connection
        find_identity.return_value = {
            "user_id": "00000000-0000-0000-0000-000000000001",
            "user_status": "pending",
            "verified_at": None,
        }
        create_challenge.return_value = {
            "challenge_id": "00000000-0000-0000-0000-000000000002",
            "code": "12345678",
        }
        client = application.app.test_client()
        env = {
            "TERMS_POLICY_VERSION": "1.2",
            "PRIVACY_NOTICE_VERSION": "1.2",
        }
        with patch.dict(os.environ, env, clear=False), \
                patch("app._auth_pepper", return_value="test-pepper-value-0123456789-abcdef"), \
                patch("app.identity_lookup.hash_identity_lookup", return_value="identity-hash"), \
                patch("app.otp_email_outbox.enqueue"):
            response = client.post(
                "/api/v1/auth/signup/request",
                json={
                    "email": "user@example.test",
                    "terms_accepted": True,
                    "privacy_notice_acknowledged": True,
                },
            )

        self.assertEqual(response.status_code, 202)
        dispatch.assert_called_once_with("00000000-0000-0000-0000-000000000002")


if __name__ == "__main__":
    unittest.main()
