import hashlib
import json
import os
import unittest
import urllib.parse
from unittest.mock import MagicMock, patch

from flask import Flask

import linkedin_oauth


class LinkedInCustomerOAuthAdapterTests(unittest.TestCase):
    def setUp(self):
        self._oauth_flag_patcher = patch.dict(
            os.environ, {"LINKEDIN_OAUTH_CONNECTIONS_ENABLED": "true"}, clear=False
        )
        self._oauth_flag_patcher.start()
        self.addCleanup(self._oauth_flag_patcher.stop)

    @classmethod
    def setUpClass(cls):
        app = Flask(__name__)
        app.register_blueprint(linkedin_oauth.linkedin_oauth_bp)
        cls.client = app.test_client()

    def test_linkedin_oauth_connections_default_to_disabled(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(linkedin_oauth._linkedin_oauth_connections_enabled())

    def test_start_stays_disabled_without_touching_session_or_database(self):
        with patch.dict(os.environ, {"LINKEDIN_OAUTH_CONNECTIONS_ENABLED": "false"}, clear=False), \
             patch.object(linkedin_oauth, "_bearer_and_tenant") as auth, \
             patch.object(linkedin_oauth, "_db_connection") as db:
            response = self.client.post("/api/v1/linkedin/oauth/start")

        self.assertEqual(response.status_code, 403)
        auth.assert_not_called()
        db.assert_not_called()

    def test_disabled_callback_consumes_state_without_provider_exchange(self):
        state = "S" * 48
        connection = MagicMock()
        connection.__enter__.return_value = connection
        cursor = MagicMock()
        cursor.fetchone.return_value = (True,)
        connection.cursor.return_value.__enter__.return_value = cursor
        with patch.dict(os.environ, {"LINKEDIN_OAUTH_CONNECTIONS_ENABLED": "false"}, clear=False), \
             patch.object(linkedin_oauth, "_db_connection", return_value=connection), \
             patch.object(linkedin_oauth, "_post_form") as provider:
            response = self.client.get(
                "/api/v1/linkedin/oauth/callback?state=" + state + "&code=authorization-code"
            )

        self.assertEqual(response.status_code, 403)
        cursor.execute.assert_called_once()
        self.assertIn(
            "kappa_consume_linkedin_oauth_state_denial",
            cursor.execute.call_args.args[0],
        )
        connection.commit.assert_called_once()
        provider.assert_not_called()

    def test_start_requires_bearer_session_and_tenant(self):
        response = self.client.post("/api/v1/linkedin/oauth/start")
        self.assertEqual(response.status_code, 401)

    def test_start_rejects_without_server_recorded_linkedin_consent(self):
        connection = MagicMock()
        connection.__enter__.return_value = connection
        cursor = MagicMock()
        cursor.fetchone.return_value = (False,)
        connection.cursor.return_value.__enter__.return_value = cursor
        with patch.object(linkedin_oauth, "_bearer_and_tenant",
                          return_value=("valid-session-token", "22222222-2222-4222-8222-222222222222")), \
             patch.object(linkedin_oauth, "_required_config",
                          return_value=("client-id", "client-secret",
                                        "https://automacao-murici.onrender.com/api/v1/linkedin/oauth/callback")), \
             patch.object(linkedin_oauth, "_db_connection", return_value=connection):
            response = self.client.post("/api/v1/linkedin/oauth/start")
        self.assertEqual(response.status_code, 428)
        cursor.execute.assert_called_once()
        self.assertIn(
            "kappa_linkedin_publish_consent_is_granted_for_session",
            cursor.execute.call_args.args[0],
        )
        connection.commit.assert_not_called()

    def test_start_returns_authorization_url_for_android_custom_tabs(self):
        connection = MagicMock()
        connection.__enter__.return_value = connection
        cursor = MagicMock()
        cursor.fetchone.return_value = (True,)
        connection.cursor.return_value.__enter__.return_value = cursor
        with patch.object(linkedin_oauth, "_bearer_and_tenant",
                          return_value=("valid-session-token", "22222222-2222-4222-8222-222222222222")), \
             patch.object(linkedin_oauth, "_required_config",
                          return_value=("client-id", "client-secret",
                                        "https://automacao-murici.onrender.com/api/v1/linkedin/oauth/callback")), \
             patch.object(linkedin_oauth, "_db_connection", return_value=connection), \
             patch.object(linkedin_oauth.secrets, "token_urlsafe", return_value="S" * 48):
            response = self.client.post("/api/v1/linkedin/oauth/start")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(cursor.execute.call_count, 2)
        first_statement = cursor.execute.call_args_list[0].args[0]
        second_statement = cursor.execute.call_args_list[1].args[0]
        self.assertIn("kappa_linkedin_publish_consent_is_granted_for_session", first_statement)
        self.assertIn("kappa_create_linkedin_oauth_state_for_session", second_statement)
        payload = response.get_json()
        self.assertEqual(payload["status"], "authorization_required")
        self.assertEqual(payload["purpose"], "linkedin_publish")
        self.assertEqual(
            set(payload["scopes"]),
            {"openid", "w_member_social"},
        )
        parsed = urllib.parse.urlsplit(payload["authorization_url"])
        self.assertEqual(parsed.scheme, "https")
        self.assertEqual(parsed.netloc, "www.linkedin.com")
        params = urllib.parse.parse_qs(parsed.query, strict_parsing=True)
        self.assertEqual(
            params["redirect_uri"],
            ["https://automacao-murici.onrender.com/api/v1/linkedin/oauth/callback"],
        )
        self.assertEqual(params["state"], ["S" * 48])
        self.assertNotIn("client-secret", response.get_data(as_text=True))


    def test_start_maps_recent_authentication_guard_to_reauthentication_required(self):
        connection = MagicMock()
        connection.__enter__.return_value = connection
        cursor = MagicMock()
        database_error = RuntimeError("Active recently authenticated session and tenant membership required")
        database_error.diag = type("Diagnostic", (), {
            "message_primary": "Active recently authenticated session and tenant membership required"
        })()
        cursor.fetchone.return_value = (True,)
        cursor.execute.side_effect = [None, database_error]
        connection.cursor.return_value.__enter__.return_value = cursor
        with patch.object(linkedin_oauth, "_bearer_and_tenant",
                          return_value=("valid-session-token", "22222222-2222-4222-8222-222222222222")), \\
             patch.object(linkedin_oauth, "_required_config",
                          return_value=("client-id", "client-secret", linkedin_oauth.CUSTOMER_REDIRECT_URI)), \\
             patch.object(linkedin_oauth, "_db_connection", return_value=connection):
            response = self.client.post("/api/v1/linkedin/oauth/start")
        self.assertEqual(response.status_code, 428)
        self.assertIn("código OTP", response.json["mensagem"])
        self.assertEqual(cursor.execute.call_count, 2)
        connection.commit.assert_not_called()

    def test_required_config_accepts_trimmed_redirect_alias_and_credentials(self):
        with patch.dict(os.environ, {
            "LINKEDIN_CLIENT_ID": " client-id ",
            "LINKEDIN_CLIENT_SECRET": " client-secret ",
            "LINKEDIN_CUSTOMER_REDIRECT_URI": " ",
            "LINKEDIN_REDIRECT_URI": "  " + linkedin_oauth.CUSTOMER_REDIRECT_URI + "  ",
        }, clear=True):
            self.assertEqual(linkedin_oauth._required_config(), (
                "client-id", "client-secret", linkedin_oauth.CUSTOMER_REDIRECT_URI
            ))

    def test_required_config_uses_canonical_redirect_when_environment_values_are_blank(self):
        with patch.dict(os.environ, {
            "LINKEDIN_CLIENT_ID": "client-id",
            "LINKEDIN_CLIENT_SECRET": "client-secret",
            "LINKEDIN_CUSTOMER_REDIRECT_URI": "  ",
            "LINKEDIN_REDIRECT_URI": "   ",
        }, clear=True):
            self.assertEqual(linkedin_oauth._required_config(), (
                "client-id", "client-secret", linkedin_oauth.CUSTOMER_REDIRECT_URI
            ))

    def test_start_logs_structured_reason_when_database_start_fails(self):
        with patch.object(linkedin_oauth, "_bearer_and_tenant",
                          return_value=("valid-session-token", "22222222-2222-4222-8222-222222222222")), \
             patch.object(linkedin_oauth, "_required_config",
                          return_value=("client-id", "client-secret", linkedin_oauth.CUSTOMER_REDIRECT_URI)), \
             patch.object(linkedin_oauth, "_db_connection",
                          side_effect=RuntimeError("kappa_runtime_membership_missing")), \
             self.assertLogs(linkedin_oauth.logger, level="ERROR") as captured:
            response = self.client.post("/api/v1/linkedin/oauth/start")
        self.assertEqual(response.status_code, 503)
        self.assertIn('"provider": "linkedin"', captured.output[0])
        self.assertIn("kappa_runtime_membership_missing", captured.output[0])

    def test_callback_rejects_invalid_state_before_provider_exchange(self):
        with patch.object(linkedin_oauth, "_post_form") as provider:
            response = self.client.get("/api/v1/linkedin/oauth/callback?state=bad&code=code")
        self.assertEqual(response.status_code, 400)
        provider.assert_not_called()

    def test_all_oauth_responses_have_private_browser_security_headers(self):
        responses = (
            self.client.post("/api/v1/linkedin/oauth/start"),
            self.client.get("/api/v1/linkedin/oauth/callback?state=bad&code=code"),
            self.client.post("/api/v1/linkedin/oauth/complete", json={}),
            self.client.get("/api/v1/linkedin/oauth/status"),
            self.client.post("/api/v1/linkedin/oauth/revoke", json={}),
        )
        for response in responses:
            with self.subTest(path=response.request.path):
                self.assertEqual(response.headers.get("Cache-Control"), "no-store")
                self.assertEqual(response.headers.get("Pragma"), "no-cache")
                self.assertEqual(response.headers.get("Referrer-Policy"), "no-referrer")
                self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
                self.assertEqual(
                    response.headers.get("Content-Security-Policy"),
                    "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
                )

    def test_callback_denial_consumes_state_and_returns_fragment_only_app_link(self):
        state = "S" * 48
        connection = MagicMock()
        connection.__enter__.return_value = connection
        cursor = MagicMock()
        cursor.fetchone.return_value = (True,)
        connection.cursor.return_value.__enter__.return_value = cursor
        with patch.object(linkedin_oauth, "_db_connection", return_value=connection):
            response = self.client.get(
                "/api/v1/linkedin/oauth/callback?state=" + state + "&error=access_denied"
            )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")
        location = response.headers["Location"]
        self.assertEqual(location.split("#", 1)[0], linkedin_oauth.APP_LINK_RETURN_URI)
        self.assertNotIn("?", location)
        values = urllib.parse.parse_qs(location.split("#", 1)[1], strict_parsing=True)
        self.assertEqual(values["provider"], ["linkedin"])
        self.assertEqual(values["purpose"], ["linkedin_publish"])
        self.assertEqual(values["result"], ["denied"])
        self.assertNotIn("ticket", values)
        self.assertNotIn("access_denied", location)
        cursor.execute.assert_called_once()
        statement, params = cursor.execute.call_args.args
        self.assertIn("kappa_consume_linkedin_oauth_state_denial", statement)
        self.assertEqual(params, (linkedin_oauth._sha256_hex(state),))
        connection.commit.assert_called_once()

    def test_callback_denial_rejects_expired_or_replayed_state(self):
        connection = MagicMock()
        connection.__enter__.return_value = connection
        cursor = MagicMock()
        cursor.fetchone.return_value = (False,)
        connection.cursor.return_value.__enter__.return_value = cursor
        with patch.object(linkedin_oauth, "_db_connection", return_value=connection):
            response = self.client.get(
                "/api/v1/linkedin/oauth/callback?state=" + "S" * 48 + "&error=access_denied"
            )
        self.assertEqual(response.status_code, 403)
        self.assertIsNone(response.headers.get("Location"))
        connection.commit.assert_called_once()

    def test_callback_error_responses_set_no_referrer_policy(self):
        responses = (
            self.client.get("/api/v1/linkedin/oauth/callback?state=bad&code=code"),
            self.client.get("/api/v1/linkedin/oauth/callback?state=valid_state_123456789012345678901234567890123456&error=access_denied"),
        )
        for response in responses:
            self.assertEqual(response.headers.get("Referrer-Policy"), "no-referrer")

    @patch.dict(os.environ, {
        "LINKEDIN_CLIENT_ID": "client-id",
        "LINKEDIN_CLIENT_SECRET": "client-secret",
        "LINKEDIN_CUSTOMER_REDIRECT_URI": "https://automacao-murici.onrender.com/api/v1/linkedin/oauth/callback",
    }, clear=False)
    def test_callback_success_response_sets_no_referrer_policy(self):
        connections = []
        for result in ((True,), (True,)):
            connection = MagicMock()
            connection.__enter__.return_value = connection
            cursor = MagicMock()
            cursor.fetchone.return_value = result
            connection.cursor.return_value.__enter__.return_value = cursor
            connections.append(connection)
        cipher = MagicMock()
        cipher.encrypt.return_value = b"encrypted-token"
        with patch.object(linkedin_oauth, "_db_connection", side_effect=connections), patch.object(linkedin_oauth, "_post_form", return_value={"access_token": "opaque-token", "expires_in": 3600}), patch.object(linkedin_oauth, "_introspect_and_validate", return_value=linkedin_oauth.PUBLISHING_SCOPES), patch.object(linkedin_oauth, "_get_userinfo", return_value=("member-subject", "LinkedIn member")), patch.object(linkedin_oauth, "_fernet", return_value=cipher), patch.object(linkedin_oauth.secrets, "token_hex", return_value="a" * 64):
            response = self.client.get(
                "/api/v1/linkedin/oauth/callback?state=" + "S" * 48 + "&code=valid-code"
            )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers.get("Referrer-Policy"), "no-referrer")
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")
        location = response.headers["Location"]
        self.assertTrue(location.startswith(linkedin_oauth.APP_LINK_RETURN_URI + "#"))
        self.assertNotIn("?", location)
        self.assertNotIn("valid-code", location)
        self.assertNotIn("opaque-token", location)
        fragment = location.split("#", 1)[1]
        values = urllib.parse.parse_qs(fragment, strict_parsing=True)
        self.assertEqual(values["provider"], ["linkedin"])
        self.assertEqual(values["purpose"], ["linkedin_publish"])
        self.assertEqual(values["result"], ["connected"])
        self.assertEqual(values["ticket"], ["a" * 64])
        completion_cursor = connections[1].cursor.return_value.__enter__.return_value
        completion_cursor.execute.assert_called_once()
        sql_statement, sql_parameters = completion_cursor.execute.call_args.args
        self.assertIn("kappa_complete_linkedin_oauth_for_state", sql_statement)
        self.assertEqual(
            sql_parameters[3],
            hashlib.sha256(b"member-subject").hexdigest(),
        )
        self.assertEqual(sql_parameters[4], "LinkedIn member")
        self.assertEqual(sql_parameters[-1], linkedin_oauth.TICKET_TTL_SECONDS)
        self.assertEqual(linkedin_oauth.TICKET_TTL_SECONDS, 600)
        self.assertNotIn("access_token", response.get_data(as_text=True))


    def test_asset_links_requires_valid_public_certificate_fingerprints(self):
        with patch.dict(os.environ, {"ANDROID_APP_LINK_SHA256_CERT_FINGERPRINTS": ""}, clear=False):
            response = self.client.get("/.well-known/assetlinks.json")
            self.assertEqual(response.status_code, 503)
        fingerprint = "e0843e83efca2b32af4a7a13b39a04d9d69357b62b09a421cac1901df5fb1929"
        with patch.dict(os.environ, {"ANDROID_APP_LINK_SHA256_CERT_FINGERPRINTS": fingerprint}, clear=False):
            response = self.client.get("/.well-known/assetlinks.json")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("Content-Type"), "application/json")
        payload = response.get_json()
        self.assertEqual(payload[0]["target"]["package_name"], "com.murici.careerintelligence")
        self.assertEqual(
            payload[0]["target"]["sha256_cert_fingerprints"],
            [":".join(fingerprint[i:i + 2].upper() for i in range(0, 64, 2))],
        )

    def test_asset_links_rejects_malformed_fingerprint(self):
        with patch.dict(os.environ, {"ANDROID_APP_LINK_SHA256_CERT_FINGERPRINTS": "not-a-fingerprint"}, clear=False):
            response = self.client.get("/.well-known/assetlinks.json")
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("not-a-fingerprint", response.get_data(as_text=True))

    def test_asset_links_splits_multiple_fingerprints_on_whitespace(self):
        first = "a" * 64
        second = "b" * 64
        with patch.dict(
            os.environ,
            {"ANDROID_APP_LINK_SHA256_CERT_FINGERPRINTS": f"{first}  {second}"},
            clear=False,
        ):
            response = self.client.get("/.well-known/assetlinks.json")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(
            payload[0]["target"]["sha256_cert_fingerprints"],
            [
                ":".join(first[i:i + 2].upper() for i in range(0, 64, 2)),
                ":".join(second[i:i + 2].upper() for i in range(0, 64, 2)),
            ],
        )

    def test_app_link_fallback_does_not_render_or_reflect_ticket(self):
        response = self.client.get("/kappa/linkedin/oauth/return#ticket=private-ticket")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("Content-Security-Policy"),
                         "default-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        self.assertNotIn("private-ticket", response.get_data(as_text=True))
        self.assertNotIn("script", response.get_data(as_text=True).lower())

    def test_userinfo_discards_all_profile_claims_and_keeps_only_subject(self):
        import io

        payload = json.dumps({
            "sub": "stable-member-subject",
            "name": "Private Member Name",
            "email": "private@example.test",
            "picture": "https://example.test/photo.jpg",
            "headline": "Private headline",
        }).encode("utf-8")
        with patch.object(linkedin_oauth, "open_no_redirect", return_value=io.BytesIO(payload)):
            self.assertEqual(
                linkedin_oauth._get_userinfo("opaque-access-token"),
                ("stable-member-subject", "LinkedIn member"),
            )

    def test_oauth_provider_json_responses_are_size_bounded(self):
        import io

        oversized = io.BytesIO(b"x" * (linkedin_oauth.MAX_PROVIDER_JSON_BYTES + 1))
        with patch.object(linkedin_oauth, "open_no_redirect", return_value=oversized):
            with self.assertRaisesRegex(ValueError, "size limit"):
                linkedin_oauth._post_form(linkedin_oauth.TOKEN_URL, {"grant_type": "authorization_code"})

        oversized_userinfo = io.BytesIO(b"x" * (linkedin_oauth.MAX_PROVIDER_JSON_BYTES + 1))
        with patch.object(linkedin_oauth, "open_no_redirect", return_value=oversized_userinfo):
            with self.assertRaisesRegex(ValueError, "size limit"):
                linkedin_oauth._get_userinfo("opaque-access-token")

    def test_oauth_provider_redirects_fail_closed_without_exposing_response_body(self):
        import io
        import urllib.error

        redirect = urllib.error.HTTPError(
            "https://www.linkedin.com/oauth/v2/accessToken", 302, "redirect",
            {"Location": "https://attacker.example/collect"}, io.BytesIO(b"secret response"),
        )
        with patch.object(linkedin_oauth, "open_no_redirect", side_effect=redirect):
            with self.assertRaisesRegex(RuntimeError, "HTTP 302") as raised:
                linkedin_oauth._post_form(linkedin_oauth.TOKEN_URL, {"client_secret": "secret"})
            self.assertNotIn("secret response", str(raised.exception))

            with self.assertRaisesRegex(RuntimeError, "HTTP 302") as raised:
                linkedin_oauth._get_userinfo("opaque-access-token")
            self.assertNotIn("secret response", str(raised.exception))

    def test_status_does_not_disclose_stable_provider_member_identifier(self):
        connection = MagicMock()
        connection.__enter__.return_value = connection
        cursor = MagicMock()
        cursor.fetchall.return_value = [(
            "11111111-1111-4111-8111-111111111111",
            "provider-stable-member-id",
            "LinkedIn member",
            ["openid", "w_member_social"],
            "active",
            None,
            None,
            None,
        )]
        connection.cursor.return_value.__enter__.return_value = cursor
        with patch.object(linkedin_oauth, "_bearer_and_tenant", return_value=("valid-session-token", "22222222-2222-4222-8222-222222222222")), \
             patch.object(linkedin_oauth, "_session_hash", return_value="a" * 64), \
             patch.object(linkedin_oauth, "_db_connection", return_value=connection):
            response = self.client.get("/api/v1/linkedin/oauth/status")

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["connections"][0]["account_label"], "LinkedIn member")
        self.assertNotIn("external_account_id", payload["connections"][0])
        self.assertNotIn("provider-stable-member-id", response.get_data(as_text=True))
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")

    def test_completion_status_and_revocation_require_bearer(self):
        self.assertEqual(
            self.client.post("/api/v1/linkedin/oauth/complete", json={}).status_code,
            401,
        )
        self.assertEqual(
            self.client.get("/api/v1/linkedin/oauth/status").status_code,
            401,
        )
        self.assertEqual(
            self.client.post("/api/v1/linkedin/oauth/revoke", json={}).status_code,
            401,
        )

    @patch.dict(os.environ, {
        "LINKEDIN_CLIENT_ID": "client-id",
        "LINKEDIN_CLIENT_SECRET": "client-secret",
        "LINKEDIN_CUSTOMER_REDIRECT_URI": "https://automacao-murici.onrender.com/api/v1/linkedin/oauth/callback",
    }, clear=False)
    @patch.object(linkedin_oauth, "_post_form")
    def test_introspection_accepts_exact_scope_set_and_optional_status(self, post_form):
        post_form.return_value = {
            "active": True,
            "scope": "w_member_social,openid",
        }
        scopes = linkedin_oauth._introspect_and_validate("opaque-access-token", "client-id", "client-secret")
        self.assertEqual(scopes, linkedin_oauth.PUBLISHING_SCOPES)

    @patch.object(linkedin_oauth, "_post_form")
    def test_introspection_rejects_inactive_token_or_scope_escalation(self, post_form):
        post_form.return_value = {
            "active": False,
            "status": "revoked",
            "scope": "openid,w_member_social",
        }
        with self.assertRaises(ValueError):
            linkedin_oauth._introspect_and_validate("opaque-access-token", "client-id", "client-secret")
        post_form.return_value = {
            "active": True,
            "status": "active",
            "scope": "openid,w_member_social,rw_organization_admin",
        }
        with self.assertRaises(ValueError):
            linkedin_oauth._introspect_and_validate("opaque-access-token", "client-id", "client-secret")

    @patch.object(linkedin_oauth, "_post_form")
    def test_introspection_rejects_unrequested_profile_and_email_scopes(self, post_form):
        for extra_scope in ("profile", "email"):
            with self.subTest(extra_scope=extra_scope):
                post_form.return_value = {
                    "active": True,
                    "status": "active",
                    "scope": f"openid,w_member_social,{extra_scope}",
                }
                with self.assertRaisesRegex(ValueError, "scopes"):
                    linkedin_oauth._introspect_and_validate(
                        "opaque-access-token", "client-id", "client-secret"
                    )

    @patch.dict(os.environ, {
        "LINKEDIN_CLIENT_ID": "client-id",
        "LINKEDIN_CLIENT_SECRET": "client-secret",
        "LINKEDIN_CUSTOMER_REDIRECT_URI": "http://insecure.example/callback",
    }, clear=False)
    @patch.dict(os.environ, {
        "LINKEDIN_CLIENT_ID": "client-id",
        "LINKEDIN_CLIENT_SECRET": "client-secret",
        "LINKEDIN_CUSTOMER_REDIRECT_URI": "https://attacker.example/api/v1/linkedin/oauth/callback",
    }, clear=False)
    def test_customer_redirect_uri_must_match_canonical_host_and_path(self):
        with self.assertRaisesRegex(RuntimeError, "canonical HTTPS callback"):
            linkedin_oauth._required_config()

    @patch.dict(os.environ, {
        "LINKEDIN_CLIENT_ID": "client-id",
        "LINKEDIN_CLIENT_SECRET": "client-secret",
    }, clear=True)
    def test_customer_redirect_uri_defaults_to_canonical_without_extra_render_variable(self):
        self.assertEqual(
            linkedin_oauth._required_config(),
            (
                "client-id",
                "client-secret",
                "https://automacao-murici.onrender.com/api/v1/linkedin/oauth/callback",
            ),
        )

    def test_customer_redirect_uri_must_be_https(self):
        with self.assertRaises(RuntimeError):
            linkedin_oauth._required_config()


if __name__ == "__main__":
    unittest.main()
