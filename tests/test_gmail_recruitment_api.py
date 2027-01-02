import os
import unittest
from unittest.mock import patch, Mock
from flask import Flask
from urllib.parse import urlsplit, parse_qs

import gmail_recruitment_api as gmail


class GmailRecruitmentClassificationTests(unittest.TestCase):
    def test_automated_senders_and_ats_are_not_replyable(self):
        self.assertTrue(gmail._automated("KAPPA <no-reply@example.com>", {}))
        self.assertTrue(gmail._automated("Hiring <jobs@greenhouse.io>", {}))
        self.assertTrue(gmail._automated("Recruiting <hr@example.com>", {"auto-submitted": "auto-generated"}))
        self.assertFalse(gmail._automated("Ana Recruiter <ana@company.com>", {"auto-submitted": "no"}))

    def test_interview_event_extracts_date_and_time(self):
        event = gmail._event("Sua entrevista será em 28/12/2026 às 14:30")
        self.assertEqual(event["date"], "28/12/2026")
        self.assertEqual(event["time"], "14:30")
        self.assertFalse(event["needs_confirmation"])

    def test_interview_without_time_requires_confirmation(self):
        event = gmail._event("Vamos marcar uma entrevista em breve")
        self.assertTrue(event["needs_confirmation"])

    def test_reply_sanitizer_removes_cpf_and_phone(self):
        result = gmail._sanitize_reply("Confirmo meu CPF 123.456.789-09 e telefone (21) 99999-1234.")
        self.assertNotIn("123.456.789-09", result)
        self.assertNotIn("99999-1234", result)


class GmailRecruitmentDraftRouteTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.db_factory = Mock(return_value=None)
        self.app.register_blueprint(gmail.create_gmail_recruitment_blueprint(self.db_factory))
        self.client = self.app.test_client()


    @patch.object(gmail, "_google_config", return_value=("client-id", "client-secret", "https://api.example.test/callback"))
    @patch.object(gmail, "_fernet")
    @patch.object(gmail, "_auth", return_value=("raw", "digest", "tenant", None))
    def test_oauth_start_marks_android_state_for_deep_link_callback(self, auth, fernet_factory, config):
        class FakeFernet:
            def encrypt(self, value):
                return b"encrypted-verifier"

        class FakeCursor:
            def __init__(self):
                self.calls = 0
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def execute(self, *args):
                self.calls += 1
            def fetchone(self):
                return ("user-id",) if self.calls == 1 else (True,)

        class FakeConnection:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def cursor(self):
                return FakeCursor()
            def commit(self):
                return None

        self.db_factory.side_effect = lambda: FakeConnection()
        fernet_factory.return_value = FakeFernet()
        response = self.client.post("/api/v1/gmail/recruitment/oauth/start", json={"client": "android"})
        self.assertEqual(response.status_code, 200)
        authorization = urlsplit(response.json["authorization_url"])
        state = parse_qs(authorization.query)["state"][0]
        self.assertTrue(state.startswith("m1_"))
        self.assertEqual(authorization.scheme, "https")
        self.assertEqual(authorization.netloc, "accounts.google.com")

    @patch.object(gmail, "_google_config", return_value=("client-id", "client-secret", gmail.GMAIL_RECRUITMENT_REDIRECT_URI))
    @patch.object(gmail, "_auth", return_value=("raw", "digest", "tenant", None))
    def test_oauth_start_requires_recent_authentication_before_creating_state(self, auth, config):
        captured = {"statements": []}

        class FakeCursor:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def execute(self, sql, params):
                captured["statements"].append(sql)
            def fetchone(self):
                return None

        class FakeConnection:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def cursor(self):
                return FakeCursor()
            def commit(self):
                return None

        self.db_factory.side_effect = lambda: FakeConnection()
        response = self.client.post("/api/v1/gmail/recruitment/oauth/start", json={"client": "android"})
        self.assertEqual(response.status_code, 428)
        self.assertEqual(response.json["status"], "reauth_required")
        self.assertIn("kappa_resolve_session_tenant_context", captured["statements"][0])
        self.assertEqual(len(captured["statements"]), 1)

    def test_mobile_oauth_denial_redirects_with_only_sanitized_error_flag(self):
        state = "m1_" + "A" * 43
        response = self.client.get("/api/v1/gmail/recruitment/oauth/callback",
            query_string={"state": state, "error": "access_denied"})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "kappa://oauth/gmail-recruitment?result=error")
        self.assertNotIn("access_denied", response.headers["Location"])
        self.assertNotIn(state, response.headers["Location"])

    def test_api_oauth_denial_keeps_safe_json_fallback(self):
        response = self.client.get("/api/v1/gmail/recruitment/oauth/callback",
            query_string={"state": "A" * 43, "error": "access_denied"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json["status"], "erro")
        self.assertNotIn("access_denied", response.get_data(as_text=True))

    @patch.object(gmail, "_google_config", return_value=("client-id", "client-secret", "https://api.example.test/callback"))
    @patch.object(gmail, "_post_form")
    @patch.object(gmail, "_google", return_value={"emailAddress": "user@example.test"})
    @patch.object(gmail, "_fernet")
    @patch.object(gmail, "_revoke_google_token")
    def test_mobile_oauth_success_redirects_only_after_connection_is_saved(
        self, revoke, fernet_factory, google, post_form, config
    ):
        class FakeFernet:
            def decrypt(self, value):
                return b"pkce-verifier"
            def encrypt(self, value):
                return b"encrypted-token"

        class FakeCursor:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def __init__(self):
                self.calls = 0
            def execute(self, *args):
                self.calls += 1
            def fetchone(self):
                return (b"encrypted-verifier",) if self.calls == 1 else (True,)

        class FakeConnection:
            def __init__(self, cursor):
                self.cur = cursor
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def cursor(self):
                return self.cur
            def commit(self):
                return None

        shared_cursor = FakeCursor()
        self.db_factory.side_effect = lambda: FakeConnection(shared_cursor)
        fernet_factory.return_value = FakeFernet()
        post_form.return_value = {
            "access_token": "opaque-access",
            "refresh_token": "opaque-refresh",
            "expires_in": 3600,
            "scope": " ".join(gmail.SCOPES),
        }
        state = "m1_" + "B" * 43
        response = self.client.get("/api/v1/gmail/recruitment/oauth/callback",
            query_string={"state": state, "code": "one-time-code"})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "kappa://oauth/gmail-recruitment?result=connected")
        self.assertNotIn("opaque-access", response.headers["Location"])
        self.assertNotIn("opaque-refresh", response.headers["Location"])
        self.assertEqual(post_form.call_count, 1)
        self.assertEqual(google.call_count, 1)
        revoke.assert_not_called()

    @patch.object(gmail, "_google")
    @patch.object(gmail, "_access_token", return_value="opaque-token")
    @patch.object(gmail, "_connection", return_value=("connection", "user@example.com", b"a", b"b", None))
    @patch.object(gmail, "_auth", return_value=("raw", "digest", "tenant", None))
    def test_create_reply_draft_creates_draft_without_sending(self, auth, connection, access, google):
        google.side_effect = [
            {"id": "message-1", "threadId": "thread-1", "payload": {"headers": [
                {"name": "From", "value": "Ana Recruiter <ana@company.com>"},
                {"name": "Subject", "value": "Entrevista"},
                {"name": "Message-ID", "value": "<msg-1>"},
            ]}},
            {"id": "draft-1", "message": {"threadId": "thread-1"}},
        ]
        response = self.client.post("/api/v1/gmail/create-reply-draft",
            json={"message_id": "message-1", "reply_text": "Olá, confirmo minha disponibilidade."})
        self.assertEqual(response.status_code, 201)
        self.assertFalse(response.json["sent"])
        self.assertTrue(response.json["requires_manual_review"])
        self.assertEqual(google.call_args_list[1].args[1].endswith("/drafts"), True)

    @patch.object(gmail, "_google")
    @patch.object(gmail, "_access_token", return_value="opaque-token")
    @patch.object(gmail, "_connection", return_value=("connection", "noreply@example.com", b"a", b"b", None))
    @patch.object(gmail, "_auth", return_value=("raw", "digest", "tenant", None))
    def test_automated_sender_cannot_receive_reply_draft(self, auth, connection, access, google):
        google.return_value = {"id": "message-1", "threadId": "thread-1", "payload": {"headers": [
            {"name": "From", "value": "No Reply <noreply@example.com>"},
            {"name": "Subject", "value": "Atualização"},
        ]}}
        response = self.client.post("/api/v1/gmail/create-reply-draft",
            json={"message_id": "message-1", "reply_text": "Obrigado."})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(google.call_count, 1)


    @patch.object(gmail, "_auth", return_value=("raw", "digest", "tenant", None))
    def test_record_consent_calls_schema_qualified_runtime_routine(self, auth):
        from datetime import datetime, timezone

        captured = {}

        class FakeCursor:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def execute(self, sql, params):
                captured["sql"] = sql
                captured["params"] = params
            def fetchone(self):
                return ("granted", "gmail-recruitment-draft-v1", 1, datetime.now(timezone.utc))

        class FakeConnection:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def cursor(self):
                return FakeCursor()
            def commit(self):
                return None

        self.db_factory.side_effect = lambda: FakeConnection()
        response = self.client.post(
            "/api/v1/gmail/recruitment/consent",
            json={"decision": "granted"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "kappa_app.kappa_record_gmail_recruitment_draft_consent_for_session",
            captured["sql"],
        )
        self.assertEqual(captured["params"], ("digest", "tenant", "granted"))
        self.assertTrue(response.json["draft_only"])


class GmailOAuthConfigurationTests(unittest.TestCase):
    def test_google_config_accepts_legacy_oauth_aliases_and_trims_values(self):
        with patch.dict(os.environ, {
            "GOOGLE_CLIENT_ID": "   ",
            "GOOGLE_OAUTH_CLIENT_ID": " legacy-client ",
            "GOOGLE_CLIENT_SECRET": "",
            "GOOGLE_OAUTH_CLIENT_SECRET": " legacy-secret ",
            "GOOGLE_GMAIL_RECRUITMENT_REDIRECT_URI": "  ",
        }, clear=True):
            self.assertEqual(gmail._google_config(), (
                "legacy-client",
                "legacy-secret",
                gmail.GMAIL_RECRUITMENT_REDIRECT_URI,
            ))

    def test_google_config_prefers_primary_names_and_trims_redirect(self):
        with patch.dict(os.environ, {
            "GOOGLE_CLIENT_ID": " primary-client ",
            "GOOGLE_OAUTH_CLIENT_ID": "legacy-client",
            "GOOGLE_CLIENT_SECRET": " primary-secret ",
            "GOOGLE_OAUTH_CLIENT_SECRET": "legacy-secret",
            "GOOGLE_GMAIL_RECRUITMENT_REDIRECT_URI": (
                "  " + gmail.GMAIL_RECRUITMENT_REDIRECT_URI + "  "
            ),
        }, clear=True):
            self.assertEqual(gmail._google_config(), (
                "primary-client",
                "primary-secret",
                gmail.GMAIL_RECRUITMENT_REDIRECT_URI,
            ))

    def test_oauth_start_logs_structured_reason_when_configuration_fails(self):
        app = Flask(__name__)
        app.register_blueprint(gmail.create_gmail_recruitment_blueprint(Mock()))
        client = app.test_client()
        with patch.object(gmail, "_auth", return_value=("raw", "digest", "tenant", None)), \
             patch.object(gmail, "_google_config", side_effect=RuntimeError("google_oauth_credentials_unavailable")), \
             self.assertLogs(gmail.logger, level="ERROR") as captured:
            response = client.post("/api/v1/gmail/recruitment/oauth/start", json={"client": "android"})
        self.assertEqual(response.status_code, 503)
        self.assertIn('"provider": "gmail_recruitment"', captured.output[0])
        self.assertIn("google_oauth_credentials_unavailable", captured.output[0])

if __name__ == "__main__":
    unittest.main()
