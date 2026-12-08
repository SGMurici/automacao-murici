import hashlib
import os
import unittest
import urllib.parse
from unittest.mock import Mock, patch

from cryptography.fernet import Fernet
from flask import Flask

import gmail_oauth


class FakeCursor:
    def __init__(self, fetchone_values=(), fetchall_values=()):
        self.fetchone_values = list(fetchone_values)
        self.fetchall_values = list(fetchall_values)
        self.calls = []

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def execute(self, query, params=None):
        self.calls.append((query, params))

    def fetchone(self):
        return self.fetchone_values.pop(0) if self.fetchone_values else None

    def fetchall(self):
        return self.fetchall_values.pop(0) if self.fetchall_values else []


class FakeConnection:
    def __init__(self, cursor):
        self.fake_cursor = cursor
        self.committed = False

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def cursor(self):
        return self.fake_cursor

    def commit(self):
        self.committed = True


class GmailOAuthAdapterTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.register_blueprint(gmail_oauth.gmail_oauth_bp)
        self.app.config.update(TESTING=True)
        self.client = self.app.test_client()
        self.key = Fernet.generate_key().decode("ascii")
        self.env = patch.dict(os.environ, {
            "TOKEN_ENCRYPTION_KEY": self.key,
            "GOOGLE_CLIENT_ID": "client-id",
            "GOOGLE_CLIENT_SECRET": "client-secret",
            "GOOGLE_GMAIL_REDIRECT_URI": "https://example.test/api/v1/gmail/oauth/callback",
            "DATABASE_URL": "postgresql://unused",
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        self.raw_session = "s" * 48
        self.tenant = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        self.headers = {
            "Authorization": "Bearer " + self.raw_session,
            "X-Tenant-ID": self.tenant,
        }

    def test_start_requires_bearer_and_tenant(self):
        response = self.client.post("/api/v1/gmail/oauth/start")
        self.assertEqual(response.status_code, 401)

        response = self.client.post(
            "/api/v1/gmail/oauth/start",
            headers={"Authorization": "Bearer " + self.raw_session, "X-Tenant-ID": "not-a-uuid"},
        )
        self.assertEqual(response.status_code, 401)

    def test_start_creates_session_bound_state_and_pkce_challenge(self):
        cursor = FakeCursor(fetchone_values=[(True,)])
        conn = FakeConnection(cursor)
        with patch.object(gmail_oauth, "_db_connection", return_value=conn), \
             patch.object(gmail_oauth.secrets, "token_urlsafe", side_effect=["x" * 43, "v" * 86]):
            response = self.client.post("/api/v1/gmail/oauth/start", headers=self.headers)

        self.assertEqual(response.status_code, 302)
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(response.location).query)
        self.assertEqual(query["scope"], [gmail_oauth.GMAIL_SCOPE])
        self.assertEqual(query["state"], ["x" * 43])
        self.assertEqual(query["code_challenge_method"], ["S256"])
        self.assertNotEqual(query["code_challenge"], ["v" * 86])
        statement, params = cursor.calls[0]
        self.assertIn("kappa_create_google_gmail_oauth_state_for_session", statement)
        self.assertEqual(params[0], hashlib.sha256(self.raw_session.encode()).hexdigest())
        self.assertEqual(params[1], __import__("uuid").UUID(self.tenant))
        self.assertEqual(params[2], hashlib.sha256(("x" * 43).encode()).hexdigest())
        self.assertNotEqual(params[3], ("v" * 86).encode())
        self.assertTrue(conn.committed)

    def test_callback_rejects_invalid_state_and_provider_denial(self):
        invalid = self.client.get("/api/v1/gmail/oauth/callback?state=short&code=code")
        self.assertEqual(invalid.status_code, 400)
        denied = self.client.get(
            "/api/v1/gmail/oauth/callback?state=" + ("a" * 43) + "&error=access_denied"
        )
        self.assertEqual(denied.status_code, 400)

    def test_callback_rejects_consumed_or_unknown_state_before_token_exchange(self):
        cursor = FakeCursor(fetchone_values=[None])
        conn = FakeConnection(cursor)
        with patch.object(gmail_oauth, "_db_connection", return_value=conn), \
             patch.object(gmail_oauth, "_google_post_form") as exchange:
            response = self.client.get(
                "/api/v1/gmail/oauth/callback?state=" + ("a" * 43) + "&code=authorization-code"
            )
        self.assertEqual(response.status_code, 403)
        exchange.assert_not_called()

    def test_callback_requires_exact_readonly_scope_and_refresh_token(self):
        verifier_cipher = Fernet(self.key.encode()).encrypt(b"pkce-verifier")
        read_conn = FakeConnection(FakeCursor(fetchone_values=[(verifier_cipher,)]))
        with patch.object(gmail_oauth, "_db_connection", return_value=read_conn), \
             patch.object(gmail_oauth, "_google_post_form", return_value={
                 "access_token": "access", "refresh_token": "refresh",
                 "expires_in": 3600, "scope": gmail_oauth.GMAIL_SCOPE + " https://www.googleapis.com/auth/gmail.modify",
             }), \
             patch.object(gmail_oauth, "_gmail_profile") as profile, \
             patch.object(gmail_oauth, "_revoke_google_authorization_token") as revoke:
            response = self.client.get(
                "/api/v1/gmail/oauth/callback?state=" + ("a" * 43) + "&code=authorization-code"
            )
        self.assertEqual(response.status_code, 400)
        profile.assert_not_called()
        revoke.assert_called_once_with("refresh")

    def test_callback_revokes_refresh_grant_when_access_token_is_missing(self):
        verifier_cipher = Fernet(self.key.encode()).encrypt(b"pkce-verifier")
        read_conn = FakeConnection(FakeCursor(fetchone_values=[(verifier_cipher,)]))
        with patch.object(gmail_oauth, "_db_connection", return_value=read_conn), \
             patch.object(gmail_oauth, "_google_post_form", return_value={
                 "refresh_token": "ephemeral-refresh",
                 "expires_in": 3600, "scope": gmail_oauth.GMAIL_SCOPE,
             }), \
             patch.object(gmail_oauth, "_gmail_profile") as profile, \
             patch.object(gmail_oauth, "_revoke_google_authorization_token") as revoke:
            response = self.client.get(
                "/api/v1/gmail/oauth/callback?state=" + ("k" * 43) + "&code=authorization-code"
            )
        self.assertEqual(response.status_code, 400)
        profile.assert_not_called()
        revoke.assert_called_once_with("ephemeral-refresh")

    def test_callback_reports_manual_cleanup_when_out_of_scope_grant_cannot_be_revoked(self):
        verifier_cipher = Fernet(self.key.encode()).encrypt(b"pkce-verifier")
        read_conn = FakeConnection(FakeCursor(fetchone_values=[(verifier_cipher,)]))
        with patch.object(gmail_oauth, "_db_connection", return_value=read_conn), \
             patch.object(gmail_oauth, "_google_post_form", return_value={
                 "access_token": "ephemeral-access", "refresh_token": "ephemeral-refresh",
                 "expires_in": 3600, "scope": gmail_oauth.GMAIL_SCOPE + " https://www.googleapis.com/auth/gmail.modify",
             }), \
             patch.object(gmail_oauth, "_gmail_profile") as profile, \
             patch.object(
                 gmail_oauth, "_revoke_google_authorization_token",
                 side_effect=RuntimeError("synthetic provider failure"),
             ) as revoke:
            response = self.client.get(
                "/api/v1/gmail/oauth/callback?state=" + ("g" * 43) + "&code=authorization-code"
            )
        self.assertEqual(response.status_code, 502)
        self.assertIn("revogação do token temporário não foi confirmada", response.get_json()["mensagem"])
        profile.assert_not_called()
        revoke.assert_called_once_with("ephemeral-refresh")

    def test_callback_revokes_google_grant_when_persistence_fails_before_commit(self):
        verifier_cipher = Fernet(self.key.encode()).encrypt(b"pkce-verifier")
        read_conn = FakeConnection(FakeCursor(fetchone_values=[(verifier_cipher,)]))

        class FailingCursor(FakeCursor):
            def execute(self, query, params=None):
                raise RuntimeError("synthetic database failure before commit")

        write_conn = FakeConnection(FailingCursor())
        with patch.object(gmail_oauth, "_db_connection", side_effect=[read_conn, write_conn]), \
             patch.object(gmail_oauth, "_google_post_form", return_value={
                 "access_token": "ephemeral-access", "refresh_token": "ephemeral-refresh",
                 "expires_in": 3600, "scope": gmail_oauth.GMAIL_SCOPE,
             }), \
             patch.object(gmail_oauth, "_gmail_profile", return_value="customer@example.com"), \
             patch.object(gmail_oauth, "_revoke_google_authorization_token") as revoke:
            response = self.client.get(
                "/api/v1/gmail/oauth/callback?state=" + ("h" * 43) + "&code=authorization-code"
            )
        self.assertEqual(response.status_code, 503)
        self.assertIn("grant temporário do Google foi revogado", response.get_json()["mensagem"])
        self.assertFalse(write_conn.committed)
        revoke.assert_called_once_with("ephemeral-refresh")

    def test_callback_does_not_revoke_when_database_commit_outcome_is_ambiguous(self):
        verifier_cipher = Fernet(self.key.encode()).encrypt(b"pkce-verifier")
        read_conn = FakeConnection(FakeCursor(fetchone_values=[(verifier_cipher,)]))

        class AmbiguousCommitConnection(FakeConnection):
            def commit(self):
                raise RuntimeError("synthetic ambiguous commit failure")

        write_conn = AmbiguousCommitConnection(FakeCursor(fetchone_values=[(True,)]))
        with patch.object(gmail_oauth, "_db_connection", side_effect=[read_conn, write_conn]), \
             patch.object(gmail_oauth, "_google_post_form", return_value={
                 "access_token": "ephemeral-access", "refresh_token": "ephemeral-refresh",
                 "expires_in": 3600, "scope": gmail_oauth.GMAIL_SCOPE,
             }), \
             patch.object(gmail_oauth, "_gmail_profile", return_value="customer@example.com"), \
             patch.object(gmail_oauth, "_revoke_google_authorization_token") as revoke:
            response = self.client.get(
                "/api/v1/gmail/oauth/callback?state=" + ("i" * 43) + "&code=authorization-code"
            )
        self.assertEqual(response.status_code, 503)
        self.assertIn("resultado da conclusão OAuth", response.get_json()["mensagem"])
        revoke.assert_not_called()

    def test_callback_does_not_revoke_after_successful_commit_if_connection_cleanup_fails(self):
        verifier_cipher = Fernet(self.key.encode()).encrypt(b"pkce-verifier")
        read_conn = FakeConnection(FakeCursor(fetchone_values=[(verifier_cipher,)]))

        class ExitFailureConnection(FakeConnection):
            def __exit__(self, *_args):
                raise RuntimeError("synthetic connection close failure after commit")

        write_conn = ExitFailureConnection(FakeCursor(fetchone_values=[(True,)]))
        with patch.object(gmail_oauth, "_db_connection", side_effect=[read_conn, write_conn]), \
             patch.object(gmail_oauth, "_google_post_form", return_value={
                 "access_token": "ephemeral-access", "refresh_token": "ephemeral-refresh",
                 "expires_in": 3600, "scope": gmail_oauth.GMAIL_SCOPE,
             }), \
             patch.object(gmail_oauth, "_gmail_profile", return_value="customer@example.com"), \
             patch.object(gmail_oauth, "_revoke_google_authorization_token") as revoke:
            response = self.client.get(
                "/api/v1/gmail/oauth/callback?state=" + ("j" * 43) + "&code=authorization-code"
            )
        self.assertEqual(response.status_code, 503)
        self.assertIn("foi persistida", response.get_json()["mensagem"])
        self.assertTrue(write_conn.committed)
        revoke.assert_not_called()

    def test_callback_stores_only_ciphertext_and_returns_one_time_ticket(self):
        verifier_cipher = Fernet(self.key.encode()).encrypt(b"pkce-verifier")
        read_cursor = FakeCursor(fetchone_values=[(verifier_cipher,)])
        write_cursor = FakeCursor(fetchone_values=[(True,)])
        read_conn = FakeConnection(read_cursor)
        write_conn = FakeConnection(write_cursor)

        with patch.object(gmail_oauth, "_db_connection", side_effect=[read_conn, write_conn]), \
             patch.object(gmail_oauth, "_google_post_form", return_value={
                 "access_token": "plain-access", "refresh_token": "plain-refresh",
                 "expires_in": 3600, "scope": gmail_oauth.GMAIL_SCOPE,
             }) as exchange, \
             patch.object(gmail_oauth, "_gmail_profile", return_value="customer@example.com"), \
             patch.object(gmail_oauth.secrets, "token_hex", return_value="b" * 64):
            response = self.client.get(
                "/api/v1/gmail/oauth/callback?state=" + ("a" * 43) + "&code=authorization-code"
            )

        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertEqual(body["status"], "gmail_authorizado")
        self.assertEqual(body["account"], "customer@example.com")
        self.assertEqual(body["completion_ticket"], "b" * 64)
        self.assertEqual(body["scope"], [gmail_oauth.GMAIL_SCOPE])
        self.assertEqual(response.headers["Cache-Control"], "no-store")

        self.assertEqual(exchange.call_args.args[1]["code_verifier"], "pkce-verifier")
        statement, params = write_cursor.calls[0]
        self.assertIn("kappa_complete_google_gmail_oauth_for_state", statement)
        self.assertEqual(params[1], hashlib.sha256(("b" * 64).encode()).hexdigest())
        self.assertNotEqual(params[6], b"plain-access")
        self.assertNotEqual(params[7], b"plain-refresh")
        self.assertTrue(write_conn.committed)

    def test_callback_revokes_ephemeral_google_grant_when_consent_was_revoked(self):
        verifier_cipher = Fernet(self.key.encode()).encrypt(b"pkce-verifier")
        read_conn = FakeConnection(FakeCursor(fetchone_values=[(verifier_cipher,)]))
        write_conn = FakeConnection(FakeCursor(fetchone_values=[(False,)]))
        with (
            patch.object(gmail_oauth, "_db_connection", side_effect=[read_conn, write_conn]),
            patch.object(gmail_oauth, "_google_post_form", return_value={
                "access_token": "ephemeral-access", "refresh_token": "ephemeral-refresh",
                "expires_in": 3600, "scope": gmail_oauth.GMAIL_SCOPE,
            }),
            patch.object(gmail_oauth, "_gmail_profile", return_value="customer@example.com"),
            patch.object(gmail_oauth, "_revoke_google_authorization_token") as revoke,
        ):
            response = self.client.get(
                "/api/v1/gmail/oauth/callback?state=" + ("e" * 43) + "&code=authorization-code"
            )

        self.assertEqual(response.status_code, 403)
        self.assertIn("foi revogado", response.get_json()["mensagem"])
        revoke.assert_called_once_with("ephemeral-refresh")
        self.assertTrue(write_conn.committed)

    def test_callback_reports_manual_google_cleanup_if_ephemeral_revocation_fails(self):
        verifier_cipher = Fernet(self.key.encode()).encrypt(b"pkce-verifier")
        read_conn = FakeConnection(FakeCursor(fetchone_values=[(verifier_cipher,)]))
        write_conn = FakeConnection(FakeCursor(fetchone_values=[(False,)]))
        with (
            patch.object(gmail_oauth, "_db_connection", side_effect=[read_conn, write_conn]),
            patch.object(gmail_oauth, "_google_post_form", return_value={
                "access_token": "ephemeral-access", "refresh_token": "ephemeral-refresh",
                "expires_in": 3600, "scope": gmail_oauth.GMAIL_SCOPE,
            }),
            patch.object(gmail_oauth, "_gmail_profile", return_value="customer@example.com"),
            patch.object(
                gmail_oauth, "_revoke_google_authorization_token",
                side_effect=RuntimeError("synthetic provider failure"),
            ) as revoke,
        ):
            response = self.client.get(
                "/api/v1/gmail/oauth/callback?state=" + ("f" * 43) + "&code=authorization-code"
            )

        self.assertEqual(response.status_code, 502)
        self.assertIn("configurações de segurança", response.get_json()["mensagem"])
        revoke.assert_called_once_with("ephemeral-refresh")
        self.assertTrue(write_conn.committed)

    def test_completion_requires_bearer_and_hex_ticket(self):
        no_auth = self.client.post("/api/v1/gmail/oauth/complete", json={"completion_ticket": "a" * 64})
        self.assertEqual(no_auth.status_code, 401)
        bad_ticket = self.client.post(
            "/api/v1/gmail/oauth/complete", headers=self.headers,
            json={"completion_ticket": "not-a-ticket"},
        )
        self.assertEqual(bad_ticket.status_code, 400)

    def test_status_and_revocation_require_bearer_and_tenant(self):
        status = self.client.get("/api/v1/gmail/connections")
        revoke = self.client.post(
            "/api/v1/gmail/connections/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/revoke"
        )
        self.assertEqual(status.status_code, 401)
        self.assertEqual(revoke.status_code, 401)


    def test_callback_allows_missing_refresh_token_only_for_sql_preservation_path(self):
        verifier_cipher = Fernet(self.key.encode()).encrypt(b"pkce-verifier")
        read_conn = FakeConnection(FakeCursor(fetchone_values=[(verifier_cipher,)]))
        write_cursor = FakeCursor(fetchone_values=[(True,)])
        write_conn = FakeConnection(write_cursor)
        with patch.object(gmail_oauth, "_db_connection", side_effect=[read_conn, write_conn]), \
             patch.object(gmail_oauth, "_google_post_form", return_value={
                 "access_token": "new-access", "expires_in": 3600,
                 "scope": gmail_oauth.GMAIL_SCOPE,
             }), \
             patch.object(gmail_oauth, "_gmail_profile", return_value="customer@example.com"), \
             patch.object(gmail_oauth.secrets, "token_hex", return_value="c" * 64):
            response = self.client.get(
                "/api/v1/gmail/oauth/callback?state=" + ("d" * 43) + "&code=authorization-code"
            )
        self.assertEqual(response.status_code, 200)
        params = write_cursor.calls[0][1]
        self.assertIsNone(params[7])


    def test_processing_consent_status_requires_session_and_defaults_to_denied(self):
        unauthenticated = self.client.get("/api/v1/gmail/consent")
        self.assertEqual(unauthenticated.status_code, 401)

        cursor = FakeCursor(fetchone_values=[(
            True, False, None, None, None, None
        )])
        conn = FakeConnection(cursor)
        with patch.object(gmail_oauth, "_db_connection", return_value=conn):
            response = self.client.get("/api/v1/gmail/consent", headers=self.headers)

        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertFalse(body["consent_granted"])
        self.assertTrue(body["consent_required"])
        self.assertEqual(body["decision"], None)
        self.assertEqual(
            body["current_policy_version"],
            gmail_oauth.GMAIL_PROCESSING_CONSENT_POLICY_VERSION,
        )
        self.assertIn("mailbox-wide", body["consent_summary"])
        self.assertIn("não restrições impostas pelo Google", body["consent_summary"])
        self.assertIn("90 dias", body["consent_summary"])
        self.assertNotIn("access_token", body)
        self.assertNotIn("refresh_token", body)
        statement, params = cursor.calls[0]
        self.assertIn("kappa_read_gmail_processing_consent_for_session", statement)
        self.assertEqual(
            params,
            (
                hashlib.sha256(self.raw_session.encode()).hexdigest(),
                __import__("uuid").UUID(self.tenant),
            ),
        )

    def test_processing_consent_grant_is_explicit_and_session_bound(self):
        cursor = FakeCursor(fetchone_values=[(
            "granted", "gmail-message-processing-v1", 17, None, 1
        )])
        conn = FakeConnection(cursor)
        with patch.object(gmail_oauth, "_db_connection", return_value=conn):
            response = self.client.post(
                "/api/v1/gmail/consent",
                headers=self.headers,
                json={"decision": "granted"},
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["decision"], "granted")
        self.assertEqual(response.get_json()["affected_deliveries"], 1)
        statement, params = cursor.calls[0]
        self.assertIn("kappa_record_gmail_processing_consent_for_session", statement)
        self.assertEqual(
            params,
            (
                hashlib.sha256(self.raw_session.encode()).hexdigest(),
                __import__("uuid").UUID(self.tenant),
                "granted",
            ),
        )
        self.assertTrue(conn.committed)

    def test_processing_consent_revocation_is_append_only_decision(self):
        cursor = FakeCursor(fetchone_values=[(
            "revoked", "gmail-message-processing-v1", 18, None, 2
        )])
        conn = FakeConnection(cursor)
        with patch.object(gmail_oauth, "_db_connection", return_value=conn):
            response = self.client.post(
                "/api/v1/gmail/consent",
                headers=self.headers,
                json={"decision": "revoked"},
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["decision"], "revoked")
        self.assertEqual(response.get_json()["affected_deliveries"], 2)
        self.assertTrue(conn.committed)

    def test_processing_consent_rejects_unknown_or_non_string_decisions(self):
        for decision in ("yes", None, ["granted"], {"value": "granted"}):
            with self.subTest(decision=decision):
                response = self.client.post(
                    "/api/v1/gmail/consent",
                    headers=self.headers,
                    json={"decision": decision},
                )
                self.assertEqual(response.status_code, 400)

    def test_processing_consent_database_failure_is_not_reported_as_success(self):
        with patch.object(
            gmail_oauth, "_db_connection", side_effect=RuntimeError("database unavailable")
        ):
            response = self.client.post(
                "/api/v1/gmail/consent",
                headers=self.headers,
                json={"decision": "granted"},
            )
        self.assertEqual(response.status_code, 503)



    def test_sync_summary_endpoint_returns_only_aggregate_counts(self):
        connection_id = __import__("uuid").UUID("22222222-2222-4222-8222-222222222222")
        summary = {
            "total": 2,
            "categories": {"entrevista": 1, "nao_classificado": 1},
            "priorities": {"alta": 1, "normal": 1},
            "unclassified_signals": {},
        }
        cursor = FakeCursor(fetchone_values=[(
            connection_id, 2, summary, None, None
        )])
        conn = FakeConnection(cursor)
        with patch.object(gmail_oauth, "_db_connection", return_value=conn):
            response = self.client.get(
                f"/api/v1/gmail/connections/{connection_id}/summary",
                headers=self.headers,
            )
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertEqual(body["summary"], summary)
        self.assertEqual(body["messages_scanned"], 2)
        self.assertNotIn("messages", body)
        self.assertNotIn("message_body", body)
        statement, params = cursor.calls[0]
        self.assertIn("kappa_read_gmail_sync_summary_for_session", statement)
        self.assertEqual(params[2], connection_id)

    def test_sync_summary_delete_requires_session_and_uses_session_bound_capability(self):
        connection_id = __import__("uuid").UUID("22222222-2222-4222-8222-222222222222")
        unauthenticated = self.client.delete(
            f"/api/v1/gmail/connections/{connection_id}/summary"
        )
        self.assertEqual(unauthenticated.status_code, 401)

        cursor = FakeCursor(fetchone_values=[(True,)])
        conn = FakeConnection(cursor)
        with patch.object(gmail_oauth, "_db_connection", return_value=conn):
            response = self.client.delete(
                f"/api/v1/gmail/connections/{connection_id}/summary",
                headers=self.headers,
            )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["deleted"])
        statement, params = cursor.calls[0]
        self.assertIn("kappa_delete_gmail_sync_summary_for_session", statement)
        self.assertEqual(params[2], connection_id)
        self.assertTrue(conn.committed)

    def test_sync_summary_endpoint_requires_session_and_hides_missing_summary(self):
        connection_id = __import__("uuid").UUID("22222222-2222-4222-8222-222222222222")
        unauthenticated = self.client.get(
            f"/api/v1/gmail/connections/{connection_id}/summary"
        )
        self.assertEqual(unauthenticated.status_code, 401)

        cursor = FakeCursor(fetchone_values=[None])
        conn = FakeConnection(cursor)
        with patch.object(gmail_oauth, "_db_connection", return_value=conn):
            response = self.client.get(
                f"/api/v1/gmail/connections/{connection_id}/summary",
                headers=self.headers,
            )
        self.assertEqual(response.status_code, 404)



if __name__ == "__main__":
    unittest.main()
