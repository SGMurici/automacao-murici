import io
import json
import unittest
from datetime import datetime, timezone, timedelta
from urllib.parse import parse_qs
from unittest.mock import patch

import buffer_api_client as buffer


class _Response:
    def __init__(self, payload, status=200):
        self.status = status
        self._body = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, limit):
        return self._body[:limit]


class BufferAuthorizationTests(unittest.TestCase):
    def test_authorization_url_uses_pkce_and_minimum_publishing_scopes(self):
        url = buffer.build_authorization_url(
            client_id="public-client-id",
            redirect_uri="https://kappa.example.com/buffer/callback",
            state="s" * 48,
            code_challenge="c" * 43,
        )
        query = parse_qs(url.split("?", 1)[1])
        self.assertEqual(query["code_challenge_method"], ["S256"])
        self.assertEqual(query["response_type"], ["code"])
        self.assertEqual(
            set(query["scope"][0].split()),
            {"posts:write", "posts:read", "account:read", "offline_access"},
        )
        self.assertEqual(query["state"], ["s" * 48])

    def test_authorization_rejects_non_https_or_unapproved_scopes(self):
        with self.assertRaises(ValueError):
            buffer.build_authorization_url(
                client_id="client", redirect_uri="http://example.com/callback",
                state="s" * 48, code_challenge="c" * 43,
            )
        with self.assertRaises(ValueError):
            buffer.build_authorization_url(
                client_id="client", redirect_uri="https://example.com/callback",
                state="s" * 48, code_challenge="c" * 43,
                scopes=("posts:write", "account:write", "offline_access"),
            )

    @patch("buffer_api_client.open_no_redirect")
    def test_code_exchange_uses_verifier_and_returns_rotatable_token_pair(self, open_request):
        open_request.return_value = _Response({
            "access_token": "access-1",
            "refresh_token": "refresh-1",
            "token_type": "Bearer",
            "expires_in": 3600,
            "scope": "posts:write posts:read account:read offline_access",
        })
        tokens = buffer.exchange_authorization_code(
            client_id="client",
            redirect_uri="https://kappa.example.com/buffer/callback",
            code="one-time-code",
            code_verifier="v" * 64,
        )
        self.assertEqual(tokens.access_token, "access-1")
        self.assertEqual(tokens.refresh_token, "refresh-1")
        form = parse_qs(open_request.call_args.args[0].data.decode("ascii"))
        self.assertEqual(form["grant_type"], ["authorization_code"])
        self.assertEqual(form["code_verifier"], ["v" * 64])
        self.assertNotIn("client_secret", form)

    @patch("buffer_api_client.open_no_redirect")
    def test_refresh_returns_new_single_use_refresh_token(self, open_request):
        open_request.return_value = _Response({
            "access_token": "access-2",
            "refresh_token": "refresh-2",
            "token_type": "Bearer",
            "expires_in": 3600,
            "scope": "posts:write posts:read account:read offline_access",
        })
        tokens = buffer.refresh_access_token(client_id="client", refresh_token="refresh-1")
        self.assertEqual(tokens.refresh_token, "refresh-2")
        form = parse_qs(open_request.call_args.args[0].data.decode("ascii"))
        self.assertEqual(form["refresh_token"], ["refresh-1"])
        self.assertEqual(open_request.call_count, 1)


class BufferGraphQLClientTests(unittest.TestCase):
    def setUp(self):
        self.client = buffer.BufferClient("secret-access-token")

    @patch("buffer_api_client.open_no_redirect")
    def test_get_organizations_parses_account_scoped_workspaces(self, open_request):
        open_request.return_value = _Response({
            "data": {"account": {"organizations": [{"id": "org-1", "name": "Personal"}]}}
        })
        organizations = self.client.get_organizations()
        self.assertEqual(organizations, [{"id": "org-1", "name": "Personal"}])
        request = open_request.call_args.args[0]
        self.assertEqual(request.get_header("Authorization"), "Bearer secret-access-token")
        self.assertNotIn("secret-access-token", request.data.decode("utf-8"))

    @patch("buffer_api_client.open_no_redirect")
    def test_get_channels_returns_provider_service_for_client_side_filtering(self, open_request):
        open_request.return_value = _Response({
            "data": {"channels": [
                {"id": "channel-linkedin", "name": "Professional profile", "service": "linkedin", "type": "profile", "isDisconnected": False, "isLocked": False, "isQueuePaused": False},
                {"id": "channel-instagram", "name": "Instagram", "service": "instagram", "type": "profile", "isDisconnected": False, "isLocked": False, "isQueuePaused": False},
            ]}
        })
        channels = self.client.get_channels("org-1")
        self.assertEqual([item.service for item in channels], ["linkedin", "instagram"])
        self.assertEqual(channels[0].channel_type, "profile")

    @patch("buffer_api_client.open_no_redirect")
    def test_create_post_uses_automatic_scheduling_for_linkedin(self, open_request):
        due_at = datetime.now(timezone.utc) + timedelta(days=7)
        expected_due = due_at.astimezone(timezone.utc).replace(
            microsecond=(due_at.microsecond // 1000) * 1000
        ).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        open_request.side_effect = [
            _Response({"data": {"channels": [
                {"id": "linkedin-channel", "name": "Profile", "service": "linkedin", "type": "profile", "isDisconnected": False, "isLocked": False, "isQueuePaused": False}
            ]}}),
            _Response({"data": {"createPost": {"post": {
                "id": "post-123",
                "text": "Approved LinkedIn post",
                "dueAt": expected_due,
                "status": "scheduled",
                "channelId": "linkedin-channel",
            }}}}),
        ]
        receipt = self.client.create_linkedin_text_post(
            organization_id="org-1",
            channel_id="linkedin-channel",
            text="Approved LinkedIn post",
            due_at=due_at,
        )
        self.assertEqual(receipt.id, "post-123")
        query = open_request.call_args.args[0].data.decode("utf-8")
        self.assertIn("schedulingType: automatic", query)
        self.assertIn("mode: customScheduled", query)
        self.assertIn("linkedin-channel", query)
        self.assertNotIn("secret-access-token", query)

    @patch("buffer_api_client.open_no_redirect")
    def test_create_post_timeout_is_ambiguous_not_retryable(self, open_request):
        open_request.side_effect = [
            _Response({"data": {"channels": [
                {"id": "linkedin-channel", "name": "Profile", "service": "linkedin", "type": "profile"}
            ]}}),
            TimeoutError("sensitive transport detail"),
        ]
        due_at = datetime.now(timezone.utc) + timedelta(days=1)
        with self.assertRaises(buffer.BufferProviderError) as raised:
            self.client.create_linkedin_text_post(
                organization_id="org-1",
                channel_id="linkedin-channel", text="Approved LinkedIn post", due_at=due_at
            )
        self.assertTrue(raised.exception.ambiguous)
        self.assertEqual(str(raised.exception), "buffer_transport_outcome_unknown")
        self.assertFalse(raised.exception.retryable)

    @patch("buffer_api_client.open_no_redirect")
    def test_graphql_errors_are_sanitized(self, open_request):
        open_request.return_value = _Response({
            "errors": [{"message": "private provider response with token"}]
        })
        with self.assertRaises(buffer.BufferProviderError) as raised:
            self.client.get_organizations()
        self.assertEqual(str(raised.exception), "buffer_graphql_rejected")
        self.assertNotIn("private provider response", str(raised.exception))

    @patch("buffer_api_client.open_no_redirect")
    def test_exact_reconciliation_requires_unique_channel_text_and_due_time(self, open_request):
        due_at = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
        open_request.return_value = _Response({
            "data": {"posts": {
                "edges": [{"node": {
                    "id": "post-123",
                    "text": "Approved LinkedIn post",
                    "dueAt": "2026-12-20T12:00:00.000Z",
                    "status": "scheduled",
                    "channelId": "linkedin-channel",
                }}],
                "pageInfo": {"hasNextPage": False, "endCursor": None},
            }}
        })
        match = self.client.find_exact_scheduled_post(
            organization_id="org-1", channel_id="linkedin-channel",
            text="Approved LinkedIn post", due_at=due_at,
        )
        self.assertEqual(match.state, "matched")
        self.assertEqual(match.post.id, "post-123")


if __name__ == "__main__":
    unittest.main()
