import io
import json
import urllib.error
import unittest
from urllib.parse import parse_qs, urlsplit
from unittest.mock import Mock

from gmail_google_client import (
    GmailAPIError, GmailReadOnlyClient, GoogleOAuthError,
    refresh_access_token,
)


class FakeResponse:
    def __init__(self, payload, status=200):
        self.body = io.BytesIO(json.dumps(payload).encode("utf-8"))
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, size=-1):
        return self.body.read(size)


class GmailGoogleClientTests(unittest.TestCase):
    def test_refresh_token_exchange_uses_fixed_endpoint_and_preserves_optional_refresh(self):
        opener = Mock(return_value=FakeResponse({
            "access_token": "new-access", "expires_in": 3600, "token_type": "Bearer"
        }))
        result = refresh_access_token("refresh", "client", "secret", opener=opener)
        request = opener.call_args.args[0]
        self.assertEqual(request.full_url, "https://oauth2.googleapis.com/token")
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(parse_qs(request.data.decode())["grant_type"], ["refresh_token"])
        self.assertEqual(result, {
            "access_token": "new-access", "expires_in": 3600, "refresh_token": None
        })

    def test_refresh_invalid_grant_is_classified_for_lease_guarded_transition(self):
        error = urllib.error.HTTPError(
            "https://oauth2.googleapis.com/token", 400, "Bad Request", {},
            io.BytesIO(b'{"error":"invalid_grant","error_description":"revoked"}'),
        )
        with self.assertRaises(GoogleOAuthError) as caught:
            refresh_access_token("refresh", "client", "secret", opener=Mock(side_effect=error))
        self.assertEqual(caught.exception.status_code, 400)
        self.assertEqual(caught.exception.error, "invalid_grant")

    def test_refresh_transient_provider_error_is_not_invalid_grant(self):
        error = urllib.error.HTTPError(
            "https://oauth2.googleapis.com/token", 503, "Unavailable", {},
            io.BytesIO(b'{"error":"temporarily_unavailable"}'),
        )
        with self.assertRaises(GoogleOAuthError) as caught:
            refresh_access_token("refresh", "client", "secret", opener=Mock(side_effect=error))
        self.assertEqual(caught.exception.error, "temporarily_unavailable")

    def test_refresh_rejects_invalid_expiry_and_non_bearer_response(self):
        for payload in (
            {"access_token": "a", "expires_in": 10},
            {"access_token": "a", "expires_in": 3600, "token_type": "MAC"},
            {"access_token": "a", "expires_in": True},
        ):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                refresh_access_token("r", "c", "s", opener=Mock(return_value=FakeResponse(payload)))

    def test_profile_and_message_list_are_read_only_and_bounded(self):
        opener = Mock(side_effect=[
            FakeResponse({"emailAddress": "Customer@Example.com", "messagesTotal": 12}),
            FakeResponse({
                "messages": [{"id": "abc_123", "threadId": "thread-1"}],
                "nextPageToken": "next", "resultSizeEstimate": 1,
            }),
            FakeResponse({"id": "abc_123", "threadId": "thread-1", "snippet": "hello"}),
        ])
        client = GmailReadOnlyClient("access-token", opener=opener)
        profile = client.get_profile()
        page = client.list_messages(max_results=10, query="newer_than:7d")
        message = client.get_message("abc_123")
        self.assertEqual(profile["email_address"], "customer@example.com")
        self.assertEqual(page["messages"][0]["id"], "abc_123")
        self.assertEqual(message["snippet"], "hello")
        for call in opener.call_args_list:
            request = call.args[0]
            self.assertEqual(request.get_method(), "GET")
            self.assertEqual(request.get_header("Authorization"), "Bearer access-token")
            self.assertIn("gmail.googleapis.com/gmail/v1/users/me", request.full_url)

    def test_list_rejects_unbounded_page_size_and_bad_message_ids(self):
        client = GmailReadOnlyClient("access")
        with self.assertRaises(ValueError):
            client.list_messages(max_results=101)
        with self.assertRaises(ValueError):
            client.list_messages(max_results=True)
        with self.assertRaises(ValueError):
            client.get_message("../settings")

    def test_gmail_api_error_preserves_status_for_retry_policy(self):
        error = urllib.error.HTTPError(
            "https://gmail.googleapis.com", 429, "Rate limited", {},
            io.BytesIO(b'{"error":{"status":"RESOURCE_EXHAUSTED"}}'),
        )
        client = GmailReadOnlyClient("access", opener=Mock(side_effect=error))
        with self.assertRaises(GmailAPIError) as caught:
            client.get_profile()
        self.assertEqual(caught.exception.status_code, 429)
        self.assertEqual(caught.exception.reason, "RESOURCE_EXHAUSTED")


if __name__ == "__main__":
    unittest.main()
