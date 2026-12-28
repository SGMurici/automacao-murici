import io
import json
import urllib.error
import unittest
from contextlib import nullcontext
from unittest.mock import patch

import linkedin_publish_worker as worker


class _FakeResponse:
    status = 201
    headers = {"x-restli-id": "urn:li:share:123"}

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return b"{}"


class _FakeUserInfoResponse:
    status = 200
    headers = {}

    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, limit=-1):
        return self.body if limit < 0 else self.body[:limit]


class LinkedInPublishWorkerProviderTests(unittest.TestCase):
    def test_retryable_delay_is_clamped_to_database_retry_bounds(self):
        self.assertEqual(worker.RetryableLinkedInError("rate_limited", -900).delay_seconds, 15)
        self.assertEqual(worker.RetryableLinkedInError("rate_limited", 0).delay_seconds, 15)
        self.assertEqual(worker.RetryableLinkedInError("rate_limited", 45).delay_seconds, 45)
        self.assertEqual(worker.RetryableLinkedInError("rate_limited", 3600).delay_seconds, 3600)
        self.assertEqual(worker.RetryableLinkedInError("rate_limited", 999999).delay_seconds, 3600)

    @patch("linkedin_publish_worker.open_no_redirect", return_value=_FakeResponse())
    def test_publishes_approved_text_and_returns_post_identifier(self, urlopen):
        post_id, post_url = worker._provider_publish(
            "opaque-access-token", "member-123", "Approved publication text", "202608"
        )
        self.assertEqual(post_id, "urn:li:share:123")
        self.assertIn("urn:li:share:123", post_url)
        request = urlopen.call_args.args[0]
        self.assertEqual(request.get_header("Linkedin-version"), "202608")
        self.assertEqual(request.get_header("X-restli-protocol-version"), "2.0.0")
        self.assertNotIn("opaque-access-token", request.data.decode("utf-8"))


    @patch("linkedin_publish_worker.open_no_redirect")
    def test_oversized_success_response_without_post_id_is_quarantined(self, urlopen):
        response = _FakeResponse()
        response.headers = {}
        response.read = lambda limit: b"x" * limit
        urlopen.return_value = response
        with self.assertRaises(worker.AmbiguousLinkedInOutcome) as raised:
            worker._provider_publish("token", "member-123", "Approved publication text", "202608")
        self.assertEqual(raised.exception.code, "linkedin_provider_response_too_large")

    @patch("linkedin_publish_worker.open_no_redirect")
    def test_success_response_with_header_does_not_read_unneeded_body(self, urlopen):
        response = _FakeResponse()
        response.read = lambda *_args: (_ for _ in ()).throw(AssertionError("body should not be read"))
        urlopen.return_value = response
        post_id, _ = worker._provider_publish(
            "token", "member-123", "Approved publication text", "202608"
        )
        self.assertEqual(post_id, "urn:li:share:123")

    @patch("linkedin_publish_worker.open_no_redirect")
    def test_rate_limit_is_retryable_with_bounded_delay(self, urlopen):
        urlopen.side_effect = urllib.error.HTTPError(
            "https://api.linkedin.com/rest/posts", 429, "rate limited",
            {"Retry-After": "45"}, io.BytesIO(b"private provider body"),
        )
        with self.assertRaises(worker.RetryableLinkedInError) as raised:
            worker._provider_publish("token", "member-123", "Approved publication text", "202608")
        self.assertEqual(raised.exception.code, "linkedin_rate_limited")
        self.assertEqual(raised.exception.delay_seconds, 45)
        self.assertNotIn("private provider body", str(raised.exception))

    @patch("linkedin_publish_worker.open_no_redirect")
    def test_server_error_is_ambiguous_and_never_retryable(self, urlopen):
        urlopen.side_effect = urllib.error.HTTPError(
            "https://api.linkedin.com/rest/posts", 503, "unavailable",
            {}, io.BytesIO(b"provider body"),
        )
        with self.assertRaises(worker.AmbiguousLinkedInOutcome):
            worker._provider_publish("token", "member-123", "Approved publication text", "202608")

    @patch("linkedin_publish_worker.open_no_redirect")
    def test_provider_http_408_is_ambiguous_and_never_retryable(self, urlopen):
        urlopen.side_effect = urllib.error.HTTPError(
            "https://api.linkedin.com/rest/posts", 408, "request timeout",
            {}, io.BytesIO(b"provider body"),
        )
        with self.assertRaises(worker.AmbiguousLinkedInOutcome) as raised:
            worker._provider_publish("token", "member-123", "Approved publication text", "202608")
        self.assertEqual(raised.exception.code, "linkedin_provider_timeout")

    @patch("linkedin_publish_worker.open_no_redirect")
    def test_network_timeout_is_ambiguous(self, urlopen):
        urlopen.side_effect = TimeoutError("socket timed out")
        with self.assertRaises(worker.AmbiguousLinkedInOutcome):
            worker._provider_publish("token", "member-123", "Approved publication text", "202608")

    @patch("linkedin_publish_worker.open_no_redirect")
    def test_unauthorized_provider_response_requires_reauthorization(self, urlopen):
        urlopen.side_effect = urllib.error.HTTPError(
            "https://api.linkedin.com/rest/posts", 401, "unauthorized",
            {}, io.BytesIO(b"private provider body"),
        )
        with self.assertRaises(worker.ReauthorizationRequired):
            worker._provider_publish("token", "member-123", "Approved publication text", "202608")

    def test_invalid_member_subject_or_payload_fails_before_network(self):
        with patch("linkedin_publish_worker.open_no_redirect") as urlopen:
            with self.assertRaises(worker.PermanentLinkedInError):
                worker._provider_publish("token", "member with spaces", "Approved publication text", "202608")
            with self.assertRaises(worker.PermanentLinkedInError):
                worker._provider_publish("token", "member-123", "short", "202608")
        urlopen.assert_not_called()

    @patch("linkedin_publish_worker.open_no_redirect", return_value=_FakeUserInfoResponse(b'{"sub":"member-123"}'))
    def test_userinfo_returns_provider_subject_without_persisting_or_logging_it(self, urlopen):
        subject = worker._get_linkedin_member_subject("opaque-access-token")
        self.assertEqual(subject, "member-123")
        request = urlopen.call_args.args[0]
        self.assertEqual(request.method, "GET")
        self.assertEqual(request.full_url, worker.USERINFO_URL)
        self.assertEqual(request.get_header("Authorization"), "Bearer opaque-access-token")

    @patch("linkedin_publish_worker.open_no_redirect")
    def test_userinfo_unauthorized_requires_reauthorization(self, urlopen):
        urlopen.side_effect = urllib.error.HTTPError(
            worker.USERINFO_URL, 401, "unauthorized", {}, io.BytesIO(b"private body")
        )
        with self.assertRaises(worker.ReauthorizationRequired) as raised:
            worker._get_linkedin_member_subject("token")
        self.assertNotIn("private body", str(raised.exception))

    @patch("linkedin_publish_worker.open_no_redirect")
    def test_userinfo_rate_limit_is_retryable(self, urlopen):
        urlopen.side_effect = urllib.error.HTTPError(
            worker.USERINFO_URL, 429, "rate limited",
            {"Retry-After": "45"}, io.BytesIO(b"private body")
        )
        with self.assertRaises(worker.RetryableLinkedInError) as raised:
            worker._get_linkedin_member_subject("token")
        self.assertEqual(raised.exception.code, "linkedin_userinfo_rate_limited")
        self.assertEqual(raised.exception.delay_seconds, 45)
        self.assertNotIn("private body", str(raised.exception))

    @patch("linkedin_publish_worker.open_no_redirect")
    def test_userinfo_server_error_is_retryable_before_dispatch(self, urlopen):
        urlopen.side_effect = urllib.error.HTTPError(
            worker.USERINFO_URL, 503, "unavailable", {}, io.BytesIO(b"private body")
        )
        with self.assertRaises(worker.RetryableLinkedInError) as raised:
            worker._get_linkedin_member_subject("token")
        self.assertEqual(raised.exception.code, "linkedin_userinfo_temporarily_unavailable")

    @patch("linkedin_publish_worker.open_no_redirect")
    def test_userinfo_network_timeout_is_retryable(self, urlopen):
        urlopen.side_effect = TimeoutError("socket timed out")
        with self.assertRaises(worker.RetryableLinkedInError) as raised:
            worker._get_linkedin_member_subject("token")
        self.assertEqual(raised.exception.code, "linkedin_userinfo_network_error")

    @patch("linkedin_publish_worker.open_no_redirect", return_value=_FakeUserInfoResponse(b'{"sub":"bad subject"}'))
    def test_userinfo_rejects_malformed_subject(self, _urlopen):
        with self.assertRaisesRegex(worker.PermanentLinkedInError, "linkedin_userinfo_subject_invalid"):
            worker._get_linkedin_member_subject("token")

    @patch("linkedin_publish_worker.open_no_redirect", return_value=_FakeUserInfoResponse(b'{"sub":"member-123"}'))
    def test_userinfo_rejects_oversized_response(self, _urlopen):
        response = _FakeUserInfoResponse(b'{"sub":"member-123"}' + b"x" * worker.MAX_USERINFO_RESPONSE_BYTES)
        with patch("linkedin_publish_worker.open_no_redirect", return_value=response):
            with self.assertRaisesRegex(worker.PermanentLinkedInError, "linkedin_userinfo_response_too_large"):
                worker._get_linkedin_member_subject("token")

    @patch("linkedin_publish_worker.open_no_redirect", return_value=_FakeResponse())
    def test_hex_shaped_provider_subject_is_not_mistaken_for_stored_pseudonym(self, urlopen):
        subject = "a" * 64
        worker._provider_publish("token", subject, "Approved publication text", "202608")
        payload = json.loads(urlopen.call_args.args[0].data.decode("utf-8"))
        self.assertEqual(payload["author"], f"urn:li:person:{subject}")


if __name__ == "__main__":
    unittest.main()


class LinkedInPublishWorkerScheduledModeTests(unittest.TestCase):
    def test_run_once_calls_process_one_exactly_once(self):
        with patch.object(worker, "process_one", return_value={"status": "idle"}) as process:
            result = worker.run_once(
                lambda: None,
                token_encryption_key="test-key",
                linkedin_api_version="202608",
            )
        self.assertEqual(result, {"status": "idle"})
        process.assert_called_once_with(
            process.call_args.args[0],
            token_encryption_key="test-key",
            linkedin_api_version="202608",
        )

    @patch.dict("os.environ", {
        "LINKEDIN_WORKER_DATABASE_URL": "postgresql://worker.invalid/db",
        "LINKEDIN_WORKER_EXPECTED_LOGIN": "linkedin_worker",
    }, clear=True)
    def test_main_check_verifies_database_identity_without_publish_secrets_or_queue_access(self):
        with patch.object(
            worker, "_worker_connection_factory", return_value=nullcontext()
        ) as connection_factory, patch.object(worker, "run_once") as run_once, patch.object(
            worker, "run_forever"
        ) as run_forever:
            result = worker.main(["--check"])

        self.assertEqual(result, {"status": "ready"})
        connection_factory.assert_called_once_with(
            "postgresql://worker.invalid/db", "linkedin_worker"
        )
        run_once.assert_not_called()
        run_forever.assert_not_called()

    def test_main_once_fails_closed_when_automatic_publishing_flag_is_missing(self):
        with patch.dict("os.environ", {
            "TOKEN_ENCRYPTION_KEY": "test-key",
            "LINKEDIN_WORKER_DATABASE_URL": "postgresql://worker.invalid/db",
            "LINKEDIN_WORKER_EXPECTED_LOGIN": "linkedin_worker",
            "LINKEDIN_API_VERSION": "202608",
        }, clear=True), patch.object(worker, "_worker_connection_factory") as connection_factory, \
             patch.object(worker, "run_once") as run_once, patch.object(worker, "run_forever") as run_forever:
            with self.assertRaisesRegex(RuntimeError, "disabled until explicitly authorized for rollout after technical readiness checks"):
                worker.main(["--once"])

        connection_factory.assert_not_called()
        run_once.assert_not_called()
        run_forever.assert_not_called()

    @patch.dict("os.environ", {
        "TOKEN_ENCRYPTION_KEY": "test-key",
        "LINKEDIN_WORKER_DATABASE_URL": "postgresql://worker.invalid/db",
        "LINKEDIN_WORKER_EXPECTED_LOGIN": "linkedin_worker",
        "LINKEDIN_API_VERSION": "202608",
        "LINKEDIN_AUTOMATIC_PUBLISHING_ENABLED": "true",
    }, clear=True)
    @patch.object(worker, "run_once", return_value={"status": "idle"})
    @patch.object(worker, "run_forever")
    def test_main_once_selects_single_cycle_and_never_starts_forever(self, run_forever, run_once):
        result = worker.main(["--once"])
        self.assertEqual(result, {"status": "idle"})
        run_once.assert_called_once()
        run_forever.assert_not_called()

    @patch.dict("os.environ", {
        "TOKEN_ENCRYPTION_KEY": "test-key",
        "LINKEDIN_WORKER_DATABASE_URL": "postgresql://worker.invalid/db",
        "LINKEDIN_WORKER_EXPECTED_LOGIN": "linkedin_worker",
        "LINKEDIN_API_VERSION": "202608",
        "LINKEDIN_AUTOMATIC_PUBLISHING_ENABLED": "true",
    }, clear=True)
    @patch.object(worker, "run_forever")
    def test_main_without_once_preserves_continuous_worker_mode(self, run_forever):
        worker.main([])
        run_forever.assert_called_once()
