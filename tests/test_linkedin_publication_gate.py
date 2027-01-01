"""Fail-closed publication gate regression tests."""
import unittest
from unittest.mock import patch

import linkedin_publication_gate as gate
import linkedin_http


class LinkedInPublicationGateTests(unittest.TestCase):
    def test_only_explicit_true_enables_publication(self):
        for value in (None, "", "false", "0", "1", "yes", "on", "TRUE "):
            with self.subTest(value=value):
                env = {} if value is None else {gate.FLAG_NAME: value}
                self.assertFalse(gate.linkedin_publication_enabled(env))
        self.assertTrue(gate.linkedin_publication_enabled({gate.FLAG_NAME: "true"}))
        self.assertTrue(gate.linkedin_publication_enabled({gate.FLAG_NAME: " true "}))

    def test_legacy_direct_endpoint_is_retired_even_when_flag_is_true(self):
        import app as application
        with patch.dict("os.environ", {gate.FLAG_NAME: "true"}), \
             patch.object(application, "PUBLISH_SECRET", "test-secret"):
            response = application.app.test_client().post(
                "/linkedin/publish",
                json={"content": "Conteúdo válido para teste de publicação."},
                headers={"X-Publish-Secret": "test-secret"},
            )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json()["code"], "linkedin_legacy_path_requires_human_approval")

    def test_provider_dispatch_is_blocked_before_network_opener(self):
        from urllib.request import Request
        request = Request("https://api.linkedin.com/rest/posts", data=b"{}", method="POST")
        with patch.dict("os.environ", {}, clear=True), \
             patch.object(linkedin_http, "build_opener") as opener, \
             self.assertLogs("kappa.linkedin.publication_gate", level="WARNING") as logs:
            with self.assertRaisesRegex(RuntimeError, "linkedin_publication_disabled"):
                linkedin_http.open_no_redirect(request)
        opener.assert_not_called()
        self.assertIn("linkedin_publication_blocked", logs.output[0])


if __name__ == "__main__":
    unittest.main()
