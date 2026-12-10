import unittest
from urllib.request import Request

from linkedin_http import _RejectRedirects


class LinkedInHTTPRedirectPolicyTests(unittest.TestCase):
    def test_credential_bearing_requests_never_follow_redirects(self):
        request = Request(
            "https://api.linkedin.com/rest/posts",
            headers={"Authorization": "Bearer sensitive-token"},
            method="POST",
        )
        handler = _RejectRedirects()
        redirected = handler.redirect_request(
            request, None, 302, "Found", {"Location": "https://attacker.example/collect"},
            "https://attacker.example/collect",
        )
        self.assertIsNone(redirected)


if __name__ == "__main__":
    unittest.main()
