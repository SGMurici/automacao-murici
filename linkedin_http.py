"""HTTP helpers for credential-bearing LinkedIn API requests."""
from urllib.request import HTTPRedirectHandler, build_opener


class _RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        # Never forward Authorization headers, OAuth codes, or client secrets
        # to a redirect target, even if the provider endpoint responds with 3xx.
        return None


def open_no_redirect(request, *, timeout=15):
    opener = build_opener(_RejectRedirects())
    return opener.open(request, timeout=timeout)
