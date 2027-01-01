"""HTTP helpers for credential-bearing LinkedIn API requests."""
from urllib.parse import urlsplit

import linkedin_publication_gate
from urllib.request import HTTPRedirectHandler, build_opener


class _RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        # Never forward Authorization headers, OAuth codes, or client secrets
        # to a redirect target, even if the provider endpoint responds with 3xx.
        return None


def open_no_redirect(request, *, timeout=15):
    method = str(getattr(request, "method", None) or request.get_method()).upper()
    parsed = urlsplit(request.full_url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    is_linkedin_provider = host == "api.linkedin.com"
    is_linkedin_upload = (
        method == "PUT"
        and (host == "linkedin.com" or host.endswith(".linkedin.com")
             or host == "licdn.com" or host.endswith(".licdn.com"))
    )
    is_publication_dispatch = (
        method == "POST" and is_linkedin_provider
        and path in {"/rest/posts", "/rest/images"}
    ) or is_linkedin_upload
    if is_publication_dispatch and linkedin_publication_gate.block_if_linkedin_publication_disabled(
        "linkedin_http_dispatch"
    ):
        raise RuntimeError("linkedin_publication_disabled")
    opener = build_opener(_RejectRedirects())
    return opener.open(request, timeout=timeout)
