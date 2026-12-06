"""Narrow Google Gmail client for customer-owned, read-only mailbox access.

No send/modify/delete endpoints are exposed. Token persistence, decryption, lease
validation, event dispatch, and triage persistence belong to separate adapters.
"""
import json
import urllib.error
import urllib.parse
import urllib.request


GMAIL_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
TOKEN_URL = "https://oauth2.googleapis.com/token"
GMAIL_API_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"
MAX_PAGE_SIZE = 100


class GoogleOAuthError(RuntimeError):
    def __init__(self, status_code, error, description=""):
        self.status_code = status_code
        self.error = error
        self.description = description
        super().__init__(f"Google OAuth error ({status_code}): {error}")


class GmailAPIError(RuntimeError):
    def __init__(self, status_code, reason):
        self.status_code = status_code
        self.reason = reason
        super().__init__(f"Gmail API error ({status_code}): {reason}")


def _read_json(response):
    raw = response.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError("Google response exceeds the 1 MiB safety limit")
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Google returned a non-object JSON response")
    return payload


def refresh_access_token(refresh_token, client_id, client_secret, *, opener=None, timeout=15):
    """Exchange a refresh token; callers must handle invalid_grant distinctly."""
    if not all(isinstance(x, str) and x and len(x) <= 8192
               for x in (refresh_token, client_id, client_secret)):
        raise ValueError("Invalid Google refresh configuration")
    request = urllib.request.Request(
        TOKEN_URL,
        data=urllib.parse.urlencode({
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        }).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 "Accept": "application/json"},
        method="POST",
    )
    open_url = opener or urllib.request.urlopen
    try:
        with open_url(request, timeout=timeout) as response:
            payload = _read_json(response)
    except urllib.error.HTTPError as exc:
        try:
            error_payload = _read_json(exc)
        except Exception:
            error_payload = {}
        error = error_payload.get("error", "provider_error")
        description = error_payload.get("error_description", "")
        raise GoogleOAuthError(exc.code, str(error), str(description)[:500]) from exc
    except urllib.error.URLError:
        raise
    access_token = payload.get("access_token")
    expires_in = payload.get("expires_in")
    token_type = payload.get("token_type", "Bearer")
    if (not isinstance(access_token, str) or not access_token or len(access_token) > 8192
            or isinstance(expires_in, bool) or not isinstance(expires_in, int)
            or not 60 <= expires_in <= 86400 or token_type.lower() != "bearer"):
        raise ValueError("Google returned an invalid refresh response")
    replacement_refresh = payload.get("refresh_token")
    if replacement_refresh is not None and (
        not isinstance(replacement_refresh, str) or not replacement_refresh
        or len(replacement_refresh) > 8192
    ):
        raise ValueError("Google returned an invalid replacement refresh token")
    return {
        "access_token": access_token,
        "expires_in": expires_in,
        "refresh_token": replacement_refresh,
    }


class GmailReadOnlyClient:
    """Bounded Gmail REST client exposing only read operations."""

    def __init__(self, access_token, *, opener=None, timeout=15):
        if not isinstance(access_token, str) or not access_token or len(access_token) > 8192:
            raise ValueError("Invalid Google access token")
        self._access_token = access_token
        self._opener = opener or urllib.request.urlopen
        self._timeout = timeout

    def _get(self, path, params=None):
        if not isinstance(path, str) or not path.startswith("/") or ".." in path:
            raise ValueError("Invalid Gmail API path")
        url = GMAIL_API_BASE + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        request = urllib.request.Request(
            url,
            headers={"Authorization": "Bearer " + self._access_token,
                     "Accept": "application/json"},
            method="GET",
        )
        try:
            with self._opener(request, timeout=self._timeout) as response:
                return _read_json(response)
        except urllib.error.HTTPError as exc:
            try:
                payload = _read_json(exc)
                errors = payload.get("error", {})
                reason = errors.get("status") or errors.get("message") or "provider_error"
            except Exception:
                reason = "provider_error"
            raise GmailAPIError(exc.code, str(reason)[:200]) from exc

    def get_profile(self):
        payload = self._get("/profile")
        email = payload.get("emailAddress")
        if not isinstance(email, str) or not email.strip() or len(email) > 320:
            raise ValueError("Gmail profile did not contain a valid account address")
        return {"email_address": email.strip().lower(),
                "messages_total": payload.get("messagesTotal"),
                "threads_total": payload.get("threadsTotal")}

    def list_messages(self, *, max_results=50, query=None, page_token=None):
        if isinstance(max_results, bool) or not isinstance(max_results, int) or not 1 <= max_results <= MAX_PAGE_SIZE:
            raise ValueError("max_results must be between 1 and 100")
        params = {"maxResults": max_results}
        if query is not None:
            if not isinstance(query, str) or len(query) > 512:
                raise ValueError("Invalid Gmail query")
            params["q"] = query
        if page_token is not None:
            if not isinstance(page_token, str) or not page_token or len(page_token) > 4096:
                raise ValueError("Invalid Gmail page token")
            params["pageToken"] = page_token
        payload = self._get("/messages", params)
        messages = payload.get("messages", [])
        if not isinstance(messages, list) or len(messages) > max_results:
            raise ValueError("Gmail returned an invalid message list")
        normalized = []
        for item in messages:
            if not isinstance(item, dict):
                raise ValueError("Gmail returned an invalid message reference")
            message_id = item.get("id")
            thread_id = item.get("threadId")
            if (not isinstance(message_id, str) or not message_id
                    or len(message_id) > 256
                    or (thread_id is not None and (not isinstance(thread_id, str) or len(thread_id) > 256))):
                raise ValueError("Gmail returned an invalid message reference")
            normalized.append({"id": message_id, "threadId": thread_id})
        next_token = payload.get("nextPageToken")
        if next_token is not None and (
            not isinstance(next_token, str) or not next_token or len(next_token) > 4096
        ):
            raise ValueError("Gmail returned an invalid page token")
        return {"messages": normalized, "next_page_token": next_token,
                "result_size_estimate": payload.get("resultSizeEstimate")}

    def get_message(self, message_id):
        if not isinstance(message_id, str) or not message_id or len(message_id) > 256:
            raise ValueError("Invalid Gmail message ID")
        if any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for ch in message_id):
            raise ValueError("Invalid Gmail message ID")
        payload = self._get("/messages/" + urllib.parse.quote(message_id, safe=""))
        if payload.get("id") != message_id:
            raise ValueError("Gmail returned a different message ID")
        return payload
