"""Small, fail-closed Buffer OAuth and GraphQL client.

This module is transport-only. It does not persist credentials, decide tenant
ownership, approve editorial content, or run a publishing queue. Those concerns
belong to the authenticated backend and durable worker.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from linkedin_http import open_no_redirect


BUFFER_AUTHORIZATION_URL = "https://auth.buffer.com/auth"
BUFFER_TOKEN_URL = "https://auth.buffer.com/token"
BUFFER_GRAPHQL_URL = "https://api.buffer.com"
BUFFER_SCOPES = ("posts:write", "posts:read", "account:read", "offline_access")
MAX_RESPONSE_BYTES = 256 * 1024
MAX_TOKEN_BYTES = 16 * 1024
DEFAULT_TIMEOUT_SECONDS = 20


class BufferProviderError(RuntimeError):
    """Sanitized provider failure; never contains tokens or raw response bodies."""

    def __init__(self, code: str, *, retryable: bool = False, ambiguous: bool = False):
        self.code = code
        self.retryable = retryable
        self.ambiguous = ambiguous
        super().__init__(code)


@dataclass(frozen=True)
class BufferTokenSet:
    access_token: str
    refresh_token: str | None
    expires_in: int
    scope: frozenset[str]
    token_type: str = "Bearer"


@dataclass(frozen=True)
class BufferChannel:
    id: str
    name: str
    service: str
    channel_type: str
    is_disconnected: bool
    is_locked: bool
    is_queue_paused: bool


@dataclass(frozen=True)
class BufferPostReceipt:
    id: str
    text: str
    due_at: str | None
    status: str | None
    channel_id: str | None


@dataclass(frozen=True)
class BufferPostMatch:
    """Reconciliation result. A match is safe only when exactly one post matches."""

    state: str
    post: BufferPostReceipt | None = None


def _bounded_text(value: Any, limit: int = 4096) -> str:
    if not isinstance(value, str) or not value or len(value) > limit:
        raise BufferProviderError("buffer_invalid_response")
    return value


def _read_json_response(response, *, limit: int = MAX_RESPONSE_BYTES) -> dict[str, Any]:
    raw = response.read(limit + 1)
    if len(raw) > limit:
        raise BufferProviderError("buffer_response_too_large")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise BufferProviderError("buffer_invalid_json") from None
    if not isinstance(payload, dict):
        raise BufferProviderError("buffer_invalid_response")
    return payload


def _validate_https_url(value: str) -> str:
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except (TypeError, ValueError):
        raise ValueError("redirect_uri must be a valid HTTPS URL") from None
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or port not in (None, 443)
    ):
        raise ValueError("redirect_uri must be a canonical HTTPS URL without query or fragment")
    return value


def build_authorization_url(
    *,
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    scopes: tuple[str, ...] = BUFFER_SCOPES,
) -> str:
    """Build Buffer's Authorization Code + PKCE (S256) authorization URL."""
    client_id = _bounded_text(client_id, 512)
    state = _bounded_text(state, 128)
    code_challenge = _bounded_text(code_challenge, 128)
    if not re.fullmatch(r"[A-Za-z0-9_-]{40,128}", state):
        raise ValueError("state must be a high-entropy URL-safe value")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", code_challenge):
        raise ValueError("code_challenge must be a base64url SHA-256 challenge")
    redirect_uri = _validate_https_url(redirect_uri)
    if not scopes or len(set(scopes)) != len(scopes):
        raise ValueError("scopes must be a non-empty unique tuple")
    if any(scope not in BUFFER_SCOPES for scope in scopes):
        raise ValueError("requested Buffer scope is not in the approved MVP allowlist")
    if "posts:write" not in scopes or "offline_access" not in scopes:
        raise ValueError("publishing requires posts:write and offline_access")
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": " ".join(scopes),
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "prompt": "consent",
    }
    return BUFFER_AUTHORIZATION_URL + "?" + urllib.parse.urlencode(params)


def _token_request(
    form: dict[str, str],
    *,
    client_id: str,
    client_secret: str | None = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> BufferTokenSet:
    if not client_id or len(client_id) > 512:
        raise ValueError("BUFFER_CLIENT_ID is required")
    payload = dict(form)
    payload["client_id"] = client_id
    if client_secret:
        payload["client_secret"] = client_secret
    body = urllib.parse.urlencode(payload).encode("ascii")
    req = urllib.request.Request(
        BUFFER_TOKEN_URL,
        data=body,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with open_no_redirect(req, timeout=timeout) as response:
            status = getattr(response, "status", 200)
            if status in (408, 500, 502, 503, 504):
                raise BufferProviderError("buffer_token_outcome_unknown", ambiguous=True)
            if status != 200:
                raise BufferProviderError("buffer_token_http_error", retryable=status == 429)
            data = _read_json_response(response, limit=MAX_TOKEN_BYTES)
    except urllib.error.HTTPError as error:
        if error.code in (408, 500, 502, 503, 504):
            # Authorization codes and refresh tokens may have been consumed.
            raise BufferProviderError("buffer_token_outcome_unknown", ambiguous=True) from None
        raise BufferProviderError(
            "buffer_token_http_error",
            retryable=error.code == 429,
        ) from None
    except (urllib.error.URLError, TimeoutError, OSError):
        # Never retry a possibly consumed authorization code or single-use refresh token.
        raise BufferProviderError("buffer_token_outcome_unknown", ambiguous=True) from None

    access_token = data.get("access_token")
    refresh_token = data.get("refresh_token")
    token_type = data.get("token_type", "Bearer")
    expires_in = data.get("expires_in")
    scope_raw = data.get("scope", "")
    if (
        not isinstance(access_token, str) or not 1 <= len(access_token) <= 8192
        or (refresh_token is not None and (not isinstance(refresh_token, str) or not 1 <= len(refresh_token) <= 8192))
        or token_type != "Bearer"
        or isinstance(expires_in, bool) or not isinstance(expires_in, int)
        or not 1 <= expires_in <= 31_536_000
        or not isinstance(scope_raw, str) or len(scope_raw) > 2048
    ):
        raise BufferProviderError("buffer_token_payload_invalid")
    scopes = frozenset(scope_raw.split())
    if scopes != frozenset(BUFFER_SCOPES):
        raise BufferProviderError("buffer_granted_scopes_unexpected")
    if not refresh_token:
        raise BufferProviderError("buffer_refresh_token_missing")
    return BufferTokenSet(access_token, refresh_token, expires_in, scopes, token_type)


def exchange_authorization_code(
    *,
    client_id: str,
    redirect_uri: str,
    code: str,
    code_verifier: str,
    client_secret: str | None = None,
) -> BufferTokenSet:
    redirect_uri = _validate_https_url(redirect_uri)
    code = _bounded_text(code, 4096)
    code_verifier = _bounded_text(code_verifier, 128)
    if not re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", code_verifier):
        raise ValueError("code_verifier must satisfy the PKCE length and character rules")
    return _token_request(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
        },
        client_id=client_id,
        client_secret=client_secret,
    )


def refresh_access_token(
    *,
    client_id: str,
    refresh_token: str,
    client_secret: str | None = None,
) -> BufferTokenSet:
    """Refresh once. Buffer refresh tokens are single-use; callers must serialize
    refreshes and atomically persist the returned token pair before another call.
    """
    refresh_token = _bounded_text(refresh_token, 8192)
    return _token_request(
        {"grant_type": "refresh_token", "refresh_token": refresh_token},
        client_id=client_id,
        client_secret=client_secret,
    )


class BufferClient:
    def __init__(
        self,
        access_token: str,
        *,
        endpoint: str = BUFFER_GRAPHQL_URL,
        timeout: int = DEFAULT_TIMEOUT_SECONDS,
    ):
        self.access_token = _bounded_text(access_token, 8192)
        if endpoint != BUFFER_GRAPHQL_URL:
            raise ValueError("Buffer GraphQL endpoint must be the official HTTPS endpoint")
        self.endpoint = endpoint
        self.timeout = max(5, min(int(timeout), 60))

    def graphql(self, query: str, *, mutation: bool = False) -> dict[str, Any]:
        if not isinstance(query, str) or not 1 <= len(query) <= 64 * 1024:
            raise ValueError("GraphQL query is invalid")
        body = json.dumps({"query": query}, separators=(",", ":")).encode("utf-8")
        req = urllib.request.Request(
            self.endpoint,
            data=body,
            headers={
                "Authorization": "Bearer " + self.access_token,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with open_no_redirect(req, timeout=self.timeout) as response:
                status = getattr(response, "status", 200)
                if status == 429:
                    raise BufferProviderError(
                        "buffer_rate_limited", retryable=not mutation, ambiguous=mutation
                    )
                if status >= 500:
                    raise BufferProviderError(
                        "buffer_server_error", retryable=not mutation, ambiguous=mutation
                    )
                if status in (401, 403):
                    raise BufferProviderError("buffer_authorization_rejected")
                if status not in (200, 201):
                    raise BufferProviderError("buffer_http_rejected")
                data = _read_json_response(response)
        except urllib.error.HTTPError as error:
            if error.code == 429:
                raise BufferProviderError(
                    "buffer_rate_limited", retryable=not mutation, ambiguous=mutation
                ) from None
            if error.code in (408, 500, 502, 503, 504):
                # A mutation may have been accepted before the response failed.
                raise BufferProviderError(
                    "buffer_server_error", retryable=not mutation, ambiguous=mutation
                ) from None
            if error.code in (401, 403):
                raise BufferProviderError("buffer_authorization_rejected") from None
            raise BufferProviderError("buffer_http_rejected") from None
        except (urllib.error.URLError, TimeoutError, OSError):
            if mutation:
                # A mutation may have reached Buffer even when its response was lost.
                raise BufferProviderError("buffer_transport_outcome_unknown", ambiguous=True) from None
            raise BufferProviderError("buffer_transport_error", retryable=True) from None

        errors = data.get("errors")
        if errors:
            # Do not assume a GraphQL mutation error proves that no side effect occurred.
            raise BufferProviderError("buffer_graphql_rejected", ambiguous=mutation)
        result = data.get("data")
        if not isinstance(result, dict):
            raise BufferProviderError("buffer_invalid_graphql_envelope")
        return result

    def get_organizations(self) -> list[dict[str, str]]:
        result = self.graphql(
            "query { account { organizations { id name } } }"
        )
        account = result.get("account")
        organizations = account.get("organizations") if isinstance(account, dict) else None
        if not isinstance(organizations, list) or len(organizations) > 100:
            raise BufferProviderError("buffer_organizations_invalid")
        output = []
        for item in organizations:
            if not isinstance(item, dict):
                raise BufferProviderError("buffer_organizations_invalid")
            output.append({
                "id": _bounded_text(item.get("id"), 512),
                "name": _bounded_text(item.get("name"), 256),
            })
        return output

    def get_channels(self, organization_id: str) -> list[BufferChannel]:
        organization_id = _bounded_text(organization_id, 512)
        org = json.dumps(organization_id, ensure_ascii=False)
        result = self.graphql(
            "query { channels(input: { organizationId: " + org + " }) "
            "{ id name service type isDisconnected isLocked isQueuePaused } }"
        )
        channels = result.get("channels")
        if not isinstance(channels, list) or len(channels) > 500:
            raise BufferProviderError("buffer_channels_invalid")
        output = []
        for item in channels:
            if not isinstance(item, dict):
                raise BufferProviderError("buffer_channels_invalid")
            channel_id = _bounded_text(item.get("id"), 512)
            name = _bounded_text(item.get("name"), 256)
            service = _bounded_text(item.get("service"), 64).lower()
            channel_type = item.get("type")
            is_disconnected = item.get("isDisconnected")
            is_locked = item.get("isLocked")
            is_queue_paused = item.get("isQueuePaused")
            if (
                not isinstance(channel_type, str) or len(channel_type) > 64
                or not isinstance(is_disconnected, bool)
                or not isinstance(is_locked, bool)
                or not isinstance(is_queue_paused, bool)
            ):
                raise BufferProviderError("buffer_channels_invalid")
            output.append(BufferChannel(
                channel_id, name, service, channel_type,
                is_disconnected, is_locked, is_queue_paused,
            ))
        return output

    def create_linkedin_text_post(
        self,
        *,
        organization_id: str,
        channel_id: str,
        text: str,
        due_at: datetime,
    ) -> BufferPostReceipt:
        organization_id = _bounded_text(organization_id, 512)
        channel_id = _bounded_text(channel_id, 512)
        # Fail closed unless the selected channel is confirmed as a personal LinkedIn profile.
        channels = self.get_channels(organization_id)
        selected_channel = next((item for item in channels if item.id == channel_id), None)
        if (
            selected_channel is None
            or selected_channel.service != "linkedin"
            or selected_channel.channel_type != "profile"
            or selected_channel.is_disconnected
            or selected_channel.is_locked
            or selected_channel.is_queue_paused
        ):
            raise ValueError("selected Buffer channel is not a verified personal LinkedIn profile")
        if not isinstance(text, str) or not 1 <= len(text.strip()) <= 3000:
            raise ValueError("LinkedIn text post must contain 1–3000 characters")
        if not isinstance(due_at, datetime) or due_at.tzinfo is None:
            raise ValueError("due_at must be timezone-aware")
        due_utc = due_at.astimezone(timezone.utc)
        if due_utc <= datetime.now(timezone.utc):
            raise ValueError("due_at must be in the future")
        scheduled_utc = due_utc.replace(microsecond=(due_utc.microsecond // 1000) * 1000)
        text_literal = json.dumps(text.strip(), ensure_ascii=False)
        channel_literal = json.dumps(channel_id, ensure_ascii=False)
        due_literal = json.dumps(scheduled_utc.isoformat(timespec="milliseconds").replace("+00:00", "Z"))
        query = (
            "mutation { createPost(input: { text: " + text_literal
            + " channelId: " + channel_literal
            + " schedulingType: automatic mode: customScheduled dueAt: " + due_literal
            + " }) { ... on PostActionSuccess { post { id text dueAt status channelId } } "
            + "... on MutationError { message } } }"
        )
        result = self.graphql(query, mutation=True)
        action = result.get("createPost")
        if not isinstance(action, dict):
            raise BufferProviderError("buffer_create_post_invalid")
        post = action.get("post")
        if not isinstance(post, dict):
            # A provider-side MutationError is a definitive rejection.
            if isinstance(action.get("message"), str):
                raise BufferProviderError("buffer_create_post_rejected")
            raise BufferProviderError("buffer_create_post_invalid")
        post_id = _bounded_text(post.get("id"), 512)
        returned_text = post.get("text")
        if not isinstance(returned_text, str) or returned_text != text.strip():
            raise BufferProviderError("buffer_create_post_content_mismatch", ambiguous=True)
        returned_due = post.get("dueAt")
        returned_status = post.get("status")
        returned_channel = post.get("channelId")
        if (
            not isinstance(returned_due, str)
            or not isinstance(returned_status, str)
            or returned_channel != channel_id
        ):
            raise BufferProviderError("buffer_create_post_receipt_incomplete", ambiguous=True)
        try:
            parsed_due = datetime.fromisoformat(returned_due.replace("Z", "+00:00"))
        except ValueError:
            raise BufferProviderError("buffer_create_post_due_time_invalid", ambiguous=True) from None
        if parsed_due.tzinfo is None or parsed_due.astimezone(timezone.utc) != scheduled_utc:
            raise BufferProviderError("buffer_create_post_due_time_mismatch", ambiguous=True)
        if returned_status != "scheduled":
            raise BufferProviderError("buffer_create_post_status_unexpected", ambiguous=True)
        return BufferPostReceipt(post_id, returned_text, returned_due, returned_status, returned_channel)

    def find_exact_scheduled_post(
        self,
        *,
        organization_id: str,
        channel_id: str,
        text: str,
        due_at: datetime,
        first: int = 100,
    ) -> BufferPostMatch:
        """Read-only reconciliation. Only one exact match is considered resolved."""
        organization_id = _bounded_text(organization_id, 512)
        channel_id = _bounded_text(channel_id, 512)
        if not isinstance(text, str) or not text.strip():
            raise ValueError("text is required")
        if not isinstance(due_at, datetime) or due_at.tzinfo is None:
            raise ValueError("due_at must be timezone-aware")
        first = max(1, min(int(first), 100))
        org = json.dumps(organization_id, ensure_ascii=False)
        channel = json.dumps(channel_id, ensure_ascii=False)
        query = (
            "query { posts(first: " + str(first)
            + ", input: { organizationId: " + org
            + ", filter: { channelIds: [" + channel
            + "], status: [scheduled, sent] } }) { edges { node { id text dueAt status channelId } } "
            + "pageInfo { hasNextPage endCursor } } }"
        )
        result = self.graphql(query)
        connection = result.get("posts")
        edges = connection.get("edges") if isinstance(connection, dict) else None
        page_info = connection.get("pageInfo") if isinstance(connection, dict) else None
        if not isinstance(edges, list) or not isinstance(page_info, dict):
            raise BufferProviderError("buffer_posts_invalid")
        if page_info.get("hasNextPage") is True:
            return BufferPostMatch("incomplete")
        expected_due = due_at.astimezone(timezone.utc)
        matches = []
        for edge in edges:
            node = edge.get("node") if isinstance(edge, dict) else None
            if not isinstance(node, dict):
                raise BufferProviderError("buffer_posts_invalid")
            if (
                node.get("channelId") == channel_id
                and node.get("text") == text.strip()
                and isinstance(node.get("dueAt"), str)
            ):
                try:
                    actual_due = datetime.fromisoformat(node["dueAt"].replace("Z", "+00:00"))
                except ValueError:
                    continue
                if actual_due.tzinfo is not None and actual_due.astimezone(timezone.utc) == expected_due:
                    matches.append(BufferPostReceipt(
                        _bounded_text(node.get("id"), 512),
                        node["text"],
                        node["dueAt"],
                        node.get("status") if isinstance(node.get("status"), str) else None,
                        channel_id,
                    ))
        if len(matches) == 1:
            return BufferPostMatch("matched", matches[0])
        if len(matches) > 1:
            return BufferPostMatch("multiple")
        return BufferPostMatch("not_found")
