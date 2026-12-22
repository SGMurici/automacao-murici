"""Versioned server-issued HMAC attestation for approved LinkedIn envelopes.

The Android client never receives the HMAC key. The authenticated API signs an
exact, normalized envelope after issuing the one-use editorial approval ticket;
Android relays that opaque signature when enqueuing the same envelope.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from typing import Any, Mapping


SIGNATURE_VERSION = "v1"
SIGNATURE_PATTERN = re.compile(r"^v1:[0-9a-f]{64}$")
ENVELOPE_FIELDS = (
    "schema_version",
    "tenant_id",
    "client_post_id",
    "approval_id",
    "post_number",
    "title",
    "content",
    "visibility",
    "scheduled_for",
)


class EnvelopeHMACError(ValueError):
    """Invalid HMAC key, envelope or signature."""


def load_hmac_key(encoded_key: str | None) -> bytes:
    """Load a 32-byte URL-safe base64 key from backend-only configuration."""
    if not isinstance(encoded_key, str) or not encoded_key or len(encoded_key) > 128:
        raise EnvelopeHMACError("linkedin_envelope_hmac_key_missing")
    try:
        padded = encoded_key + "=" * (-len(encoded_key) % 4)
        key = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise EnvelopeHMACError("linkedin_envelope_hmac_key_invalid") from exc
    if len(key) != 32:
        raise EnvelopeHMACError("linkedin_envelope_hmac_key_must_be_32_bytes")
    return key


def build_publication_envelope(
    *, tenant_id: str, client_post_id: str, approval_id: str,
    post_number: int | None, title: str | None, content: str,
    visibility: str, scheduled_for: str,
) -> dict[str, Any]:
    """Build the one canonical envelope shared by approval and enqueue routes."""
    if not all(isinstance(value, str) and value for value in (
        tenant_id, client_post_id, approval_id, content, visibility, scheduled_for
    )):
        raise EnvelopeHMACError("linkedin_envelope_required_field_invalid")
    if post_number is not None and (
        isinstance(post_number, bool) or not isinstance(post_number, int) or post_number < 1
    ):
        raise EnvelopeHMACError("linkedin_envelope_post_number_invalid")
    if title is not None and not isinstance(title, str):
        raise EnvelopeHMACError("linkedin_envelope_title_invalid")
    if visibility != "PUBLIC":
        raise EnvelopeHMACError("linkedin_envelope_visibility_invalid")
    if not 10 <= len(content) <= 3000:
        raise EnvelopeHMACError("linkedin_envelope_content_invalid")
    return {
        "schema_version": 1,
        "tenant_id": tenant_id,
        "client_post_id": client_post_id,
        "approval_id": approval_id,
        "post_number": post_number,
        "title": title,
        "content": content,
        "visibility": visibility,
        "scheduled_for": scheduled_for,
    }


def canonical_envelope_bytes(envelope: Mapping[str, Any]) -> bytes:
    if not isinstance(envelope, Mapping) or set(envelope.keys()) != set(ENVELOPE_FIELDS):
        raise EnvelopeHMACError("linkedin_envelope_schema_invalid")
    if type(envelope.get("schema_version")) is not int or envelope.get("schema_version") != 1:
        raise EnvelopeHMACError("linkedin_envelope_version_unsupported")
    try:
        return json.dumps(
            dict(envelope), sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise EnvelopeHMACError("linkedin_envelope_canonicalization_failed") from exc


def sign_publication_envelope(envelope: Mapping[str, Any], key: bytes) -> str:
    if not isinstance(key, bytes) or len(key) != 32:
        raise EnvelopeHMACError("linkedin_envelope_hmac_key_invalid")
    digest = hmac.new(key, canonical_envelope_bytes(envelope), hashlib.sha256).hexdigest()
    return f"{SIGNATURE_VERSION}:{digest}"


def verify_publication_envelope(envelope: Mapping[str, Any], signature: str, key: bytes) -> bool:
    if not isinstance(signature, str) or not SIGNATURE_PATTERN.fullmatch(signature):
        return False
    try:
        expected = sign_publication_envelope(envelope, key)
    except EnvelopeHMACError:
        return False
    return hmac.compare_digest(expected, signature)
