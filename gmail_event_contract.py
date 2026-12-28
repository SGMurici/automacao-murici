"""Versioned, fail-closed contract for Gmail synchronization events.

This module validates an already-claimed event envelope. It does not claim,
acknowledge, retry, publish, access the database, or call Google APIs.
"""
import uuid


GMAIL_CONSUMER_KEY = "gmail_integrations"
GMAIL_SYNC_EVENT_TYPE = "gmail.connection.sync.requested"
GMAIL_SYNC_SCHEMA_VERSION = 1


class GmailEventContractError(ValueError):
    """Raised when an event is outside the supported Gmail contract."""


def _canonical_uuid(value, field):
    if not isinstance(value, str):
        raise GmailEventContractError(f"{field} must be a UUID string")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError, TypeError) as exc:
        raise GmailEventContractError(f"{field} must be a UUID string") from exc
    if str(parsed) != value.lower():
        raise GmailEventContractError(f"{field} must use canonical UUID form")
    return parsed


def validate_gmail_sync_event(*, consumer_key, event_type, tenant_id, payload):
    """Validate the claimed event envelope and return its connection UUID.

    Tenant identity is validated for envelope integrity only. Authorization is
    always enforced by the database capability using the event row's tenant.
    """
    if consumer_key != GMAIL_CONSUMER_KEY:
        raise GmailEventContractError("unexpected consumer")
    if event_type != GMAIL_SYNC_EVENT_TYPE:
        raise GmailEventContractError("unsupported event type")
    _canonical_uuid(tenant_id, "tenant_id")
    if not isinstance(payload, dict):
        raise GmailEventContractError("payload must be an object")
    if set(payload) != {"schema_version", "external_connection_id"}:
        raise GmailEventContractError("payload fields do not match schema v1")
    if type(payload.get("schema_version")) is not int or payload["schema_version"] != GMAIL_SYNC_SCHEMA_VERSION:
        raise GmailEventContractError("unsupported Gmail sync payload version")
    return _canonical_uuid(payload.get("external_connection_id"), "external_connection_id")
