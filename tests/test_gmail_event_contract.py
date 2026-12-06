import uuid

import pytest

from gmail_event_contract import (
    GMAIL_CONSUMER_KEY,
    GMAIL_SYNC_EVENT_TYPE,
    GmailEventContractError,
    validate_gmail_sync_event,
)


def valid_args():
    return {
        "consumer_key": GMAIL_CONSUMER_KEY,
        "event_type": GMAIL_SYNC_EVENT_TYPE,
        "tenant_id": str(uuid.uuid4()),
        "payload": {
            "schema_version": 1,
            "external_connection_id": str(uuid.uuid4()),
        },
    }


def test_accepts_supported_gmail_sync_event():
    args = valid_args()
    result = validate_gmail_sync_event(**args)
    assert str(result) == args["payload"]["external_connection_id"]


@pytest.mark.parametrize("field,value", [
    ("consumer_key", "calendar_sync"),
    ("event_type", "gmail.message.send.requested"),
    ("tenant_id", "not-a-uuid"),
    ("payload", None),
    ("payload", []),
    ("payload", {"schema_version": 1}),
    ("payload", {"schema_version": 2, "external_connection_id": str(uuid.uuid4())}),
    ("payload", {"schema_version": True, "external_connection_id": str(uuid.uuid4())}),
    ("payload", {"schema_version": 1, "external_connection_id": "not-a-uuid"}),
    ("payload", {"schema_version": 1, "external_connection_id": str(uuid.uuid4()), "tenant_id": str(uuid.uuid4())}),
])
def test_rejects_invalid_event_contract(field, value):
    args = valid_args()
    args[field] = value
    with pytest.raises(GmailEventContractError):
        validate_gmail_sync_event(**args)
