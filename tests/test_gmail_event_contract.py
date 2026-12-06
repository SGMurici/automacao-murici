import unittest
import uuid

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


class GmailEventContractTests(unittest.TestCase):
    def test_accepts_supported_gmail_sync_event(self):
        args = valid_args()
        result = validate_gmail_sync_event(**args)
        self.assertEqual(str(result), args["payload"]["external_connection_id"])

    def test_rejects_invalid_event_contract(self):
        invalid_values = [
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
        ]
        for field, value in invalid_values:
            with self.subTest(field=field, value=value):
                args = valid_args()
                args[field] = value
                with self.assertRaises(GmailEventContractError):
                    validate_gmail_sync_event(**args)


if __name__ == "__main__":
    unittest.main()
