import hashlib
import unittest

from kappa_sync_consumer import (
    KappaSyncDomainError,
    canonical_json,
    validate_domain_envelope,
)


class KappaSyncDomainEnvelopeTests(unittest.TestCase):
    def test_create_and_update_require_matching_record_identity(self):
        payload = {"baseRevision": 0, "record": {"id": "profile-1", "summary": "Career"}}
        self.assertEqual((0, payload["record"]), validate_domain_envelope(
            payload, "CAREER_PROFILE", "profile-1", "CREATE"
        ))
        updated = {"baseRevision": 3, "record": {"id": "profile-1", "summary": "Updated"}}
        self.assertEqual(3, validate_domain_envelope(
            updated, "CAREER_PROFILE", "profile-1", "UPDATE"
        )[0])

    def test_delete_has_no_record_and_requires_revision(self):
        self.assertEqual((4, None), validate_domain_envelope(
            {"baseRevision": 4}, "APPLICATION", "application-1", "DELETE"
        ))

    def test_only_four_approved_aggregates_are_accepted(self):
        for aggregate in ("CAREER_PROFILE", "COMPETENCY", "CAREER_GOAL", "APPLICATION"):
            record_id = "aggregate-1"
            self.assertEqual(record_id, validate_domain_envelope(
                {"baseRevision": 0, "record": {"id": record_id}},
                aggregate, record_id, "CREATE",
            )[1]["id"])
        with self.assertRaises(KappaSyncDomainError):
            validate_domain_envelope(
                {"baseRevision": 0, "record": {"id": "x"}},
                "JOB_OPPORTUNITY", "x", "CREATE",
            )

    def test_revision_must_be_integer_not_boolean_or_negative(self):
        for revision in (True, -1, "0", 1.5):
            with self.subTest(revision=revision), self.assertRaises(KappaSyncDomainError):
                validate_domain_envelope(
                    {"baseRevision": revision, "record": {"id": "x"}},
                    "CAREER_PROFILE", "x", "CREATE",
                )

    def test_rejects_payload_shape_and_aggregate_identity_mismatch(self):
        invalid = [
            ({"baseRevision": 0, "record": {"id": "other"}}, "CAREER_PROFILE", "x", "CREATE"),
            ({"baseRevision": 0, "record": {"id": "x"}, "extra": 1}, "CAREER_PROFILE", "x", "CREATE"),
            ({"baseRevision": 0, "record": {"id": "x"}}, "CAREER_PROFILE", "x", "DELETE"),
            ({"baseRevision": 0}, "CAREER_PROFILE", "x", "UPDATE"),
        ]
        for payload, aggregate, aggregate_id, operation in invalid:
            with self.subTest(payload=payload), self.assertRaises(KappaSyncDomainError):
                validate_domain_envelope(payload, aggregate, aggregate_id, operation)

    def test_canonical_json_is_stable_for_digest_and_enforces_utf8(self):
        left = canonical_json({"b": 2, "a": "ação"})
        right = canonical_json({"a": "ação", "b": 2})
        self.assertEqual(left, right)
        self.assertEqual(hashlib.sha256(left).hexdigest(), hashlib.sha256(right).hexdigest())


if __name__ == "__main__":
    unittest.main()
