import unittest
from decimal import Decimal
from unittest.mock import MagicMock

from kappa_telemetry_api import record_cost_event, _unit_cost


class CostTelemetryUnitTests(unittest.TestCase):
    def test_record_cost_event_writes_aggregate_counters_only(self):
        connection = MagicMock()
        cursor = connection.__enter__.return_value.cursor.return_value.__enter__.return_value
        record_cost_event(
            lambda: connection, "00000000-0000-0000-0000-000000000001",
            "a" * 64, "paid_extraction", 120, 35, 0, Decimal("0.0042")
        )
        args = cursor.execute.call_args.args
        self.assertIn("kappa_record_ai_cost_event_for_session", args[0])
        self.assertEqual(args[1][2:6], ("paid_extraction", 120, 35, 0))
        self.assertEqual(args[1][6], Decimal("0.0042"))
        connection.__enter__.return_value.commit.assert_called_once()

    def test_unknown_operation_is_rejected(self):
        with self.assertRaises(ValueError):
            record_cost_event(lambda: None, "tenant", "a" * 64, "raw_document")

    def test_negative_counter_is_rejected(self):
        with self.assertRaises(ValueError):
            record_cost_event(lambda: None, "tenant", "a" * 64, "paid_extraction", -1)

    def test_cost_rate_is_non_negative_and_finite(self):
        import os
        old = os.environ.get("KAPPA_GEMINI_PAID_INPUT_BRL_PER_MILLION")
        try:
            os.environ["KAPPA_GEMINI_PAID_INPUT_BRL_PER_MILLION"] = "12.5"
            self.assertEqual(_unit_cost("KAPPA_GEMINI_PAID_INPUT_BRL_PER_MILLION"), Decimal("12.5"))
            os.environ["KAPPA_GEMINI_PAID_INPUT_BRL_PER_MILLION"] = "-1"
            self.assertEqual(_unit_cost("KAPPA_GEMINI_PAID_INPUT_BRL_PER_MILLION"), Decimal("0"))
        finally:
            if old is None:
                os.environ.pop("KAPPA_GEMINI_PAID_INPUT_BRL_PER_MILLION", None)
            else:
                os.environ["KAPPA_GEMINI_PAID_INPUT_BRL_PER_MILLION"] = old
