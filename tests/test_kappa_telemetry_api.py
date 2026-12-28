from decimal import Decimal
from unittest.mock import MagicMock

import pytest

from kappa_telemetry_api import record_cost_event, _unit_cost


def test_record_cost_event_writes_only_aggregate_counters():
    connection = MagicMock()
    cursor = connection.__enter__.return_value.cursor.return_value.__enter__.return_value
    record_cost_event(
        lambda: connection, "00000000-0000-0000-0000-000000000001",
        "a" * 64, "paid_extraction", 120, 35, 0, Decimal("0.0042")
    )
    assert cursor.execute.call_count == 1
    sql, params = cursor.execute.call_args.args
    assert "kappa_ai_cost_events" in sql
    assert params[2:6] == ("paid_extraction", 120, 35, 0)
    assert params[6] == Decimal("0.0042")
    connection.__enter__.return_value.commit.assert_called_once()


@pytest.mark.parametrize("operation", ["raw_document", "email_body", "user_name"])
def test_record_cost_event_rejects_unknown_operation(operation):
    with pytest.raises(ValueError):
        record_cost_event(lambda: None, "tenant", "a" * 64, operation)


def test_cost_rate_is_non_negative_and_finite(monkeypatch):
    monkeypatch.setenv("KAPPA_GEMINI_PAID_INPUT_BRL_PER_MILLION", "12.5")
    assert _unit_cost("KAPPA_GEMINI_PAID_INPUT_BRL_PER_MILLION") == Decimal("12.5")
    monkeypatch.setenv("KAPPA_GEMINI_PAID_INPUT_BRL_PER_MILLION", "-1")
    assert _unit_cost("KAPPA_GEMINI_PAID_INPUT_BRL_PER_MILLION") == Decimal("0")
