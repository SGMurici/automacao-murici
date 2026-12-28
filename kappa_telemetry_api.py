"""Tenant/session-bound aggregate cost telemetry. No PII or prompt/document content."""
import os
import uuid
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

from flask import Blueprint, jsonify, request
import identity_core


OPERATIONS = {"paid_extraction", "free_editorial", "free_assistant", "visual_kit", "ssv_credit"}


def _unit_cost(name):
    try:
        value = Decimal(os.environ.get(name, "0"))
        return value if value.is_finite() and value >= 0 else Decimal("0")
    except (InvalidOperation, TypeError, ValueError):
        return Decimal("0")


def record_cost_event(get_db_connection, tenant_id, session_hash, operation,
                      input_tokens=0, output_tokens=0, credits=0, estimated_cost_brl=Decimal("0")):
    if operation not in OPERATIONS:
        raise ValueError("invalid_telemetry_operation")
    if any(isinstance(v, bool) or not isinstance(v, int) or v < 0
           for v in (input_tokens, output_tokens, credits)):
        raise ValueError("invalid_telemetry_counter")
    cost = Decimal(str(estimated_cost_brl))
    if not cost.is_finite() or cost < 0:
        raise ValueError("invalid_telemetry_cost")
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT public.kappa_record_ai_cost_event_for_session(%s,%s,%s,%s::integer,%s::integer,%s::integer,%s::numeric)",
                (session_hash, tenant_id, operation, input_tokens, output_tokens, credits, cost),
            )
        conn.commit()


def _auth_context():
    auth = request.headers.get("Authorization", "")
    scheme, _, token = auth.partition(" ")
    if scheme.lower() != "bearer" or not token or token.strip() != token or len(token) > 512:
        return None, None, (jsonify({"status": "erro", "mensagem": "Autenticação necessária."}), 401)
    try:
        tenant_id = str(uuid.UUID(request.headers.get("X-Tenant-ID", "")))
        session_hash = identity_core.hash_session_token(token)
    except (ValueError, TypeError, AttributeError):
        return None, None, (jsonify({"status": "erro", "mensagem": "Sessão ou tenant inválido."}), 401)
    return session_hash, tenant_id, None


def _admob_margin_ratio():
    try:
        value = Decimal(os.environ.get("KAPPA_ADMOB_PLATFORM_MARGIN_RATIO", "0.30"))
        if value.is_finite() and Decimal("0") <= value <= Decimal("1"):
            return value
    except (InvalidOperation, TypeError, ValueError):
        pass
    return Decimal("0.30")


def _admob_margin_summary(validated_credits):
    # SSV does not carry impression-level paid revenue; this BRL split is explicitly estimated.
    try:
        per_ad_credits = max(1, int(os.environ.get("ADMOB_REWARDED_CREDIT_AMOUNT", "1")))
    except (TypeError, ValueError):
        per_ad_credits = 1
    try:
        per_ad_revenue = Decimal(os.environ.get("KAPPA_ADMOB_REWARDED_REVENUE_BRL_PER_AD", "0"))
        if not per_ad_revenue.is_finite() or per_ad_revenue < 0:
            per_ad_revenue = Decimal("0")
    except (InvalidOperation, TypeError, ValueError):
        per_ad_revenue = Decimal("0")
    ads = max(0, int(validated_credits or 0)) // per_ad_credits
    gross = (per_ad_revenue * ads).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    ratio = _admob_margin_ratio()
    retained = (gross * ratio).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    return {"platform_margin_ratio": str(ratio), "rewarded_ads_count_estimated": ads,
            "gross_revenue_brl_estimated": str(gross),
            "platform_margin_retained_brl_estimated": str(retained),
            "user_credit_value_brl_estimated": str(gross-retained),
            "revenue_source": "KAPPA_ADMOB_REWARDED_REVENUE_BRL_PER_AD",
            "ad_revenue_is_estimate": True, "ssv_callback_contains_paid_revenue": False}


def create_cost_telemetry_blueprint(get_db_connection):
    bp = Blueprint("kappa_cost_telemetry", __name__)

    @bp.get("/api/v1/telemetry/cost-summary")
    def cost_summary():
        session_hash, tenant_id, error = _auth_context()
        if error:
            return error
        try:
            with get_db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT user_id FROM public.kappa_resolve_session_tenant_context(%s,%s,false)",
                        (session_hash, tenant_id),
                    )
                    identity = cur.fetchone()
                    if not identity or not identity[0]:
                        return jsonify({"status": "erro", "mensagem": "Sessão inválida ou tenant sem vínculo ativo."}), 401
                    cur.execute(
                        "SELECT operation,input_tokens,output_tokens,credits,estimated_cost_brl,calls "
                        "FROM public.kappa_get_ai_cost_summary_for_session(%s,%s)",
                        (session_hash, tenant_id),
                    )
                    rows = cur.fetchall()
                    cur.execute(
                        "SELECT balance,ssv_credits_validated "
                        "FROM public.kappa_get_ai_cost_credit_summary_for_session(%s,%s)",
                        (session_hash, tenant_id),
                    )
                    balance_row = cur.fetchone()
            operations = []
            total_input = total_output = total_credits = total_calls = 0
            total_cost = Decimal("0")
            for row in rows:
                operation, input_tokens, output_tokens, credits, cost, calls = row
                item = {
                    "operation": operation, "input_tokens": int(input_tokens),
                    "output_tokens": int(output_tokens), "credits": int(credits),
                    "estimated_cost_brl": str(cost), "calls": int(calls),
                }
                operations.append(item)
                total_input += int(input_tokens)
                total_output += int(output_tokens)
                total_credits += int(credits)
                total_calls += int(calls)
                total_cost += Decimal(str(cost))
            return jsonify({
                "status": "ok", "currency": "BRL", "scope": "current_session",
                "totals": {"input_tokens": total_input, "output_tokens": total_output,
                           "credits": total_credits, "calls": total_calls,
                           "estimated_cost_brl": str(total_cost)},
                "paid_tokens": sum(x["input_tokens"] + x["output_tokens"] for x in operations if x["operation"] == "paid_extraction"),
                "free_tokens": sum(x["input_tokens"] + x["output_tokens"] for x in operations if x["operation"] in {"free_editorial", "free_assistant"}),
                "ssv_balance": int(balance_row[0]) if balance_row else 0,
                "ssv_credits_validated": int(balance_row[1]) if balance_row else 0,
                "ssv_margin": _admob_margin_summary(int(balance_row[1]) if balance_row else 0),
                "operations": operations,
                "costs_are_estimates": True,
            }), 200
        except Exception:
            return jsonify({"status": "erro", "mensagem": "Resumo de custos temporariamente indisponível."}), 503

    return bp
