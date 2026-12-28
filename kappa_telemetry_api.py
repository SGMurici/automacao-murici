"""Tenant/session-bound aggregate cost telemetry. Stores no PII or prompt/document content."""
import os
import uuid
from decimal import Decimal, InvalidOperation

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
    values = (input_tokens, output_tokens, credits)
    if any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in values):
        raise ValueError("invalid_telemetry_counter")
    cost = Decimal(str(estimated_cost_brl))
    if not cost.is_finite() or cost < 0:
        raise ValueError("invalid_telemetry_cost")
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """INSERT INTO public.kappa_ai_cost_events
                   (tenant_id,session_hash,operation,input_tokens,output_tokens,credits,estimated_cost_brl)
                   VALUES (%s,%s,%s,%s,%s,%s,%s)""",
                (tenant_id, session_hash, operation, input_tokens, output_tokens, credits, cost),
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
                        """SELECT operation,COALESCE(sum(input_tokens),0),COALESCE(sum(output_tokens),0),
                                  COALESCE(sum(credits),0),COALESCE(sum(estimated_cost_brl),0),
                                  count(*)
                           FROM public.kappa_ai_cost_events
                           WHERE tenant_id=%s AND session_hash=%s
                           GROUP BY operation ORDER BY operation""",
                        (tenant_id, session_hash),
                    )
                    rows = cur.fetchall()
                    cur.execute(
                        """SELECT COALESCE(b.balance,0),COALESCE((SELECT sum(l.credits) FROM public.kappa_ai_credit_ledger l WHERE l.tenant_id=s.tenant_id AND l.user_id=s.user_id AND l.entry_type='reward_credit'),0)
                           FROM public.kappa_resolve_session_tenant_context(%s,%s,false) s
                           LEFT JOIN public.kappa_ai_credit_balances b
                             ON b.tenant_id=s.tenant_id AND b.user_id=s.user_id""",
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
                "ssv_credits_validated": int(balance_row[1]) if balance_row and len(balance_row) > 1 else 0,
                "operations": operations,
                "costs_are_estimates": True,
            }), 200
        except Exception:
            return jsonify({"status": "erro", "mensagem": "Resumo de custos temporariamente indisponível."}), 503

    return bp
