"""Tenant-bound reward intents and signed AdMob SSV crediting."""
import base64
import hashlib
import hmac
import logging
import os
import re
import uuid

from flask import Blueprint, jsonify, request
from psycopg import sql as psql

import identity_core
from admob_ssv_verifier import (
    AdMobSSVError,
    AdMobSSVKeyFetchError,
    verify_admob_ssv_query,
)


def _enabled():
    return os.environ.get("ADMOB_SSV_ENABLED", "false").strip().lower() in {
        "1", "true", "yes", "on"
    }


def _positive_env_int(name, default, minimum=1, maximum=1000):
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError) as error:
        raise ValueError("invalid_reward_configuration") from error
    if not minimum <= value <= maximum:
        raise ValueError("invalid_reward_configuration")
    return value


def _intent_hmac_key():
    value = os.environ.get("ADMOB_REWARD_INTENT_HMAC_KEY", "")
    encoded = value.encode("utf-8")
    if len(encoded) < 32:
        raise ValueError("reward_intent_key_unavailable")
    return encoded


def _custom_data_token(secret, tenant_id, session_token_hash, request_id):
    message = f"kappa-admob-ssv-v1|{tenant_id}|{session_token_hash}|{request_id}".encode("utf-8")
    digest = hmac.new(secret, message, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def create_admob_ssv_blueprint(get_db_connection, safe_error_response, capability_schema="public"):
    bp = Blueprint("admob_ssv", __name__)
    capability_schema_sql = psql.Identifier(capability_schema)

    @bp.after_request
    def _set_admob_security_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    def _bearer_token():
        authorization = request.headers.get("Authorization", "")
        scheme, separator, token = authorization.partition(" ")
        if (
            not separator
            or scheme.lower() != "bearer"
            or not token
            or token.strip() != token
            or len(token) > 512
        ):
            return None
        return token

    def _tenant_id():
        raw = request.headers.get("X-Tenant-ID", "").strip()
        try:
            return str(uuid.UUID(raw))
        except (ValueError, TypeError, AttributeError):
            return None

    def _reward_configuration():
        configured_ad_unit_id = os.environ.get("ADMOB_REWARDED_AD_UNIT_ID", "").strip()
        ad_unit_match = re.fullmatch(
            r"ca-app-pub-[0-9]{16}/([0-9]{10})",
            configured_ad_unit_id,
        )
        if ad_unit_match is None:
            raise ValueError("reward_configuration_unavailable")
        # AdMob SSV sends only the 10-digit ad-unit suffix in its signed
        # `ad_unit` parameter, not the full ca-app-pub-... identifier.
        ad_unit_id = ad_unit_match.group(1)
        reward_item = os.environ.get("ADMOB_REWARDED_REWARD_ITEM", "kappa_ai_credit").strip()
        reward_amount = _positive_env_int("ADMOB_REWARDED_REWARD_AMOUNT", 1)
        credit_amount = _positive_env_int("ADMOB_REWARDED_CREDIT_AMOUNT", 1)
        ttl_seconds = _positive_env_int(
            "ADMOB_REWARD_INTENT_TTL_SECONDS", 3600, minimum=60, maximum=86400
        )
        if not reward_item or len(reward_item) > 80:
            raise ValueError("reward_configuration_unavailable")
        return ad_unit_id, reward_item, reward_amount, credit_amount, ttl_seconds

    @bp.post("/api/v1/ads/reward-intents")
    def create_reward_intent():
        if not _enabled():
            return jsonify({"status": "indisponivel", "mensagem": "Recompensas AdMob estão desabilitadas nesta implantação."}), 503
        token = _bearer_token()
        tenant_id = _tenant_id()
        if not token:
            return jsonify({"status": "erro", "mensagem": "Autenticação necessária."}), 401
        if not tenant_id:
            return jsonify({"status": "erro", "mensagem": "X-Tenant-ID inválido ou ausente."}), 400
        if not request.is_json:
            return jsonify({"status": "erro", "mensagem": "A requisição deve utilizar JSON."}), 400
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"status": "erro", "mensagem": "JSON inválido."}), 400
        try:
            secret = _intent_hmac_key()
            ad_unit_id, reward_item, reward_amount, credit_amount, ttl_seconds = _reward_configuration()
        except ValueError:
            return jsonify({"status": "indisponivel", "mensagem": "A configuração de recompensa não está pronta no servidor."}), 503
        try:
            request_id = str(uuid.UUID(str(data.get("client_request_id", ""))))
        except (ValueError, TypeError, AttributeError):
            return jsonify({"status": "erro", "mensagem": "client_request_id deve ser um UUID válido."}), 400
        try:
            session_hash = identity_core.hash_session_token(token)
        except ValueError:
            return jsonify({"status": "erro", "mensagem": "Sessão inválida ou expirada."}), 401

        custom_data = _custom_data_token(secret, tenant_id, session_hash, request_id)
        token_hash = hashlib.sha256(custom_data.encode("ascii")).hexdigest()
        try:
            with get_db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        psql.SQL(
                            "SELECT authorized,intent_id,expires_at,reason "
                            "FROM {}.kappa_create_admob_reward_intent_for_session(%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                        ).format(capability_schema_sql),
                        (
                            session_hash, tenant_id, request_id, token_hash,
                            ad_unit_id, reward_item, reward_amount, credit_amount, ttl_seconds,
                        ),
                    )
                    row = cur.fetchone()
                    if not row:
                        conn.rollback()
                        return safe_error_response("Não foi possível reservar a intenção de recompensa.")
                conn.commit()
            authorized, intent_id, expires_at, reason = row
            if not authorized:
                if reason == "unauthorized":
                    return jsonify({"status": "erro", "mensagem": "Sessão inválida ou tenant sem vínculo ativo."}), 401
                if reason == "too_many_pending":
                    return jsonify({"status": "erro", "mensagem": "Há recompensas pendentes demais. Aguarde ou conclua uma tentativa anterior."}), 429
                if reason == "duplicate_request":
                    return jsonify({"status": "erro", "mensagem": "Este identificador já foi usado; gere uma nova solicitação."}), 409
                return jsonify({"status": "erro", "mensagem": "A intenção de recompensa foi rejeitada."}), 400
            status_code = 200 if reason == "replayed" else 201
            return jsonify({
                "status": "ok",
                "reward_intent_id": str(intent_id),
                "custom_data": custom_data,
                "expires_at": expires_at.isoformat(),
                "reward_item": reward_item,
                "reward_amount": reward_amount,
                "credit_amount": credit_amount,
                "requires_server_verification": True,
            }), status_code
        except Exception:
            logging.getLogger(__name__).exception("Falha ao criar intenção de recompensa AdMob")
            return safe_error_response("Não foi possível preparar a recompensa AdMob.")

    @bp.get("/api/v1/ads/ssv-callback")
    def admob_ssv_callback():
        if not _enabled():
            return jsonify({"status": "indisponivel"}), 503
        try:
            callback = verify_admob_ssv_query(request.query_string)
        except AdMobSSVKeyFetchError:
            logging.getLogger(__name__).warning("Servidor de chaves AdMob indisponível para SSV.")
            return jsonify({"status": "indisponivel"}), 503
        except AdMobSSVError:
            return jsonify({"status": "erro", "mensagem": "Callback SSV inválido."}), 400

        # The intent row stores the ad unit and reward contract used at creation.
        # Do not compare against mutable current environment values: a valid
        # callback may arrive after a controlled ad-unit configuration rotation.
        token_hash = hashlib.sha256(callback["custom_data"].encode("ascii")).hexdigest()
        try:
            with get_db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        psql.SQL(
                            "SELECT applied,balance,reason "
                            "FROM {}.kappa_apply_admob_ssv_reward(%s,%s,%s,%s,%s,%s)"
                        ).format(capability_schema_sql),
                        (
                            token_hash,
                            callback["transaction_id"],
                            callback["ad_unit"],
                            callback["reward_item"],
                            callback["reward_amount"],
                            callback["timestamp"],
                        ),
                    )
                    row = cur.fetchone()
                    if not row:
                        conn.rollback()
                        return safe_error_response("Não foi possível registrar o callback SSV.")
                conn.commit()
            applied, balance, reason = row
            if reason in {"credited", "duplicate"}:
                return jsonify({
                    "status": "ok",
                    "credited": reason == "credited",
                    "duplicate": reason == "duplicate",
                    "balance": balance,
                }), 200
            if reason == "transaction_conflict":
                return jsonify({"status": "erro", "mensagem": "A transação de recompensa já foi utilizada."}), 409
            if reason in {"invalid_intent", "intent_expired", "intent_consumed", "reward_mismatch", "invalid_callback"}:
                return jsonify({"status": "erro", "mensagem": "A intenção de recompensa não pôde ser validada."}), 400
            return jsonify({"status": "erro", "mensagem": "A recompensa não foi creditada."}), 400
        except Exception:
            logging.getLogger(__name__).exception("Falha ao aplicar recompensa AdMob SSV")
            return safe_error_response("Não foi possível concluir o crédito SSV.")

    @bp.get("/api/v1/ads/reward-intents/<intent_id>")
    def get_reward_intent_status(intent_id):
        if not _enabled():
            return jsonify({"status": "indisponivel"}), 503
        token = _bearer_token()
        tenant_id = _tenant_id()
        if not token:
            return jsonify({"status": "erro", "mensagem": "Autenticação necessária."}), 401
        if not tenant_id:
            return jsonify({"status": "erro", "mensagem": "X-Tenant-ID inválido ou ausente."}), 400
        try:
            normalized_intent_id = str(uuid.UUID(intent_id))
        except (ValueError, TypeError, AttributeError):
            return jsonify({"status": "erro", "mensagem": "Identificador de recompensa inválido."}), 400
        try:
            session_hash = identity_core.hash_session_token(token)
        except ValueError:
            return jsonify({"status": "erro", "mensagem": "Sessão inválida ou expirada."}), 401
        try:
            with get_db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        psql.SQL(
                            "SELECT authorized,intent_status,credited_amount,expires_at,reason "
                            "FROM {}.kappa_get_admob_reward_intent_status_for_session(%s,%s,%s)"
                        ).format(capability_schema_sql),
                        (session_hash, tenant_id, normalized_intent_id),
                    )
                    row = cur.fetchone()
                    if not row:
                        conn.rollback()
                        return safe_error_response("Não foi possível consultar a intenção de recompensa.")
                conn.commit()
            authorized, intent_status, credited_amount, expires_at, reason = row
            if not authorized:
                return jsonify({"status": "erro", "mensagem": "Sessão inválida ou tenant sem vínculo ativo."}), 401
            if reason == "not_found":
                return jsonify({"status": "erro", "mensagem": "Intenção de recompensa não encontrada neste espaço de trabalho."}), 404
            if intent_status not in {"pending", "credited", "expired"}:
                return safe_error_response("O servidor retornou um estado de recompensa inválido.")
            return jsonify({
                "status": "ok",
                "reward_intent_id": normalized_intent_id,
                "intent_status": intent_status,
                "credited_amount": credited_amount if intent_status == "credited" else 0,
                "expires_at": expires_at.isoformat() if expires_at else None,
            }), 200
        except Exception:
            logging.getLogger(__name__).exception("Falha ao consultar status individual da recompensa AdMob")
            return safe_error_response("Não foi possível consultar o status da recompensa.")

    @bp.get("/api/v1/ai/credits")
    def get_paid_ai_credit_balance():
        if not _enabled():
            return jsonify({"status": "indisponivel"}), 503
        token = _bearer_token()
        tenant_id = _tenant_id()
        if not token:
            return jsonify({"status": "erro", "mensagem": "Autenticação necessária."}), 401
        if not tenant_id:
            return jsonify({"status": "erro", "mensagem": "X-Tenant-ID inválido ou ausente."}), 400
        try:
            session_hash = identity_core.hash_session_token(token)
        except ValueError:
            return jsonify({"status": "erro", "mensagem": "Sessão inválida ou expirada."}), 401
        try:
            with get_db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        psql.SQL(
                            "SELECT authorized,balance,reason "
                            "FROM {}.kappa_get_paid_ai_credit_balance_for_session(%s,%s)"
                        ).format(capability_schema_sql),
                        (session_hash, tenant_id),
                    )
                    row = cur.fetchone()
                    if not row:
                        conn.rollback()
                        return safe_error_response("Não foi possível consultar o saldo de créditos.")
                conn.commit()
            authorized, balance, reason = row
            if not authorized:
                return jsonify({"status": "erro", "mensagem": "Sessão inválida ou tenant sem vínculo ativo."}), 401
            return jsonify({"status": "ok", "balance": balance, "reason": reason}), 200
        except Exception:
            logging.getLogger(__name__).exception("Falha ao consultar saldo de créditos de IA")
            return safe_error_response("Não foi possível consultar o saldo de créditos.")

    return bp
