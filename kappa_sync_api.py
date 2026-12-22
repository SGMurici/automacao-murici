"""Session-bound, encrypted, idempotent KAPPA Android sync API v1.

The endpoint stores only tenant-derived Fernet ciphertext and a SHA-256 digest.
It does not apply domain mutations; downstream processing remains a separate,
capability-bound worker/reconciliation slice.
"""
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import uuid

from cryptography.fernet import Fernet
from flask import Blueprint, jsonify, request
import psycopg


SYNC_SCHEMA_VERSION = 1
SYNC_MAX_PAYLOAD_BYTES = 64 * 1024
SYNC_AGGREGATE_TYPES = {
    "CAREER_PROFILE",
    "COMPETENCY",
    "CAREER_GOAL",
    "APPLICATION",
}
SYNC_OPERATIONS = {"CREATE", "UPDATE", "DELETE"}


class KappaSyncContractError(ValueError):
    pass


def _enabled():
    return os.environ.get("KAPPA_SYNC_API_ENABLED", "false").strip().lower() in {
        "1", "true", "yes", "on"
    }


def _canonical_uuid(value, field):
    if not isinstance(value, str):
        raise KappaSyncContractError(f"{field} inválido.")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, TypeError, AttributeError) as error:
        raise KappaSyncContractError(f"{field} inválido.") from error
    if str(parsed) != value.lower():
        raise KappaSyncContractError(f"{field} inválido.")
    return parsed


def validate_sync_request(body, request_id_header, idempotency_header, contract_version_header="1"):
    if not isinstance(body, dict):
        raise KappaSyncContractError("Corpo JSON inválido.")
    expected = {
        "contractVersion", "requestId", "operationId", "idempotencyKey",
        "aggregateType", "aggregateId", "operation", "schemaVersion",
        "createdAtEpochMillis", "payload",
    }
    if set(body) != expected:
        raise KappaSyncContractError("Campos da operação não correspondem ao contrato v1.")
    if contract_version_header != "1" or type(body["contractVersion"]) is not int or body["contractVersion"] != 1:
        raise KappaSyncContractError("Versão de contrato não suportada.")
    request_id = _canonical_uuid(body["requestId"], "requestId")
    if request_id_header != str(request_id):
        raise KappaSyncContractError("Request ID divergente.")
    operation_id = _canonical_uuid(body["operationId"], "operationId")
    idempotency_key = body["idempotencyKey"]
    if (
        not isinstance(idempotency_key, str)
        or not 16 <= len(idempotency_key) <= 128
        or not re.fullmatch(r"[A-Za-z0-9._:-]+", idempotency_key)
        or idempotency_header != idempotency_key
    ):
        raise KappaSyncContractError("Chave de idempotência inválida ou divergente.")
    aggregate_type = body["aggregateType"]
    if aggregate_type not in SYNC_AGGREGATE_TYPES:
        raise KappaSyncContractError("Tipo de agregado não suportado.")
    aggregate_id = body["aggregateId"]
    if not isinstance(aggregate_id, str) or not 1 <= len(aggregate_id) <= 128:
        raise KappaSyncContractError("Identificador de agregado inválido.")
    operation = body["operation"]
    if operation not in SYNC_OPERATIONS:
        raise KappaSyncContractError("Operação não suportada.")
    if type(body["schemaVersion"]) is not int or body["schemaVersion"] != SYNC_SCHEMA_VERSION:
        raise KappaSyncContractError("Versão de payload não suportada.")
    if type(body["createdAtEpochMillis"]) is not int or body["createdAtEpochMillis"] <= 0:
        raise KappaSyncContractError("Data de criação inválida.")
    payload = body["payload"]
    if not isinstance(payload, dict):
        raise KappaSyncContractError("Payload precisa ser um objeto JSON.")
    payload_bytes = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    if not payload_bytes or len(payload_bytes) > SYNC_MAX_PAYLOAD_BYTES:
        raise KappaSyncContractError("Payload excede o limite seguro.")
    return {
        "request_id": str(request_id),
        "operation_id": str(operation_id),
        "idempotency_key": idempotency_key,
        "aggregate_type": aggregate_type,
        "aggregate_id": aggregate_id,
        "operation": operation,
        "schema_version": SYNC_SCHEMA_VERSION,
        "created_at_epoch_millis": body["createdAtEpochMillis"],
        "payload_bytes": payload_bytes,
        "payload_sha256": hashlib.sha256(payload_bytes).hexdigest(),
    }


def configured_sync_keyring():
    raw = os.environ.get("KAPPA_SYNC_ENCRYPTION_KEYS", "").strip()
    if raw:
        try:
            values = json.loads(raw)
        except (TypeError, ValueError) as error:
            raise RuntimeError("KAPPA_SYNC_ENCRYPTION_KEYS inválida.") from error
        if not isinstance(values, dict) or not values:
            raise RuntimeError("KAPPA_SYNC_ENCRYPTION_KEYS inválida.")
    else:
        legacy = os.environ.get("KAPPA_SYNC_ENCRYPTION_KEY", "").strip()
        values = {"1": legacy} if legacy else {}
    keyring = {}
    for raw_version, encoded_key in values.items():
        try:
            version = int(raw_version)
            master = base64.urlsafe_b64decode(encoded_key.encode("ascii"))
        except (ValueError, TypeError, AttributeError, UnicodeEncodeError, binascii.Error) as error:
            raise RuntimeError("Chave de sincronização versionada inválida.") from error
        if version not in (1, 2) or len(master) != 32:
            raise RuntimeError("Chave de sincronização versionada inválida.")
        keyring[version] = encoded_key
    return keyring


def active_sync_key_version():
    try:
        version = int(os.environ.get("KAPPA_SYNC_ENCRYPTION_KEY_VERSION", "1"))
    except (TypeError, ValueError) as error:
        raise RuntimeError("Versão ativa da chave de sincronização inválida.") from error
    if version not in range(1, 33):
        raise RuntimeError("Versão ativa da chave de sincronização inválida.")
    return version


def supported_sync_key_versions():
    return sorted(configured_sync_keyring())


def _master_key_for_version(key_version):
    key = configured_sync_keyring().get(key_version)
    if not key:
        raise RuntimeError("Chave de sincronização solicitada não está disponível.")
    return key


def _tenant_fernet(master_key, tenant_id, key_version=1):
    if not isinstance(master_key, str) or not master_key.strip():
        raise RuntimeError("Chave de sincronização não configurada.")
    try:
        master = base64.urlsafe_b64decode(master_key.encode("ascii"))
    except Exception as error:
        raise RuntimeError("Chave de sincronização inválida.") from error
    if len(master) != 32 or key_version not in (1, 2):
        raise RuntimeError("Chave de sincronização inválida.")
    tenant_key = hmac.new(
        master,
        f"kappa-android-sync:v{key_version}:".encode("ascii") + str(tenant_id).encode("ascii"),
        hashlib.sha256,
    ).digest()
    return Fernet(base64.urlsafe_b64encode(tenant_key))


def encrypt_sync_payload(payload_bytes, tenant_id, master_key=None, key_version=None):
    version = key_version if key_version is not None else (1 if master_key is not None else active_sync_key_version())
    key = master_key if master_key is not None else _master_key_for_version(version)
    return _tenant_fernet(key, tenant_id, version).encrypt(payload_bytes)


def decrypt_sync_payload(ciphertext, tenant_id, key_version=1, master_key=None):
    key = master_key if master_key is not None else _master_key_for_version(key_version)
    return _tenant_fernet(key, tenant_id, key_version).decrypt(ciphertext)


def decrypt_sync_payload_for_test(ciphertext, tenant_id, master_key):
    """Backward-compatible v1 test helper."""
    return decrypt_sync_payload(ciphertext, tenant_id, 1, master_key)


def _no_store(result):
    if isinstance(result, tuple):
        response, status = result
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response, status
    result.headers["Cache-Control"] = "no-store"
    result.headers["Pragma"] = "no-cache"
    result.headers["Referrer-Policy"] = "no-referrer"
    return result


def create_kappa_sync_api_blueprint(get_db_connection, validate_session, active_tenant_role):
    blueprint = Blueprint("kappa_android_sync_api", __name__)

    def authenticated_tenant(conn):
        if request.headers.get("X-Kappa-Contract-Version") != "1":
            return None, None, (jsonify({"code": "CONTRACT_VERSION_UNSUPPORTED", "message": "Versão de contrato não suportada."}), 400)
        header = request.headers.get("Authorization", "")
        scheme, separator, token = header.partition(" ")
        if not separator or scheme.lower() != "bearer" or not token or len(token) > 512:
            return None, None, (jsonify({"code": "AUTH_REQUIRED", "message": "Autenticação necessária."}), 401)
        try:
            tenant_id = uuid.UUID(request.headers.get("X-Tenant-ID", ""))
        except (ValueError, TypeError, AttributeError):
            return None, None, (jsonify({"code": "TENANT_INVALID", "message": "Tenant inválido ou ausente."}), 400)
        user_id = validate_session(conn, token)
        if not user_id:
            return None, None, (jsonify({"code": "SESSION_INVALID", "message": "Sessão inválida ou expirada."}), 401)
        if not active_tenant_role(conn, user_id, tenant_id):
            return None, None, (jsonify({"code": "TENANT_FORBIDDEN", "message": "Tenant sem vínculo ativo para esta sessão."}), 403)
        return token, tenant_id, None

    @blueprint.get("/api/v1/sync/capabilities")
    def sync_capabilities():
        try:
            with get_db_connection() as conn:
                _token, tenant_id, error = authenticated_tenant(conn)
                if error:
                    return _no_store(error)
                with conn.cursor() as cursor:
                    cursor.execute(
                        """SELECT
                               pg_catalog.to_regclass('public.kappa_android_sync_operations') IS NOT NULL
                               AND pg_catalog.to_regprocedure(
                                   'public.kappa_enqueue_android_sync_operation_for_session(text,uuid,uuid,text,text,text,text,integer,bytea,text,smallint)'
                               ) IS NOT NULL
                               AND pg_catalog.has_function_privilege(
                                   current_user,
                                   pg_catalog.to_regprocedure(
                                       'public.kappa_enqueue_android_sync_operation_for_session(text,uuid,uuid,text,text,text,text,integer,bytea,text,smallint)'
                                   ),
                                   'EXECUTE'
                               )
                               AND pg_catalog.to_regprocedure(
                                   'public.kappa_get_android_sync_operation_status_for_session(text,uuid,uuid)'
                               ) IS NOT NULL
                               AND pg_catalog.has_function_privilege(
                                   current_user,
                                   pg_catalog.to_regprocedure(
                                       'public.kappa_get_android_sync_operation_status_for_session(text,uuid,uuid)'
                                   ),
                                   'EXECUTE'
                               )
                               AND pg_catalog.pg_has_role(
                                   current_user,
                                   pg_catalog.to_regrole('kappa_api_oauth_executor'),
                                   'member'
                               )
                               AND NOT COALESCE((
                                   SELECT r.rolsuper OR r.rolbypassrls
                                     FROM pg_catalog.pg_roles AS r
                                    WHERE r.rolname=current_user
                               ),true)"""
                    )
                    schema_ready = bool(cursor.fetchone()[0])
                key_versions = supported_sync_key_versions()
                active_version = active_sync_key_version()
                encryption_ready = active_version in key_versions
                if encryption_ready:
                    _tenant_fernet(_master_key_for_version(active_version), tenant_id, active_version)
            enabled = _enabled() and encryption_ready and schema_ready
            response = jsonify({
                "contractVersion": 1,
                "syncEnabled": enabled,
                "idempotencySupported": enabled,
                "maxOperationsPerRequest": 1,
                "supportedOperationSchemaVersions": [1],
                "encryptionKeyVersion": active_version,
                "supportedEncryptionKeyVersions": key_versions,
            })
            return _no_store(response)
        except (psycopg.Error, RuntimeError):
            return _no_store((jsonify({"code": "SYNC_UNAVAILABLE", "message": "Serviço de sincronização indisponível."}), 503))

    @blueprint.post("/api/v1/sync/operations")
    def enqueue_sync_operation():
        if not _enabled():
            return _no_store((jsonify({"code": "SYNC_DISABLED", "message": "Sincronização remota ainda não está habilitada."}), 503))
        try:
            encryption_key_version = active_sync_key_version()
            _master_key_for_version(encryption_key_version)
        except RuntimeError:
            return _no_store((jsonify({"code": "SYNC_DISABLED", "message": "Configuração segura de sincronização indisponível."}), 503))
        if not request.is_json:
            return _no_store((jsonify({"code": "JSON_REQUIRED", "message": "Envie uma operação em JSON."}), 400))
        try:
            body = request.get_json(silent=True)
            validated = validate_sync_request(
                body,
                request.headers.get("X-Request-ID", ""),
                request.headers.get("Idempotency-Key", ""),
                request.headers.get("X-Kappa-Contract-Version", ""),
            )
        except (KappaSyncContractError, ValueError, TypeError):
            return _no_store((jsonify({"code": "SYNC_CONTRACT_INVALID", "message": "Operação fora do contrato de sincronização v1."}), 400))

        try:
            with get_db_connection() as conn:
                token, tenant_id, error = authenticated_tenant(conn)
                if error:
                    return _no_store(error)
                ciphertext = encrypt_sync_payload(validated["payload_bytes"], tenant_id, key_version=encryption_key_version)
                session_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
                with conn.cursor() as cursor:
                    cursor.execute(
                        """SELECT outcome, operation_id, server_revision
                             FROM public.kappa_enqueue_android_sync_operation_for_session(
                                 %s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s
                             )""",
                        (
                            session_hash,
                            tenant_id,
                            validated["operation_id"],
                            validated["idempotency_key"],
                            validated["aggregate_type"],
                            validated["aggregate_id"],
                            validated["operation"],
                            validated["schema_version"],
                            ciphertext,
                            validated["payload_sha256"],
                            encryption_key_version,
                        ),
                    )
                    outcome, stored_operation_id, server_revision = cursor.fetchone()
            if outcome not in {"CREATED", "REPLAYED", "CONFLICT"}:
                return _no_store((jsonify({"code": "SYNC_UNAVAILABLE", "message": "Resposta interna de sincronização inválida."}), 503))
            response_body = {
                "contractVersion": 1,
                "requestId": validated["request_id"],
                "operationId": str(stored_operation_id),
                "outcome": "CONFLICT" if outcome == "CONFLICT" else "ACKNOWLEDGED",
                "idempotencyStatus": "REPLAYED" if outcome in {"REPLAYED", "CONFLICT"} else "CREATED",
            }
            if server_revision:
                response_body["serverRevision"] = str(server_revision)
            if outcome == "CONFLICT":
                response_body["code"] = "IDEMPOTENCY_REPLAY_MISMATCH"
                response_body["conflictCode"] = "IDEMPOTENCY_REPLAY_MISMATCH"
                return _no_store((jsonify(response_body), 409))
            return _no_store((jsonify(response_body), 202 if outcome == "CREATED" else 200))
        except psycopg.Error as error:
            if error.sqlstate in {"28000", "42501"}:
                return _no_store((jsonify({"code": "SYNC_FORBIDDEN", "message": "Operação não autorizada para esta sessão."}), 403))
            return _no_store((jsonify({"code": "SYNC_UNAVAILABLE", "message": "Não foi possível registrar a operação de sincronização."}), 503))
        except RuntimeError:
            return _no_store((jsonify({"code": "SYNC_UNAVAILABLE", "message": "Configuração segura de sincronização indisponível."}), 503))


    @blueprint.get("/api/v1/sync/operations/<uuid:operation_id>")
    def get_sync_operation_status(operation_id):
        if not _enabled():
            return _no_store((jsonify({"code": "SYNC_DISABLED", "message": "Sincronização remota ainda não está habilitada."}), 503))
        try:
            with get_db_connection() as conn:
                token, tenant_id, error = authenticated_tenant(conn)
                if error:
                    return _no_store(error)
                session_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
                with conn.cursor() as cursor:
                    cursor.execute(
                        """SELECT operation_id,aggregate_type,aggregate_id,operation,status,
                                  last_error_code,server_revision,processed_at
                             FROM public.kappa_get_android_sync_operation_status_for_session(%s,%s,%s)""",
                        (session_hash,tenant_id,operation_id),
                    )
                    row = cursor.fetchone()
            if row is None:
                return _no_store((jsonify({"code": "SYNC_OPERATION_NOT_FOUND", "message": "Operação não encontrada para esta conta."}), 404))
            (
                stored_operation_id,aggregate_type,aggregate_id,operation,status,
                conflict_code,server_revision,processed_at,
            ) = row
            response = {
                "contractVersion": 1,
                "operationId": str(stored_operation_id),
                "aggregateType": aggregate_type,
                "aggregateId": aggregate_id,
                "operation": operation,
                "status": status.upper(),
                "serverRevision": int(server_revision or 0),
                "conflictCode": conflict_code,
                "processedAt": processed_at.isoformat() if processed_at else None,
            }
            return _no_store(jsonify(response))
        except psycopg.Error as error:
            if error.sqlstate in {"28000", "42501"}:
                return _no_store((jsonify({"code": "SYNC_FORBIDDEN", "message": "Operação não autorizada para esta sessão."}), 403))
            return _no_store((jsonify({"code": "SYNC_UNAVAILABLE", "message": "Não foi possível consultar o estado da operação."}), 503))

    return blueprint
