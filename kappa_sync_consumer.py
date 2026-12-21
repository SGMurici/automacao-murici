"""Idempotent consumer for the encrypted KAPPA sync inbox.

The worker only handles the four approved career aggregates. It decrypts in
memory, validates a strict revision envelope, and persists domain snapshots
encrypted with the tenant-derived key. Raw payloads and identifiers are never
written to logs.
"""
import hashlib
import json
import logging
import os
import time
from typing import Any

import psycopg
from cryptography.fernet import InvalidToken

from kappa_sync_api import active_sync_key_version, decrypt_sync_payload, encrypt_sync_payload

LOGGER = logging.getLogger("kappa.sync.consumer")
APPROVED_AGGREGATES = {"CAREER_PROFILE", "COMPETENCY", "CAREER_GOAL", "APPLICATION"}
MAX_RECORD_BYTES = 64 * 1024
MAX_AGGREGATE_ID = 128


class KappaSyncDomainError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def canonical_json(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def validate_domain_envelope(
    payload: Any,
    aggregate_type: str,
    aggregate_id: str,
    operation: str,
) -> tuple[int, dict[str, Any] | None]:
    if aggregate_type not in APPROVED_AGGREGATES:
        raise KappaSyncDomainError("AGGREGATE_NOT_APPROVED")
    if not isinstance(aggregate_id, str) or not 1 <= len(aggregate_id) <= MAX_AGGREGATE_ID:
        raise KappaSyncDomainError("AGGREGATE_ID_INVALID")
    if operation not in {"CREATE", "UPDATE", "DELETE"} or not isinstance(payload, dict):
        raise KappaSyncDomainError("DOMAIN_ENVELOPE_INVALID")
    expected = {"baseRevision"} if operation == "DELETE" else {"baseRevision", "record"}
    if set(payload) != expected:
        raise KappaSyncDomainError("DOMAIN_ENVELOPE_INVALID")
    revision = payload.get("baseRevision")
    if type(revision) is not int or revision < 0 or revision > 2**63 - 1:
        raise KappaSyncDomainError("BASE_REVISION_INVALID")
    if operation == "DELETE":
        return revision, None
    record = payload.get("record")
    if not isinstance(record, dict) or record.get("id") != aggregate_id:
        raise KappaSyncDomainError("AGGREGATE_ID_MISMATCH")
    encoded = canonical_json(record)
    if not encoded or len(encoded) > MAX_RECORD_BYTES:
        raise KappaSyncDomainError("DOMAIN_RECORD_TOO_LARGE")
    return revision, record


def _claim_one(get_db_connection):
    with get_db_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute("SELECT * FROM public.kappa_claim_android_sync_operation_for_worker()")
            return cursor.fetchone()


def _finish_one(get_db_connection, row_id, base_revision, ciphertext, digest, key_version):
    with get_db_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                """SELECT outcome, server_revision, conflict_code
                     FROM public.kappa_apply_android_sync_domain_operation_for_worker(
                         %s,%s,%s,%s,%s
                     )""",
                (row_id, base_revision, ciphertext, digest, key_version),
            )
            return cursor.fetchone()


def process_one(get_db_connection) -> dict[str, Any] | None:
    """Claim and process one operation. Returns metadata only, never payload data."""
    row = _claim_one(get_db_connection)
    if row is None:
        return None
    (
        row_id, tenant_id, _user_id, _operation_id, aggregate_type, aggregate_id,
        operation, _schema_version, payload_ciphertext, payload_sha256,
        key_version, _attempt_count,
    ) = row
    try:
        plaintext = decrypt_sync_payload(payload_ciphertext, tenant_id, key_version)
        try:
            if hashlib.sha256(plaintext).hexdigest() != payload_sha256:
                raise KappaSyncDomainError("PAYLOAD_DIGEST_MISMATCH")
            payload = json.loads(plaintext.decode("utf-8"))
            base_revision, record = validate_domain_envelope(
                payload, aggregate_type, aggregate_id, operation
            )
            encrypted_record = None
            record_digest = None
            if record is not None:
                record_bytes = canonical_json(record)
                output_key_version = active_sync_key_version()
                encrypted_record = encrypt_sync_payload(
                    record_bytes, tenant_id, key_version=output_key_version
                )
                record_digest = hashlib.sha256(record_bytes).hexdigest()
            else:
                output_key_version = active_sync_key_version()
            outcome, revision, conflict_code = _finish_one(
                get_db_connection, row_id, base_revision, encrypted_record,
                record_digest, output_key_version,
            )
            return {
                "outcome": outcome,
                "aggregate_type": aggregate_type,
                "server_revision": revision,
                "conflict_code": conflict_code,
            }
        finally:
            # Python bytes are immutable; release the only application reference promptly.
            del plaintext
    except KappaSyncDomainError as error:
        outcome, revision, conflict_code = _finish_one(
            get_db_connection, row_id, -1, None, None, key_version
        )
        return {
            "outcome": outcome,
            "aggregate_type": aggregate_type,
            "server_revision": revision,
            "conflict_code": error.code,
        }
    except (InvalidToken, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        outcome, revision, conflict_code = _finish_one(
            get_db_connection, row_id, -1, None, None, key_version
        )
        return {
            "outcome": outcome,
            "aggregate_type": aggregate_type,
            "server_revision": revision,
            "conflict_code": "PAYLOAD_INVALID",
        }



def _read_domain_record_for_rekey(get_db_connection, target_key_version):
    with get_db_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT * FROM public.kappa_read_android_sync_domain_record_for_rekey(%s)",
                (target_key_version,),
            )
            return cursor.fetchone()


def _write_domain_record_rekey(
    get_db_connection, tenant_id, user_id, aggregate_type, aggregate_id,
    revision, old_key_version, ciphertext, digest, new_key_version,
):
    with get_db_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                """SELECT public.kappa_update_android_sync_domain_record_key_for_worker(
                    %s,%s,%s,%s,%s,%s,%s,%s,%s
                )""",
                (
                    tenant_id, user_id, aggregate_type, aggregate_id, revision,
                    old_key_version, ciphertext, digest, new_key_version,
                ),
            )
            return bool(cursor.fetchone()[0])


def reencrypt_one_domain_record(get_db_connection) -> dict[str, Any] | None:
    """Rotate one stored snapshot to the active key version using optimistic revision checks."""
    target_version = active_sync_key_version()
    row = _read_domain_record_for_rekey(get_db_connection, target_version)
    if row is None:
        return None
    tenant_id, user_id, aggregate_type, aggregate_id, revision, ciphertext, digest, old_version = row
    plaintext = decrypt_sync_payload(ciphertext, tenant_id, old_version)
    try:
        if hashlib.sha256(plaintext).hexdigest() != digest:
            raise KappaSyncDomainError("DOMAIN_DIGEST_MISMATCH")
        encrypted = encrypt_sync_payload(plaintext, tenant_id, key_version=target_version)
        updated = _write_domain_record_rekey(
            get_db_connection, tenant_id, user_id, aggregate_type, aggregate_id,
            revision, old_version, encrypted, digest, target_version,
        )
        return {
            "outcome": "REKEYED" if updated else "STALE",
            "aggregate_type": aggregate_type,
        }
    finally:
        del plaintext


def purge_expired_sync_metadata(get_db_connection) -> dict[str, int]:
    with get_db_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute("SELECT payloads_purged,metadata_rows_purged FROM public.kappa_purge_android_sync_retention_for_worker()")
            row = cursor.fetchone()
            return {"payloads_purged": int(row[0]), "metadata_rows_purged": int(row[1])}


def run_forever(get_db_connection, poll_seconds: float = 2.0, stop_event=None) -> None:
    """Run until stop_event is set; event.wait makes SIGTERM shutdown prompt."""
    if os.environ.get("KAPPA_SYNC_CONSUMER_ENABLED", "false").lower() not in {"1", "true", "yes", "on"}:
        raise RuntimeError("KAPPA_SYNC_CONSUMER_ENABLED precisa estar habilitado no worker de homologação.")
    if not 0.25 <= poll_seconds <= 30:
        raise ValueError("Intervalo de polling fora do limite permitido.")
    def wait(seconds):
        if stop_event is None:
            time.sleep(seconds)
            return False
        return stop_event.wait(seconds)

    last_retention_sweep = 0.0
    while stop_event is None or not stop_event.is_set():
        try:
            result = process_one(get_db_connection)
            if result is None:
                rekey_result = reencrypt_one_domain_record(get_db_connection)
                if rekey_result is None:
                    if wait(poll_seconds):
                        break
                else:
                    LOGGER.info(
                        "sync_consumer metric=key_rotation outcome=%s aggregate_type=%s",
                        rekey_result["outcome"], rekey_result["aggregate_type"],
                    )
            else:
                LOGGER.info(
                    "sync_consumer metric=operation outcome=%s aggregate_type=%s conflict_code=%s",
                    result["outcome"], result["aggregate_type"], result["conflict_code"],
                )
            now = time.monotonic()
            if now - last_retention_sweep >= 300:
                counts = purge_expired_sync_metadata(get_db_connection)
                LOGGER.info(
                    "sync_consumer metric=retention payloads_purged=%s metadata_rows_purged=%s",
                    counts["payloads_purged"], counts["metadata_rows_purged"],
                )
                last_retention_sweep = now
        except (psycopg.Error, RuntimeError, InvalidToken, ValueError) as error:
            LOGGER.error("sync_consumer metric=worker_error error_type=%s", type(error).__name__)
            if wait(min(poll_seconds * 4, 30)):
                break
    LOGGER.info("sync_consumer metric=shutdown state=graceful")
