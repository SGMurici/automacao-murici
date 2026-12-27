"""Immediate, approval-bound LinkedIn publication API.

Tokens are fetched only through the tenant/session capability, decrypted in
memory, and never included in logs or responses. Ambiguous POST outcomes are
terminally marked uncertain; clients must reconcile instead of retrying.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import urllib.error
import urllib.request
import uuid
import struct
import zlib
from urllib.parse import urlsplit

from cryptography.fernet import Fernet, InvalidToken
from flask import Blueprint, jsonify, request
from psycopg import sql as psql
from linkedin_http import open_no_redirect

import identity_core
from linkedin_envelope_hmac import EnvelopeHMACError, load_hmac_key


MAX_PNG_BYTES = 900_000
LINKEDIN_API_BASE = "https://api.linkedin.com/rest"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _canonical_hash(value):
    return hashlib.sha256(json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")).hexdigest()


def _uuid(value):
    try:
        return str(uuid.UUID(str(value)))
    except (ValueError, TypeError, AttributeError):
        return None


def _png_dimensions(data):
    if not isinstance(data, bytes) or len(data) < 45 or len(data) > MAX_PNG_BYTES:
        raise ValueError("png_size_invalid")
    if data[:8] != PNG_SIGNATURE:
        raise ValueError("png_signature_invalid")
    offset = 8
    ihdr = None
    idat_chunks = []
    saw_palette = False
    saw_idat = False
    idat_closed = False
    saw_iend = False
    while offset < len(data):
        if offset + 12 > len(data):
            raise ValueError("png_chunk_truncated")
        length = int.from_bytes(data[offset:offset + 4], "big")
        chunk_type = data[offset + 4:offset + 8]
        chunk_end = offset + 12 + length
        if length > MAX_PNG_BYTES or chunk_end > len(data):
            raise ValueError("png_chunk_length_invalid")
        chunk_data = data[offset + 8:offset + 8 + length]
        expected_crc = int.from_bytes(data[offset + 8 + length:chunk_end], "big")
        if zlib.crc32(chunk_type + chunk_data) & 0xffffffff != expected_crc:
            raise ValueError("png_crc_invalid")
        if not all((65 <= byte <= 90) or (97 <= byte <= 122) for byte in chunk_type):
            raise ValueError("png_chunk_type_invalid")
        if ihdr is None and chunk_type != b"IHDR":
            raise ValueError("png_ihdr_must_be_first")
        if chunk_type == b"IHDR":
            if ihdr is not None or length != 13:
                raise ValueError("png_ihdr_invalid")
            ihdr = struct.unpack(">IIBBBBB", chunk_data)
        elif chunk_type == b"PLTE":
            if saw_idat or saw_palette or length == 0 or length % 3 != 0 or length > 768:
                raise ValueError("png_palette_invalid")
            saw_palette = True
        elif chunk_type == b"IDAT":
            if idat_closed:
                raise ValueError("png_idat_not_contiguous")
            saw_idat = True
            idat_chunks.append(chunk_data)
        elif chunk_type == b"IEND":
            if length != 0 or not saw_idat:
                raise ValueError("png_iend_invalid")
            saw_iend = True
            offset = chunk_end
            break
        else:
            if saw_idat:
                idat_closed = True
            if chunk_type[0] & 0x20 == 0:
                raise ValueError("png_unknown_critical_chunk")
        if saw_idat and chunk_type != b"IDAT":
            idat_closed = True
        offset = chunk_end
    if not saw_iend or offset != len(data) or ihdr is None:
        raise ValueError("png_iend_or_trailing_data_invalid")
    width, height, bit_depth, color_type, compression, filter_method, interlace = ihdr
    if (width, height) != (1080, 1350):
        raise ValueError("png_dimensions_invalid")
    valid_depths = {0: (1, 2, 4, 8, 16), 2: (8, 16), 3: (1, 2, 4, 8),
                    4: (8, 16), 6: (8, 16)}
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    if (color_type not in valid_depths or bit_depth not in valid_depths[color_type]
            or compression != 0 or filter_method != 0 or interlace != 0
            or (color_type == 3 and not saw_palette)):
        raise ValueError("png_ihdr_format_unsupported")
    row_bytes = (width * channels[color_type] * bit_depth + 7) // 8
    expected_bytes = height * (row_bytes + 1)
    try:
        decompressor = zlib.decompressobj()
        decoded = decompressor.decompress(b"".join(idat_chunks), expected_bytes + 1)
    except zlib.error:
        raise ValueError("png_image_data_invalid") from None
    if (len(decoded) != expected_bytes or not decompressor.eof
            or decompressor.unconsumed_tail or decompressor.unused_data):
        raise ValueError("png_image_data_length_invalid")
    return width, height

def _linkedin_request(method, url, token, body=None, content_type="application/json"):
    headers = {
        "Authorization": "Bearer " + token,
        "LinkedIn-Version": os.environ.get("LINKEDIN_API_VERSION", "202608"),
        "X-Restli-Protocol-Version": "2.0.0",
        "Accept": "application/json",
    }
    data = body
    if body is not None and content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with open_no_redirect(req, timeout=30) as response:
            payload = response.read(2 * 1024 * 1024)
            parsed = {}
            if payload and content_type == "application/json":
                try:
                    parsed = json.loads(payload.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    parsed = {}
            return response.status, response.headers, parsed
    except urllib.error.HTTPError as exc:
        # Do not retain or log provider response bodies; they may contain PII.
        raise LinkedInHTTPError(exc.code) from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise LinkedInNetworkError("linkedin_network_outcome_unknown") from None


class LinkedInHTTPError(RuntimeError):
    def __init__(self, status):
        self.status = status
        super().__init__("linkedin_http_error")


class LinkedInNetworkError(RuntimeError):
    pass


def create_linkedin_immediate_publish_blueprint(get_db_connection, safe_error_response,
                                                capability_schema="public"):
    bp = Blueprint("linkedin_immediate_publish", __name__)
    schema = psql.Identifier(capability_schema)

    @bp.after_request
    def _secure(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    def _auth():
        raw = request.headers.get("Authorization", "")
        scheme, sep, token = raw.partition(" ")
        tenant = _uuid(request.headers.get("X-Tenant-ID"))
        if not sep or scheme.lower() != "bearer" or not token or token.strip() != token or len(token) > 512:
            return None, None, (jsonify({"status": "erro", "mensagem": "Autenticação necessária."}), 401)
        if not tenant:
            return None, None, (jsonify({"status": "erro", "mensagem": "X-Tenant-ID inválido."}), 400)
        try:
            token_hash = identity_core.hash_session_token(token)
        except ValueError:
            return None, None, (jsonify({"status": "erro", "mensagem": "Sessão inválida."}), 401)
        return token, (tenant, token_hash), None

    def _approval_envelope(tenant_id, client_post_id, approval_id, connection_id,
                           content, media_sha256):
        return {
            "schema_version": 2,
            "mode": "immediate",
            "tenant_id": tenant_id,
            "client_post_id": client_post_id,
            "approval_id": approval_id,
            "connection_id": connection_id,
            "content": content,
            "visibility": "PUBLIC",
            "media_sha256": media_sha256,
        }

    @bp.post("/api/v1/linkedin/immediate-approvals")
    def create_immediate_approval():
        token, auth, error = _auth()
        if error:
            return error
        tenant_id, token_hash = auth
        data = request.get_json(silent=True) if request.is_json else None
        if not isinstance(data, dict):
            return jsonify({"status": "erro", "mensagem": "JSON inválido."}), 400
        client_post_id = _uuid(data.get("client_post_id"))
        connection_id = _uuid(data.get("connection_id"))
        content = data.get("content")
        media_sha256 = data.get("media_sha256")
        if data.get("visibility") != "PUBLIC":
            return jsonify({"status": "erro", "mensagem": "Confirme explicitamente a visibilidade pública."}), 400
        if not client_post_id or not connection_id or not isinstance(content, str) or not 10 <= len(content.strip()) <= 3000:
            return jsonify({"status": "erro", "mensagem": "Dados da aprovação imediata inválidos."}), 400
        if media_sha256 is not None and (not isinstance(media_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", media_sha256)):
            return jsonify({"status": "erro", "mensagem": "Hash da mídia inválido."}), 400
        normalized = content.strip()
        content_hash = _canonical_hash({
            "mode": "immediate", "client_post_id": client_post_id,
            "connection_id": connection_id, "content": normalized,
            "visibility": "PUBLIC", "media_sha256": media_sha256,
        })
        try:
            with get_db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(psql.SQL(
                        "SELECT authorized,approval_id,expires_at FROM {}.kappa_create_linkedin_publication_approval_for_session(%s,%s,%s,%s)"
                    ).format(schema), (token_hash, tenant_id, client_post_id, content_hash))
                    row = cur.fetchone()
                    if not row or not row[0]:
                        conn.rollback()
                        return jsonify({"status": "erro", "mensagem": "Sessão ou vínculo de tenant inválido."}), 401
                    approval_id, expires_at = str(row[1]), row[2]
                conn.commit()
            key = load_hmac_key(os.environ.get("LINKEDIN_ENVELOPE_HMAC_KEY"))
            envelope = _approval_envelope(tenant_id, client_post_id, approval_id, connection_id, normalized, media_sha256)
            signature = "v2:" + hmac.new(
                key, json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            return jsonify({
                "status": "ok", "approval_id": approval_id,
                "client_post_id": client_post_id, "connection_id": connection_id,
                "content_hash": content_hash, "media_sha256": media_sha256,
                "envelope_signature": signature, "expires_at": expires_at.isoformat(),
            }), 201
        except EnvelopeHMACError:
            return jsonify({"status": "indisponivel", "mensagem": "Assinatura segura indisponível."}), 503
        except Exception:
            import logging
            logging.getLogger(__name__).exception("Falha ao emitir aprovação imediata LinkedIn")
            return safe_error_response("Não foi possível emitir a aprovação imediata.")

    @bp.post("/api/v1/linkedin/publish-approved")
    def publish_approved():
        token, auth, error = _auth()
        if error:
            return error
        tenant_id, token_hash = auth
        if request.mimetype != "multipart/form-data":
            return jsonify({"status": "erro", "mensagem": "Envie multipart/form-data; imagem PNG é opcional."}), 400
        form = request.form
        approval_id = _uuid(form.get("approval_id"))
        client_post_id = _uuid(form.get("client_post_id"))
        connection_id = _uuid(form.get("connection_id"))
        idempotency_key = _uuid(form.get("idempotency_key"))
        content = form.get("content")
        signature = form.get("envelope_signature")
        if not all((approval_id, client_post_id, connection_id, idempotency_key)) or not isinstance(content, str) or not 10 <= len(content.strip()) <= 3000:
            return jsonify({"status": "erro", "mensagem": "Envelope de publicação inválido."}), 400
        content = content.strip()
        image = request.files.get("image")
        if image is not None and image.mimetype != "image/png":
            return jsonify({"status": "erro", "mensagem": "A mídia deve ser enviada como image/png."}), 400
        image_bytes = image.read(MAX_PNG_BYTES + 1) if image else None
        media_sha256 = hashlib.sha256(image_bytes).hexdigest() if image_bytes is not None else None
        try:
            if image_bytes is not None:
                _png_dimensions(image_bytes)
        except ValueError as exc:
            return jsonify({"status": "erro", "mensagem": str(exc)}), 400
        envelope = _approval_envelope(tenant_id, client_post_id, approval_id, connection_id, content, media_sha256)
        try:
            key = load_hmac_key(os.environ.get("LINKEDIN_ENVELOPE_HMAC_KEY"))
        except EnvelopeHMACError:
            return jsonify({"status": "indisponivel", "mensagem": "Assinatura segura indisponível."}), 503
        expected = "v2:" + hmac.new(
            key, json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not isinstance(signature, str) or not hmac.compare_digest(signature, expected):
            return jsonify({"status": "erro", "mensagem": "Assinatura do envelope inválida."}), 403

        content_hash = _canonical_hash({
            "mode": "immediate", "client_post_id": client_post_id,
            "connection_id": connection_id, "content": content,
            "visibility": "PUBLIC", "media_sha256": media_sha256,
        })
        publication_id = None
        access_token = None
        dispatch_intent_committed = False
        try:
            with get_db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(psql.SQL(
                        "SELECT authorized,publication_id,publication_status,access_token_ciphertext,replayed "
                        "FROM {}.kappa_begin_linkedin_immediate_publish_for_session(%s,%s,%s,%s,%s,%s,%s,%s)"
                    ).format(schema), (
                        token_hash, tenant_id, approval_id, connection_id, content_hash,
                        media_sha256, idempotency_key, image_bytes is not None,
                    ))
                    row = cur.fetchone()
                    if not row or not row[0]:
                        conn.rollback()
                        return jsonify({"status": "erro", "mensagem": "Aprovação, sessão, conexão ou tenant inválido; ou ticket já consumido."}), 409
                    publication_id, state, ciphertext, replayed = str(row[1]), row[2], row[3], bool(row[4])
                conn.commit()
            if replayed or ciphertext is None:
                return jsonify({"status": state, "publication_id": publication_id, "replayed": True,
                                "retry_allowed": False}), 200 if state == "published" else 409
            encryption_key = os.environ.get("TOKEN_ENCRYPTION_KEY")
            if not encryption_key:
                raise RuntimeError("token_encryption_key_missing")
            try:
                access_token = Fernet(encryption_key.encode("ascii")).decrypt(bytes(ciphertext)).decode("utf-8")
            except (InvalidToken, ValueError, UnicodeEncodeError):
                raise RuntimeError("oauth_token_decryption_failed") from None

            image_urn = None
            if image_bytes is not None:
                status, headers, profile = _linkedin_request("GET", "https://api.linkedin.com/v2/userinfo", access_token)
                subject = profile.get("sub") if isinstance(profile, dict) else None
                if not isinstance(subject, str) or not subject or len(subject) > 255:
                    raise LinkedInHTTPError(502)
                owner = subject if subject.startswith("urn:li:person:") else "urn:li:person:" + subject
                init_payload = json.dumps({"initializeUploadRequest": {"owner": owner}}).encode("utf-8")
                _, _, initialized = _linkedin_request("POST", LINKEDIN_API_BASE + "/images?action=initializeUpload", access_token, init_payload)
                value = initialized.get("value", {}) if isinstance(initialized, dict) else {}
                upload_url = value.get("uploadUrl")
                image_urn = value.get("image")
                parsed_upload = urlsplit(upload_url) if isinstance(upload_url, str) else None
                upload_host = parsed_upload.hostname if parsed_upload else None
                trusted_upload_host = bool(
                    parsed_upload and parsed_upload.scheme == "https" and not parsed_upload.username and parsed_upload.port in (None, 443)
                    and upload_host and (upload_host == "linkedin.com" or upload_host.endswith(".linkedin.com")
                    or upload_host == "licdn.com" or upload_host.endswith(".licdn.com"))
                )
                if not trusted_upload_host or not isinstance(image_urn, str) or not image_urn.startswith("urn:li:image:"):
                    raise LinkedInHTTPError(502)
                _linkedin_request("PUT", upload_url, access_token, image_bytes, content_type="image/png")
                with get_db_connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute(psql.SQL(
                            "SELECT {}.kappa_set_linkedin_immediate_publish_status(%s,%s,%s,'publishing',NULL)"
                        ).format(schema), (token_hash, tenant_id, publication_id))
                        transitioned = cur.fetchone()[0]
                    conn.commit()
                if not transitioned:
                    raise RuntimeError("publication_state_transition_rejected")

            author = None
            if image_bytes is not None:
                # The image upload already established the exact authorized member subject.
                author = owner
            else:
                _, _, profile = _linkedin_request("GET", "https://api.linkedin.com/v2/userinfo", access_token)
                subject = profile.get("sub") if isinstance(profile, dict) else None
                if not isinstance(subject, str) or not subject or len(subject) > 255:
                    raise LinkedInHTTPError(502)
                author = subject if subject.startswith("urn:li:person:") else "urn:li:person:" + subject
            marked = _mark_dispatch_intent(get_db_connection, schema, publication_id, tenant_id, token_hash)
            if not marked:
                _set_state(get_db_connection, schema, publication_id, tenant_id, token_hash,
                           "failed", "linkedin_connection_revoked_before_dispatch")
                return jsonify({"status": "failed", "publication_id": publication_id,
                                "retry_allowed": False}), 409

            dispatch_intent_committed = True
            post = {
                "author": author, "commentary": content, "visibility": "PUBLIC",
                "distribution": {"feedDistribution": "MAIN_FEED", "targetEntities": []},
                "lifecycleState": "PUBLISHED", "isReshareDisabledByAuthor": False,
            }
            if image_urn:
                post["content"] = {"media": {"title": "Imagem aprovada", "id": image_urn}}
            post_body = json.dumps(post, ensure_ascii=False).encode("utf-8")
            try:
                post_status, post_headers, post_response = _linkedin_request(
                    "POST", LINKEDIN_API_BASE + "/posts", access_token, post_body
                )
            except LinkedInHTTPError as exc:
                next_state = "uncertain" if exc.status >= 500 else "failed"
                _set_state(get_db_connection, schema, publication_id, tenant_id, token_hash, next_state,
                           "linkedin_post_http_uncertain" if next_state == "uncertain" else "linkedin_post_rejected")
                return jsonify({"status": next_state, "publication_id": publication_id, "retry_allowed": False}), 502 if next_state == "uncertain" else 502
            except LinkedInNetworkError:
                _set_state(get_db_connection, schema, publication_id, tenant_id, token_hash, "uncertain", "linkedin_post_network_unknown")
                return jsonify({"status": "uncertain", "publication_id": publication_id, "retry_allowed": False}), 502
            post_urn = post_headers.get("x-restli-id") or post_response.get("id")
            if not isinstance(post_urn, str) or not post_urn.startswith("urn:li:"):
                _set_state(get_db_connection, schema, publication_id, tenant_id, token_hash, "uncertain", "linkedin_post_id_missing")
                return jsonify({"status": "uncertain", "publication_id": publication_id, "retry_allowed": False}), 502
            with get_db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(psql.SQL(
                        "SELECT {}.kappa_finish_linkedin_immediate_publish(%s,%s,%s,%s)"
                    ).format(schema), (token_hash, tenant_id, publication_id, post_urn))
                    saved = cur.fetchone()[0]
                conn.commit()
            if not saved:
                _set_state(get_db_connection, schema, publication_id, tenant_id, token_hash, "uncertain", "linkedin_post_persist_failed")
                return jsonify({"status": "uncertain", "publication_id": publication_id, "retry_allowed": False}), 502
            return jsonify({"status": "published", "publication_id": publication_id, "post_urn": post_urn, "retry_allowed": False}), 201
        except LinkedInNetworkError:
            if publication_id:
                _set_state(get_db_connection, schema, publication_id, tenant_id, token_hash, "failed", "linkedin_media_upload_failed")
            return jsonify({"status": "failed", "publication_id": publication_id}), 502
        except LinkedInHTTPError as exc:
            if publication_id:
                _set_state(get_db_connection, schema, publication_id, tenant_id, token_hash, "failed", "linkedin_media_provider_rejected")
            return jsonify({"status": "failed", "publication_id": publication_id}), 502
        except Exception:
            import logging
            logging.getLogger(__name__).exception("Falha no fluxo de publicação imediata LinkedIn")
            if publication_id:
                _set_state(get_db_connection, schema, publication_id, tenant_id, token_hash,
                           "uncertain" if dispatch_intent_committed else "failed",
                           "immediate_publish_outcome_unknown" if dispatch_intent_committed else "immediate_publish_internal_error")
            return safe_error_response("Não foi possível concluir a publicação imediata.")

    return bp


def _uuid_from_hash_context(token_hash, tenant_id):
    # The database derives the user from the token. This helper is intentionally
    # unused for authorization; user_id is recovered by a private resolver call
    # only in a future read-only status endpoint.
    # Immediate transition/finalize functions are therefore called through the
    # authenticated wrapper added in migration 0073 using user_id from resolver.
    return None


def _mark_dispatch_intent(get_db_connection, schema, publication_id, tenant_id, token_hash):
    """Durably serialize the immediate POST against connection revocation/account deletion."""
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(psql.SQL(
                "SELECT {}.kappa_mark_linkedin_immediate_dispatch_intent(%s,%s,%s)"
            ).format(schema), (token_hash, tenant_id, publication_id))
            row = cur.fetchone()
        conn.commit()
    return bool(row and row[0])


def _set_state(get_db_connection, schema, publication_id, tenant_id, token_hash, state, error_code):
    # State changes are tenant/user-scoped inside the capability; this helper
    # cannot substitute a caller-provided principal.
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(psql.SQL(
                "SELECT {}.kappa_set_linkedin_immediate_publish_status(%s,%s,%s,%s,%s)"
            ).format(schema), (token_hash, tenant_id, publication_id, state, error_code))
            cur.fetchone()
        conn.commit()
