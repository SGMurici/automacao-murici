"""Tenant-authenticated, text-only LinkedIn publication queue API.

The API stores scheduled posts but deliberately does not dispatch tenant rows.
The legacy scheduler remains restricted to unscoped legacy rows until a
connection-scoped tenant worker is implemented and validated.
"""
import hashlib
import json
import uuid
from urllib.parse import unquote, urlsplit

from datetime import datetime, timezone

from flask import Blueprint, jsonify, request

import identity_core
from psycopg import sql as psql


def create_linkedin_publications_blueprint(
    get_db_connection, parse_scheduled_for, safe_error_response, capability_schema="public"
):
    bp = Blueprint("linkedin_publications", __name__)

    @bp.after_request
    def _set_publication_response_security_headers(response):
        # Queue contents, schedule metadata and reconciliation outcomes are
        # tenant-private; browsers and intermediary caches must not retain them.
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    capability_schema_sql = psql.Identifier(capability_schema)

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

    @bp.post("/api/v1/linkedin/publications/approvals")
    def create_publication_approval():
        token = _bearer_token()
        tenant_id = _tenant_id()
        if not token:
            return jsonify({"status": "erro", "mensagem": "Autentica??o necess?ria."}), 401
        if not tenant_id:
            return jsonify({"status": "erro", "mensagem": "X-Tenant-ID inv?lido ou ausente."}), 400
        if not request.is_json:
            return jsonify({"status": "erro", "mensagem": "A requisi??o deve utilizar JSON."}), 400
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"status": "erro", "mensagem": "JSON inv?lido."}), 400
        try:
            body_tenant = str(uuid.UUID(str(data.get("tenant_id", ""))))
            client_post_id = str(uuid.UUID(str(data.get("client_post_id", ""))))
        except (ValueError, TypeError, AttributeError):
            return jsonify({"status": "erro", "mensagem": "Tenant ou identificador da publica??o inv?lido."}), 400
        if body_tenant != tenant_id:
            return jsonify({"status": "erro", "mensagem": "O tenant do corpo n?o corresponde ao tenant autenticado."}), 403
        title = data.get("title")
        content = data.get("content")
        post_number = data.get("post_number")
        visibility = data.get("visibility")
        if visibility != "PUBLIC":
            return jsonify({"status": "erro", "mensagem": "Confirme explicitamente a visibilidade p?blica da publica??o."}), 400
        if title is not None and (not isinstance(title, str) or len(title.strip()) > 180):
            return jsonify({"status": "erro", "mensagem": "T?tulo inv?lido; limite de 180 caracteres."}), 400
        if not isinstance(content, str) or not 10 <= len(content.strip()) <= 3000:
            return jsonify({"status": "erro", "mensagem": "O texto deve conter de 10 a 3.000 caracteres."}), 400
        if post_number is not None and (isinstance(post_number, bool) or not isinstance(post_number, int) or not 1 <= post_number <= 2147483647):
            return jsonify({"status": "erro", "mensagem": "post_number inv?lido."}), 400
        try:
            scheduled_datetime = parse_scheduled_for(data.get("scheduled_for"))
        except ValueError as error:
            return jsonify({"status": "erro", "mensagem": str(error)}), 400
        if scheduled_datetime <= datetime.now(timezone.utc):
            return jsonify({"status": "erro", "mensagem": "O hor?rio agendado deve estar no futuro."}), 400
        normalized_title = title.strip() if isinstance(title, str) else None
        normalized_content = content.strip()
        canonical_payload = {"post_number": post_number, "title": normalized_title,
                             "content": normalized_content, "visibility": visibility,
                             "scheduled_for": scheduled_datetime.isoformat()}
        content_hash = hashlib.sha256(json.dumps(canonical_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        try:
            token_hash = identity_core.hash_session_token(token)
        except ValueError:
            return jsonify({"status": "erro", "mensagem": "Sess?o inv?lida ou expirada."}), 401
        try:
            with get_db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(psql.SQL(
                        "SELECT authorized,approval_id,expires_at FROM {}.kappa_create_linkedin_publication_approval_for_session(%s,%s,%s,%s)"
                    ).format(capability_schema_sql), (token_hash, tenant_id, client_post_id, content_hash))
                    row = cur.fetchone()
                    if not row or not row[0]:
                        conn.rollback()
                        return jsonify({"status": "erro", "mensagem": "Sess?o inv?lida ou tenant sem v?nculo ativo."}), 401
                    approval_id, expires_at = row[1], row[2]
                conn.commit()
            response = jsonify({"status": "ok", "client_post_id": client_post_id,
                                "approval_id": str(approval_id), "expires_at": expires_at.isoformat()})
            response.headers["Cache-Control"] = "no-store"
            return response, 201
        except Exception:
            import logging
            logging.getLogger(__name__).exception("Falha ao registrar aprova??o editorial LinkedIn")
            return safe_error_response("N?o foi poss?vel registrar a aprova??o editorial.")

    @bp.post("/api/v1/linkedin/publications")
    def create_publication():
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
            body_tenant = str(uuid.UUID(str(data.get("tenant_id", ""))))
            client_post_id = str(uuid.UUID(str(data.get("client_post_id", ""))))
            approval_id = str(uuid.UUID(str(data.get("approval_id", ""))))
        except (ValueError, TypeError, AttributeError):
            return jsonify({"status": "erro", "mensagem": "Tenant ou identificador da publicação inválido."}), 400
        if body_tenant != tenant_id:
            return jsonify({"status": "erro", "mensagem": "O tenant do corpo não corresponde ao tenant autenticado."}), 403

        title = data.get("title")
        content = data.get("content")
        post_number = data.get("post_number")
        visibility = data.get("visibility")
        if visibility != "PUBLIC":
            return jsonify({"status": "erro", "mensagem": "Confirme explicitamente a visibilidade p?blica da publica??o."}), 400
        if title is not None and (not isinstance(title, str) or len(title.strip()) > 180):
            return jsonify({"status": "erro", "mensagem": "Título inválido; limite de 180 caracteres."}), 400
        if not isinstance(content, str) or not 10 <= len(content.strip()) <= 3000:
            return jsonify({"status": "erro", "mensagem": "O texto deve conter de 10 a 3.000 caracteres."}), 400
        if post_number is not None and (
            isinstance(post_number, bool) or not isinstance(post_number, int)
            or not 1 <= post_number <= 2147483647
        ):
            return jsonify({
                "status": "erro",
                "mensagem": "post_number deve ser um inteiro positivo dentro do limite do banco ou nulo.",
            }), 400

        try:
            scheduled_datetime = parse_scheduled_for(data.get("scheduled_for"))
        except ValueError as error:
            return jsonify({"status": "erro", "mensagem": str(error)}), 400
        if scheduled_datetime <= datetime.now(timezone.utc):
            return jsonify({"status": "erro", "mensagem": "O horário agendado deve estar no futuro."}), 400

        normalized_title = title.strip() if isinstance(title, str) else None
        normalized_content = content.strip()
        canonical_payload = {
            "post_number": post_number,
            "title": normalized_title,
            "content": normalized_content,
            "visibility": visibility,
            "scheduled_for": scheduled_datetime.isoformat(),
        }
        content_hash = hashlib.sha256(
            json.dumps(canonical_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        try:
            token_hash = identity_core.hash_session_token(token)
        except ValueError:
            return jsonify({"status": "erro", "mensagem": "Sessão inválida ou expirada."}), 401

        try:
            with get_db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        psql.SQL(
                            "SELECT queue_id,queue_status,created,idempotency_conflict "
                            "FROM {}.kappa_create_linkedin_publication_for_session(%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                        ).format(capability_schema_sql),
                        (
                            token_hash, tenant_id, client_post_id, content_hash,
                            post_number, normalized_title, normalized_content,
                            scheduled_datetime, approval_id,
                        ),
                    )
                    row = cur.fetchone()
                    if not row:
                        conn.rollback()
                        return jsonify({"status": "erro", "mensagem": "Sessão inválida ou tenant sem vínculo ativo."}), 401
                    queue_id, queue_status, created, idempotency_conflict = row
                    if idempotency_conflict or queue_id is None:
                        conn.rollback()
                        return jsonify({
                            "status": "erro",
                            "mensagem": "Este identificador já foi utilizado com conteúdo, horário ou número de publicação conflitante.",
                        }), 409
                conn.commit()

            response = jsonify({
                "status": "ok",
                "queue_id": queue_id,
                "queue_status": queue_status,
                "created": bool(created),
                "client_post_id": client_post_id,
                "scheduled_for": scheduled_datetime.isoformat(),
            })
            response.headers["Cache-Control"] = "no-store"
            return response, 201 if created else 200
        except Exception:
            # Do not log request bodies or bearer credentials.
            import logging
            logging.getLogger(__name__).exception("Falha ao registrar publicação LinkedIn tenant-scoped")
            return safe_error_response("Não foi possível registrar a publicação na fila.")

    @bp.get("/api/v1/linkedin/publications")
    def list_publications():
        token = _bearer_token()
        tenant_id = _tenant_id()
        if not token:
            return jsonify({"status": "erro", "mensagem": "Autenticação necessária."}), 401
        if not tenant_id:
            return jsonify({"status": "erro", "mensagem": "X-Tenant-ID inválido ou ausente."}), 400
        query_tenant = request.args.get("tenant_id")
        if query_tenant:
            try:
                if str(uuid.UUID(query_tenant)) != tenant_id:
                    return jsonify({"status": "erro", "mensagem": "O tenant consultado não corresponde ao tenant autenticado."}), 403
            except (ValueError, TypeError, AttributeError):
                return jsonify({"status": "erro", "mensagem": "tenant_id inválido."}), 400
        try:
            token_hash = identity_core.hash_session_token(token)
        except ValueError:
            return jsonify({"status": "erro", "mensagem": "Sessão inválida ou expirada."}), 401
        try:
            with get_db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        psql.SQL(
                            "SELECT authorized,client_post_id,queue_id,queue_status,scheduled_for,linkedin_post_url "
                            "FROM {}.kappa_list_linkedin_publications_for_session(%s,%s,%s)"
                        ).format(capability_schema_sql),
                        (token_hash, tenant_id, 100),
                    )
                    rows = cur.fetchall()
                    if not rows or not rows[0][0]:
                        return jsonify({"status": "erro", "mensagem": "Sessão inválida ou tenant sem vínculo ativo."}), 401
                items = [{
                    "client_post_id": str(row[1]),
                    "queue_id": row[2],
                    "queue_status": row[3],
                    "scheduled_for": row[4].isoformat() if row[4] else None,
                    "linkedin_post_url": row[5],
                } for row in rows if row[1] is not None]
            response = jsonify({"status": "ok", "itens": items, "limite": 100})
            response.headers["Cache-Control"] = "no-store"
            return response, 200
        except Exception:
            import logging
            logging.getLogger(__name__).exception("Falha ao consultar fila LinkedIn tenant-scoped")
            return safe_error_response("Não foi possível consultar a fila de publicações.")


    @bp.post("/api/v1/linkedin/publications/<int:queue_id>/reconciliation")
    def resolve_uncertain_publication(queue_id):
        token = _bearer_token()
        tenant_id = _tenant_id()
        if not token:
            return jsonify({"status": "erro", "mensagem": "Autenticação necessária."}), 401
        if not tenant_id:
            return jsonify({"status": "erro", "mensagem": "X-Tenant-ID inválido ou ausente."}), 400
        if queue_id < 1 or queue_id > 9223372036854775807:
            return jsonify({"status": "erro", "mensagem": "Identificador da publicação inválido."}), 400
        if not request.is_json:
            return jsonify({"status": "erro", "mensagem": "A requisição deve utilizar JSON."}), 400

        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"status": "erro", "mensagem": "JSON inválido."}), 400
        decision = data.get("decision")
        evidence_note = data.get("evidence_note")
        post_id = data.get("linkedin_post_id")
        post_url = data.get("linkedin_post_url")
        if decision not in ("confirm_published", "close_not_published"):
            return jsonify({"status": "erro", "mensagem": "Decisão de reconciliação inválida."}), 400
        if not isinstance(evidence_note, str) or not 10 <= len(evidence_note.strip()) <= 1000:
            return jsonify({"status": "erro", "mensagem": "A evidência deve conter de 10 a 1.000 caracteres."}), 400
        if decision == "confirm_published":
            if (
                not isinstance(post_id, str) or not 1 <= len(post_id) <= 512
                or any(ch.isspace() for ch in post_id)
                or not isinstance(post_url, str) or len(post_url) > 2048
                or any(ch.isspace() for ch in post_url)
            ):
                return jsonify({"status": "erro", "mensagem": "Identificador e URL da publicação são obrigatórios."}), 400
            try:
                parsed_url = urlsplit(post_url)
                parsed_port = parsed_url.port
            except ValueError:
                return jsonify({"status": "erro", "mensagem": "URL da publicação inválida."}), 400
            path_prefix = "/feed/update/"
            raw_path_id = (
                parsed_url.path[len(path_prefix):]
                if parsed_url.path.startswith(path_prefix)
                else ""
            )
            try:
                decoded_path_id = unquote(raw_path_id, errors="strict") if raw_path_id else ""
            except UnicodeDecodeError:
                return jsonify({"status": "erro", "mensagem": "Identificador codificado da publicação inválido."}), 400
            if (
                parsed_url.scheme != "https"
                or parsed_url.hostname not in ("linkedin.com", "www.linkedin.com")
                or not raw_path_id
                or "/" in raw_path_id
                or decoded_path_id != post_id
                or decoded_path_id in (".", "..")
                or "/" in decoded_path_id
                or "\\" in decoded_path_id
                or "?" in post_url
                or "#" in post_url
                or parsed_url.username or parsed_url.password
                or parsed_port not in (None, 443)
            ):
                return jsonify({"status": "erro", "mensagem": "A URL deve ser canônica e corresponder ao identificador do post no LinkedIn."}), 400
        elif post_id is not None or post_url is not None:
            return jsonify({"status": "erro", "mensagem": "O encerramento sem publicação não aceita identificador ou URL de post."}), 400

        try:
            token_hash = identity_core.hash_session_token(token)
        except ValueError:
            return jsonify({"status": "erro", "mensagem": "Sessão inválida ou expirada."}), 401

        try:
            with get_db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        psql.SQL(
                            "SELECT authorized,resolved,queue_status "
                            "FROM {}.kappa_resolve_linkedin_publication_uncertain_for_session(%s,%s,%s,%s,%s,%s,%s)"
                        ).format(capability_schema_sql),
                        (
                            token_hash,tenant_id,queue_id,decision,post_id,post_url,
                            evidence_note.strip(),
                        ),
                    )
                    row = cur.fetchone()
                    if not row or not row[0]:
                        conn.rollback()
                        return jsonify({"status": "erro", "mensagem": "Sessão inválida ou tenant sem vínculo ativo."}), 401
                    if not row[1]:
                        conn.rollback()
                        return jsonify({"status": "erro", "mensagem": "A publicação não está pendente de reconciliação ou já foi resolvida."}), 409
                    queue_status = row[2]
                conn.commit()

            response = jsonify({
                "status": "ok",
                "queue_id": queue_id,
                "queue_status": queue_status,
                "decision": decision,
            })
            response.headers["Cache-Control"] = "no-store"
            return response, 200
        except Exception:
            import logging
            logging.getLogger(__name__).exception("Falha ao reconciliar publicação LinkedIn")
            return safe_error_response("Não foi possível reconciliar a publicação.")

    return bp
