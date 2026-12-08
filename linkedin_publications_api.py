"""Tenant-authenticated, text-only LinkedIn publication queue API.

The API stores scheduled posts but deliberately does not dispatch tenant rows.
The legacy scheduler remains restricted to unscoped legacy rows until a
connection-scoped tenant worker is implemented and validated.
"""
import hashlib
import json
import uuid

from datetime import datetime, timezone

from flask import Blueprint, jsonify, request

import identity_core


def create_linkedin_publications_blueprint(
    get_db_connection, parse_scheduled_for, safe_error_response
):
    bp = Blueprint("linkedin_publications", __name__)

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

    def _authorized_user(cur, token_hash, tenant_id):
        cur.execute(
            """SELECT s.user_id
                 FROM auth_sessions AS s
                 JOIN app_users AS u ON u.id = s.user_id
                 JOIN tenant_memberships AS m ON m.user_id = s.user_id
                WHERE s.token_hash = %s
                  AND s.revoked_at IS NULL
                  AND s.expires_at > NOW()
                  AND u.status = 'active'
                  AND u.deleted_at IS NULL
                  AND m.tenant_id = %s
                  AND m.status = 'active'
                LIMIT 1""",
            (token_hash, tenant_id),
        )
        row = cur.fetchone()
        return row[0] if row else None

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
        except (ValueError, TypeError, AttributeError):
            return jsonify({"status": "erro", "mensagem": "Tenant ou identificador da publicação inválido."}), 400
        if body_tenant != tenant_id:
            return jsonify({"status": "erro", "mensagem": "O tenant do corpo não corresponde ao tenant autenticado."}), 403

        title = data.get("title")
        content = data.get("content")
        post_number = data.get("post_number")
        if title is not None and (not isinstance(title, str) or len(title.strip()) > 180):
            return jsonify({"status": "erro", "mensagem": "Título inválido; limite de 180 caracteres."}), 400
        if not isinstance(content, str) or not 10 <= len(content.strip()) <= 3000:
            return jsonify({"status": "erro", "mensagem": "O texto deve conter de 10 a 3.000 caracteres."}), 400
        if post_number is not None and (
            isinstance(post_number, bool) or not isinstance(post_number, int) or post_number < 1
        ):
            return jsonify({"status": "erro", "mensagem": "post_number deve ser um inteiro positivo ou nulo."}), 400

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
                        """WITH principal AS (
                               SELECT s.user_id
                                 FROM auth_sessions AS s
                                 JOIN app_users AS u ON u.id = s.user_id
                                 JOIN tenant_memberships AS m ON m.user_id = s.user_id
                                WHERE s.token_hash = %s
                                  AND s.revoked_at IS NULL
                                  AND s.expires_at > NOW()
                                  AND u.status = 'active'
                                  AND u.deleted_at IS NULL
                                  AND m.tenant_id = %s
                                  AND m.status = 'active'
                                LIMIT 1
                           )
                           INSERT INTO linkedin_publish_queue (
                               tenant_id, requested_by_user_id, client_post_id, content_hash, post_number,
                               title, content, scheduled_for, status, attempts,
                               created_at, updated_at
                           )
                           SELECT %s, principal.user_id, %s, %s, %s, %s, %s, %s, 'aguardando_conexao', 0, NOW(), NOW()
                             FROM principal
                           ON CONFLICT (tenant_id, client_post_id)
                             WHERE tenant_id IS NOT NULL AND client_post_id IS NOT NULL
                           DO UPDATE SET updated_at = linkedin_publish_queue.updated_at
                             WHERE linkedin_publish_queue.content_hash = EXCLUDED.content_hash\n                               AND linkedin_publish_queue.requested_by_user_id = EXCLUDED.requested_by_user_id
                           RETURNING id, status, (xmax = 0) AS created""",
                        (
                            token_hash, tenant_id, tenant_id, client_post_id,
                            content_hash, post_number, normalized_title,
                            normalized_content, scheduled_datetime,
                        ),
                    )
                    row = cur.fetchone()
                    if not row:
                        user_id = _authorized_user(cur, token_hash, tenant_id)
                        if not user_id:
                            conn.rollback()
                            return jsonify({"status": "erro", "mensagem": "Sessão inválida ou tenant sem vínculo ativo."}), 401
                        cur.execute(
                            """SELECT 1 FROM linkedin_publish_queue
                                WHERE tenant_id = %s AND client_post_id = %s
                                LIMIT 1""",
                            (tenant_id, client_post_id),
                        )
                        conflict = cur.fetchone() is not None
                        conn.rollback()
                        if conflict:
                            return jsonify({
                                "status": "erro",
                                "mensagem": "Este identificador já foi utilizado com conteúdo ou horário diferente.",
                            }), 409
                        return jsonify({"status": "erro", "mensagem": "Não foi possível inserir a publicação."}), 409
                    queue_id, queue_status, created = row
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
                        """SELECT q.client_post_id, q.id, q.status, q.scheduled_for,
                                  q.linkedin_post_url
                             FROM linkedin_publish_queue AS q
                             JOIN auth_sessions AS s
                               ON s.token_hash = %s
                              AND s.revoked_at IS NULL
                              AND s.expires_at > NOW()
                             JOIN app_users AS u
                               ON u.id = s.user_id AND u.status = 'active'
                              AND u.deleted_at IS NULL
                             JOIN tenant_memberships AS m
                               ON m.user_id = s.user_id
                              AND m.tenant_id = q.tenant_id
                              AND m.status = 'active'
                            WHERE q.tenant_id = %s
                            ORDER BY q.scheduled_for DESC, q.id DESC
                            LIMIT 100""",
                        (token_hash, tenant_id),
                    )
                    rows = cur.fetchall()
                    if not rows:
                        user_id = _authorized_user(cur, token_hash, tenant_id)
                        if not user_id:
                            return jsonify({"status": "erro", "mensagem": "Sessão inválida ou tenant sem vínculo ativo."}), 401
                items = [{
                    "client_post_id": str(row[0]),
                    "queue_id": row[1],
                    "queue_status": row[2],
                    "scheduled_for": row[3].isoformat() if row[3] else None,
                    "linkedin_post_url": row[4],
                } for row in rows]
            response = jsonify({"status": "ok", "itens": items, "limite": 100})
            response.headers["Cache-Control"] = "no-store"
            return response, 200
        except Exception:
            import logging
            logging.getLogger(__name__).exception("Falha ao consultar fila LinkedIn tenant-scoped")
            return safe_error_response("Não foi possível consultar a fila de publicações.")

    return bp
