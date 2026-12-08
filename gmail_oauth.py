"""Customer-owned Gmail OAuth endpoints backed by session-bound SQL capabilities.

This module deliberately does not use Flask's signed browser session or PUBLISH_SECRET
as an identity boundary. OAuth start/status/revoke/ticket consumption require a
Bearer session and tenant selector; the Google callback is protected by a
single-use high-entropy state stored as a hash and bound to the DB-derived principal.
"""
import base64
import hashlib
import json
import os
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
import uuid

import psycopg
from cryptography.fernet import Fernet, InvalidToken
from flask import Blueprint, jsonify, redirect, request


gmail_oauth_bp = Blueprint("gmail_oauth", __name__)

GMAIL_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GMAIL_PROFILE_URL = "https://gmail.googleapis.com/gmail/v1/users/me/profile"
STATE_TTL_SECONDS = 600
TICKET_TTL_SECONDS = 600
STATE_PATTERN = re.compile(r"^[A-Za-z0-9_-]{40,128}$")
HEX_TOKEN_PATTERN = re.compile(r"^[0-9a-f]{64}$")

GMAIL_PROCESSING_CONSENT_POLICY_VERSION = "gmail-message-processing-v1"
GMAIL_PROCESSING_CONSENT_PURPOSE = "gmail_message_processing"
GMAIL_PROCESSING_CONSENT_SUMMARY = (
    "O escopo Google gmail.readonly permite tecnicamente leitura da caixa postal "
    "inteira (mailbox-wide). O KAPPA limita cada entrega a até 20 mensagens "
    "correspondentes aos últimos 30 dias; esses limites são controles internos "
    "de minimização e não restrições impostas pelo Google. O acesso é somente "
    "de leitura: o KAPPA não envia, altera ou exclui mensagens. Corpo, assunto, "
    "remetente, snippet e identificadores são processados temporariamente, mas "
    "não são persistidos nem enviados a provedores externos de IA. Persistem "
    "somente contagens agregadas por categoria/prioridade e metadados mínimos; "
    "os resumos expiram 90 dias após a última sincronização. Revogar o "
    "consentimento interrompe o processamento e apaga os resumos; excluir o "
    "resumo mantém a conta conectada; desconectar Google também revoga o "
    "consentimento de processamento."
)


def _json_error(message, status):
    return jsonify({"status": "erro", "mensagem": message}), status


def _bearer_and_tenant():
    authorization = request.headers.get("Authorization", "")
    scheme, separator, token = authorization.partition(" ")
    if (
        not separator or scheme.lower() != "bearer" or not token
        or token.strip() != token or len(token) > 512 or len(token) < 32
    ):
        return None, None
    tenant_value = request.headers.get("X-Tenant-ID", "")
    try:
        tenant_id = uuid.UUID(tenant_value)
    except (ValueError, TypeError, AttributeError):
        return None, None
    return token, tenant_id


def _db_connection():
    database_url = os.environ.get("DATABASE_URL")
    if not database_url:
        raise RuntimeError("DATABASE_URL unavailable")
    return psycopg.connect(database_url, connect_timeout=10)


def _fernet():
    key = os.environ.get("TOKEN_ENCRYPTION_KEY")
    if not key:
        raise RuntimeError("TOKEN_ENCRYPTION_KEY unavailable")
    return Fernet(key.encode("ascii"))


def _session_hash(raw_token):
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _sha256_hex(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _google_post_form(url, values, timeout=15):
    body = urllib.parse.urlencode(values).encode("utf-8")
    req = urllib.request.Request(
        url, data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as response:
        payload = json.loads(response.read().decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Invalid Google response")
    return payload


def _revoke_google_authorization_token(token):
    """Revoke an ephemeral Google token when consent is withdrawn mid-callback."""
    if not isinstance(token, str) or not token:
        raise ValueError("Google token is unavailable for revocation")
    body = urllib.parse.urlencode({"token": token}).encode("utf-8")
    req = urllib.request.Request(
        "https://oauth2.googleapis.com/revoke",
        data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as response:
        if getattr(response, "status", 200) != 200:
            raise urllib.error.URLError("Google token revocation was not confirmed")


def _gmail_profile(access_token):
    req = urllib.request.Request(
        GMAIL_PROFILE_URL,
        headers={"Authorization": "Bearer " + access_token, "Accept": "application/json"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=15) as response:
        payload = json.loads(response.read().decode("utf-8"))
    email = payload.get("emailAddress") if isinstance(payload, dict) else None
    if not isinstance(email, str) or not email.strip() or len(email) > 320:
        raise ValueError("Google Gmail profile did not return a valid account identifier")
    return email.strip().lower()


def _required_google_config():
    client_id = os.environ.get("GOOGLE_CLIENT_ID")
    client_secret = os.environ.get("GOOGLE_CLIENT_SECRET")
    redirect_uri = os.environ.get("GOOGLE_GMAIL_REDIRECT_URI")
    if not client_id or not client_secret or not redirect_uri:
        raise RuntimeError("Google Gmail OAuth configuration unavailable")
    parsed = urllib.parse.urlsplit(redirect_uri)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise RuntimeError("Google Gmail redirect URI must be an HTTPS origin")
    return client_id, client_secret, redirect_uri


@gmail_oauth_bp.post("/api/v1/gmail/oauth/start")
def gmail_oauth_start():
    raw_token, tenant_id = _bearer_and_tenant()
    if not raw_token:
        return _json_error("Autenticação Bearer e tenant ativo são obrigatórios.", 401)
    try:
        client_id, _client_secret, redirect_uri = _required_google_config()
        state = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(64)
        challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
        state_hash = _sha256_hex(state)
        verifier_ciphertext = _fernet().encrypt(verifier.encode("ascii"))
        with _db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT public.kappa_create_google_gmail_oauth_state_for_session(
                           %s, %s, %s, %s, %s
                       )""",
                    (_session_hash(raw_token), tenant_id, state_hash,
                     verifier_ciphertext, STATE_TTL_SECONDS),
                )
                state_created = bool(cur.fetchone()[0])
            conn.commit()
        if not state_created:
            return _json_error("Consentimento explícito para processamento Gmail é obrigatório antes da autorização Google.", 403)
        params = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": GMAIL_SCOPE,
            "access_type": "offline",
            "prompt": "consent",
            "include_granted_scopes": "false",
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        response = redirect(GOOGLE_AUTH_URL + "?" + urllib.parse.urlencode(params), code=302)
        response.headers["Cache-Control"] = "no-store"
        return response
    except Exception:
        return _json_error("Não foi possível iniciar a autorização Gmail. Verifique a sessão, membership e configuração OAuth.", 503)


@gmail_oauth_bp.get("/api/v1/gmail/oauth/callback")
def gmail_oauth_callback():
    state = request.args.get("state", "")
    code = request.args.get("code", "")
    if not STATE_PATTERN.fullmatch(state):
        return _json_error("Estado OAuth ausente ou inválido.", 400)
    if request.args.get("error"):
        return _json_error("A autorização Gmail foi recusada. Nenhuma conexão foi criada.", 400)
    if not code or len(code) > 4096:
        return _json_error("Código de autorização Google ausente ou inválido.", 400)

    try:
        client_id, client_secret, redirect_uri = _required_google_config()
        state_hash = _sha256_hex(state)
        with _db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT pkce_verifier_ciphertext "
                    "FROM public.kappa_read_google_gmail_pkce_for_callback(%s)",
                    (state_hash,),
                )
                row = cur.fetchone()
            if not row or not row[0]:
                return _json_error("Estado OAuth expirado, consumido ou inválido.", 403)
            verifier = _fernet().decrypt(bytes(row[0])).decode("ascii")

        token_data = _google_post_form(GOOGLE_TOKEN_URL, {
            "code": code,
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
            "code_verifier": verifier,
        })
        access_token = token_data.get("access_token")
        refresh_token = token_data.get("refresh_token")
        expires_in = token_data.get("expires_in")
        returned_scope = token_data.get("scope")
        if (
            not isinstance(access_token, str) or not access_token
            or (refresh_token is not None and (
                not isinstance(refresh_token, str) or not refresh_token
            ))
            or isinstance(expires_in, bool) or not isinstance(expires_in, int)
            or not 60 <= expires_in <= 86400
            or not isinstance(returned_scope, str)
            or set(returned_scope.split()) != {GMAIL_SCOPE}
        ):
            # A successful token exchange can still return a grant that violates
            # our exact least-privilege scope contract. Do not leave that grant
            # active when refusing to persist the connection.
            if isinstance(access_token, str) and access_token:
                try:
                    revoke_token = (
                        refresh_token
                        if isinstance(refresh_token, str) and refresh_token
                        else access_token
                    )
                    _revoke_google_authorization_token(revoke_token)
                except Exception:
                    return _json_error(
                        "Google retornou uma autorização fora do escopo permitido. A conexão não foi salva, mas a revogação do token temporário não foi confirmada. Remova o acesso do KAPPA nas configurações de segurança da Conta Google.",
                        502,
                    )
            return _json_error("Google não concedeu exatamente o escopo Gmail somente leitura ou retornou dados OAuth inválidos. A conexão não foi salva e a autorização temporária foi revogada quando havia token válido.", 400)

        completion_commit_attempted = False
        completion_committed = False
        try:
            account_email = _gmail_profile(access_token)
            cipher = _fernet()
            access_ciphertext = cipher.encrypt(access_token.encode("utf-8"))
            refresh_ciphertext = (
                cipher.encrypt(refresh_token.encode("utf-8"))
                if refresh_token else None
            )
            ticket = secrets.token_hex(32)
            connection_id = uuid.uuid4()

            with _db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """SELECT public.kappa_complete_google_gmail_oauth_for_state(
                            %s, %s, %s, %s, %s, %s, %s, %s,
                            pg_catalog.now() + (%s * INTERVAL '1 second'), %s
                        )""",
                        (state_hash, _sha256_hex(ticket), connection_id,
                         account_email, account_email, [GMAIL_SCOPE],
                         access_ciphertext, refresh_ciphertext, expires_in,
                         TICKET_TTL_SECONDS),
                    )
                    callback_completed = bool(cur.fetchone()[0])
                # Commit even when false: the SQL capability has consumed the
                # one-time state after detecting missing/revoked processing consent.
                completion_commit_attempted = True
                conn.commit()
                completion_committed = True
        except Exception:
            if completion_committed:
                # The transaction committed; never revoke credentials that are
                # already persisted merely because connection cleanup failed.
                return _json_error(
                    "A conexão Gmail foi persistida, mas a finalização da resposta falhou. Verifique a conexão antes de repetir a autorização.",
                    503,
                )
            if completion_commit_attempted:
                # Commit outcome is ambiguous. Revoking here could invalidate
                # credentials that the database actually persisted.
                return _json_error(
                    "Não foi possível confirmar o resultado da conclusão OAuth. Verifique o estado da conexão antes de iniciar outra autorização; não foi possível confirmar a persistência nem a revogação do grant temporário.",
                    503,
                )
            try:
                # No database commit was attempted, so no connection/token was
                # persisted. Clean up the grant created by Google's token exchange.
                _revoke_google_authorization_token(refresh_token or access_token)
            except Exception:
                return _json_error(
                    "A autorização Google foi obtida, mas a conclusão local falhou e a revogação do grant temporário não foi confirmada. Remova o acesso do KAPPA nas configurações de segurança da Conta Google.",
                    502,
                )
            return _json_error(
                "Não foi possível concluir a autorização Gmail. Nenhuma conexão foi salva e o grant temporário do Google foi revogado.",
                503,
            )
        if not callback_completed:
            # Google has issued tokens, but the SQL capability rejected persistence
            # because processing consent was revoked during the callback.
            # Revoke the ephemeral provider grant before returning to the client.
            try:
                _revoke_google_authorization_token(refresh_token or access_token)
            except Exception:
                return _json_error(
                    "O consentimento foi revogado e nenhuma conexão foi salva, mas o Google não confirmou a revogação do token temporário. Remova o acesso do KAPPA nas configurações de segurança da Conta Google.",
                    502,
                )
            return _json_error("O consentimento de processamento Gmail não está ativo. O acesso temporário do Google foi revogado. Conceda consentimento antes de iniciar uma nova autorização.", 403)

        response = jsonify({
            "status": "gmail_authorizado",
            "connection_id": str(connection_id),
            "account": account_email,
            "scope": [GMAIL_SCOPE],
            "completion_ticket": ticket,
            "ticket_expires_in": TICKET_TTL_SECONDS,
        })
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return response
    except (urllib.error.HTTPError, urllib.error.URLError, InvalidToken, ValueError):
        return _json_error("Falha ao validar a autorização Gmail. Nenhum token foi disponibilizado ao cliente.", 400)
    except Exception:
        return _json_error("Não foi possível concluir a autorização Gmail. Tente iniciar um novo fluxo.", 503)


@gmail_oauth_bp.post("/api/v1/gmail/oauth/complete")
def gmail_oauth_complete():
    raw_token, tenant_id = _bearer_and_tenant()
    if not raw_token:
        return _json_error("Autenticação Bearer e tenant ativo são obrigatórios.", 401)
    payload = request.get_json(silent=True)
    ticket = payload.get("completion_ticket") if isinstance(payload, dict) else None
    if not isinstance(ticket, str) or not HEX_TOKEN_PATTERN.fullmatch(ticket):
        return _json_error("Ticket de conclusão inválido.", 400)
    try:
        with _db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT external_connection_id
                       FROM public.kappa_consume_google_gmail_oauth_ticket_for_session(%s,%s,%s)""",
                    (_session_hash(raw_token), tenant_id, _sha256_hex(ticket)),
                )
                row = cur.fetchone()
                if not row:
                    return _json_error("Ticket expirado, consumido ou não pertence à sessão.", 403)
            conn.commit()
        return jsonify({"status": "ok", "connection_id": str(row[0])})
    except Exception:
        return _json_error("Não foi possível confirmar a conexão Gmail.", 503)


@gmail_oauth_bp.get("/api/v1/gmail/consent")
def gmail_processing_consent_status():
    raw_token, tenant_id = _bearer_and_tenant()
    if not raw_token:
        return _json_error("Autenticação Bearer e tenant ativo são obrigatórios.", 401)
    try:
        with _db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT consent_required, consent_granted, decision,
                              policy_version, event_sequence, decided_at
                         FROM public.kappa_read_gmail_processing_consent_for_session(%s,%s)""",
                    (_session_hash(raw_token), tenant_id),
                )
                row = cur.fetchone()
        if not row:
            return _json_error("Não foi possível resolver o consentimento Gmail.", 503)
        return jsonify({
            "status": "ok",
            "purpose": GMAIL_PROCESSING_CONSENT_PURPOSE,
            "consent_required": bool(row[0]),
            "consent_granted": bool(row[1]),
            "decision": row[2],
            "recorded_policy_version": row[3],
            "current_policy_version": GMAIL_PROCESSING_CONSENT_POLICY_VERSION,
            "event_sequence": row[4],
            "decided_at": row[5].isoformat() if row[5] else None,
            "consent_summary": GMAIL_PROCESSING_CONSENT_SUMMARY,
        })
    except Exception:
        return _json_error("Não foi possível consultar o consentimento de processamento Gmail.", 503)


@gmail_oauth_bp.post("/api/v1/gmail/consent")
def gmail_processing_consent_record():
    raw_token, tenant_id = _bearer_and_tenant()
    if not raw_token:
        return _json_error("Autenticação Bearer e tenant ativo são obrigatórios.", 401)
    payload = request.get_json(silent=True)
    decision = payload.get("decision") if isinstance(payload, dict) else None
    if not isinstance(decision, str) or decision not in {"granted", "denied", "revoked"}:
        return _json_error("Decisão deve ser granted, denied ou revoked.", 400)
    try:
        with _db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT decision, policy_version, event_sequence,
                              decided_at, affected_deliveries
                         FROM public.kappa_record_gmail_processing_consent_for_session(%s,%s,%s)""",
                    (_session_hash(raw_token), tenant_id, decision),
                )
                row = cur.fetchone()
                if not row:
                    raise RuntimeError("Consent event was not recorded")
            conn.commit()
        return jsonify({
            "status": "ok",
            "purpose": GMAIL_PROCESSING_CONSENT_PURPOSE,
            "decision": row[0],
            "policy_version": row[1],
            "event_sequence": row[2],
            "decided_at": row[3].isoformat() if row[3] else None,
            "affected_deliveries": row[4],
        })
    except Exception:
        return _json_error("Não foi possível registrar a decisão de consentimento Gmail.", 503)


@gmail_oauth_bp.get("/api/v1/gmail/connections/<uuid:external_connection_id>/summary")
def gmail_sync_summary(external_connection_id):
    raw_token, tenant_id = _bearer_and_tenant()
    if not raw_token:
        return _json_error("Autenticação Bearer e tenant ativo são obrigatórios.", 401)
    try:
        with _db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT external_connection_id,messages_scanned,summary,synced_at,expires_at
                         FROM public.kappa_read_gmail_sync_summary_for_session(%s,%s,%s)""",
                    (_session_hash(raw_token), tenant_id, external_connection_id),
                )
                row = cur.fetchone()
        if not row:
            return _json_error("Resumo Gmail indisponível para esta conexão.", 404)
        return jsonify({
            "status": "ok",
            "external_connection_id": str(row[0]),
            "messages_scanned": row[1],
            "summary": row[2],
            "synced_at": row[3].isoformat() if row[3] else None,
            "expires_at": row[4].isoformat() if row[4] else None,
        })
    except Exception:
        return _json_error("Não foi possível consultar o resumo de sincronização Gmail.", 503)


@gmail_oauth_bp.delete("/api/v1/gmail/connections/<uuid:external_connection_id>/summary")
def gmail_sync_summary_delete(external_connection_id):
    raw_token, tenant_id = _bearer_and_tenant()
    if not raw_token:
        return _json_error("Autenticação Bearer e tenant ativo são obrigatórios.", 401)
    try:
        with _db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT public.kappa_delete_gmail_sync_summary_for_session(%s,%s,%s)""",
                    (_session_hash(raw_token), tenant_id, external_connection_id),
                )
                deleted = bool(cur.fetchone()[0])
            conn.commit()
        return jsonify({"status": "ok", "deleted": deleted})
    except Exception:
        return _json_error("Não foi possível excluir o resumo Gmail.", 503)


@gmail_oauth_bp.get("/api/v1/gmail/connections")
def gmail_connection_status():
    raw_token, tenant_id = _bearer_and_tenant()
    if not raw_token:
        return _json_error("Autenticação Bearer e tenant ativo são obrigatórios.", 401)
    try:
        with _db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT external_connection_id, external_account_id, account_label,
                              granted_scopes, connection_status, token_expires_at,
                              revoked_at, updated_at
                       FROM public.kappa_read_google_gmail_connection_status_for_session(%s,%s)""",
                    (_session_hash(raw_token), tenant_id),
                )
                rows = cur.fetchall()
        return jsonify({
            "status": "ok",
            "connections": [{
                "id": str(row[0]), "account": row[1], "label": row[2],
                "scopes": row[3], "connection_status": row[4],
                "token_expires_at": row[5].isoformat() if row[5] else None,
                "revoked_at": row[6].isoformat() if row[6] else None,
                "updated_at": row[7].isoformat() if row[7] else None,
            } for row in rows],
        })
    except Exception:
        return _json_error("Não foi possível consultar as conexões Gmail.", 503)


@gmail_oauth_bp.post("/api/v1/gmail/connections/<uuid:connection_id>/revoke")
def gmail_connection_revoke(connection_id):
    raw_token, tenant_id = _bearer_and_tenant()
    if not raw_token:
        return _json_error("Autenticação Bearer e tenant ativo são obrigatórios.", 401)
    try:
        with _db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT public.kappa_revoke_google_gmail_connection_for_session(%s,%s,%s)""",
                    (_session_hash(raw_token), tenant_id, connection_id),
                )
                revoked = bool(cur.fetchone()[0])
            conn.commit()
        return jsonify({"status": "ok" if revoked else "unchanged", "revoked": revoked})
    except Exception:
        return _json_error("Não foi possível revogar a conexão Gmail.", 503)
