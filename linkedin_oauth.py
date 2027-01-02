"""Customer-owned LinkedIn OAuth backed by session-bound SQL capabilities.

This blueprint is separate from the legacy single-account LinkedIn integration.
It never trusts Flask's signed browser cookie as an identity boundary and never
returns access-token material to the Android client.
"""
import hashlib
import json
import logging
import os
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone

import psycopg
from cryptography.fernet import Fernet
from flask import Blueprint, Response, jsonify, redirect, request

from linkedin_http import open_no_redirect


linkedin_oauth_bp = Blueprint("linkedin_oauth", __name__)


@linkedin_oauth_bp.after_request
def _set_oauth_response_security_headers(response):
    # OAuth callback query parameters contain short-lived authorization data.
    # Keep every OAuth response private to the current navigation and prevent
    # browser referrer leakage, MIME sniffing, framing and external resource loads.
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    return response

APP_LINK_HOST = "automacao-murici.onrender.com"
CUSTOMER_REDIRECT_URI = "https://automacao-murici.onrender.com/api/v1/linkedin/oauth/callback"
APP_LINK_RETURN_URI = "https://automacao-murici.onrender.com/kappa/linkedin/oauth/return"
ANDROID_APPLICATION_ID = "com.murici.careerintelligence"


@linkedin_oauth_bp.get("/.well-known/assetlinks.json")
def android_asset_links():
    raw_fingerprints = os.environ.get("ANDROID_APP_LINK_SHA256_CERT_FINGERPRINTS", "")
    fingerprints = []
    for raw in re.split(r"[,;\s]+", raw_fingerprints.strip()):
        if not raw:
            continue
        normalized = raw.upper().replace(":", "")
        if not re.fullmatch(r"[0-9A-F]{64}", normalized):
            return Response("Invalid App Link certificate configuration.", status=503,
                            content_type="text/plain; charset=utf-8")
        fingerprint = ":".join(normalized[index:index + 2] for index in range(0, 64, 2))
        if fingerprint not in fingerprints:
            fingerprints.append(fingerprint)
    if not fingerprints:
        return Response("App Link verification is not configured.", status=503,
                        content_type="text/plain; charset=utf-8")
    response = jsonify([{
        "relation": ["delegate_permission/common.handle_all_urls"],
        "target": {
            "namespace": "android_app",
            "package_name": ANDROID_APPLICATION_ID,
            "sha256_cert_fingerprints": fingerprints,
        },
    }])
    response.headers["Cache-Control"] = "public, max-age=300"
    return response


@linkedin_oauth_bp.get("/kappa/linkedin/oauth/return")
def linkedin_app_link_browser_fallback():
    html = (
        "<!doctype html><html lang='pt-BR'><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<title>Retorno ao KAPPA</title><body>"
        "<main><h1>Retorno ao KAPPA</h1>"
        "<p>Se o aplicativo não abriu, retorne ao KAPPA e reinicie a conexão LinkedIn.</p>"
        "<p>Nenhuma credencial deve ser copiada ou compartilhada nesta página.</p>"
        "</main></body></html>"
    )
    response = Response(html, content_type="text/html; charset=utf-8")
    response.headers["Content-Security-Policy"] = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    return response


AUTH_URL = "https://www.linkedin.com/oauth/v2/authorization"
TOKEN_URL = "https://www.linkedin.com/oauth/v2/accessToken"
INTROSPECT_URL = "https://www.linkedin.com/oauth/v2/introspectToken"
USERINFO_URL = "https://api.linkedin.com/v2/userinfo"

PUBLISHING_SCOPES = frozenset({"openid", "w_member_social"})
STATE_TTL_SECONDS = 600
TICKET_TTL_SECONDS = 600
STATE_PATTERN = re.compile(r"^[A-Za-z0-9_-]{40,128}$")
TICKET_PATTERN = re.compile(r"^[0-9a-f]{64}$")
MAX_PROVIDER_JSON_BYTES = 64 * 1024
logger = logging.getLogger(__name__)


def _app_link_redirect(result, ticket=None):
    values = {
        "provider": "linkedin",
        "purpose": "linkedin_publish",
        "result": result,
    }
    if ticket is not None:
        if not TICKET_PATTERN.fullmatch(ticket):
            raise ValueError("Invalid LinkedIn completion ticket")
        values["ticket"] = ticket
    # OAuth completion material is placed only in the URL fragment. Browsers
    # do not send fragments to the server or in Referer headers.
    return redirect(APP_LINK_RETURN_URI + "#" + urllib.parse.urlencode(values), code=302)


def _error(message, status):
    response = jsonify({"status": "erro", "mensagem": message})
    response.status_code = status
    response.headers["Cache-Control"] = "no-store"
    return response


def _bearer_and_tenant():
    authorization = request.headers.get("Authorization", "")
    scheme, separator, token = authorization.partition(" ")
    if (
        not separator or scheme.lower() != "bearer" or not token
        or token.strip() != token or len(token) < 32 or len(token) > 512
    ):
        return None, None
    try:
        tenant_id = uuid.UUID(request.headers.get("X-Tenant-ID", ""))
    except (ValueError, TypeError, AttributeError):
        return None, None
    return token, tenant_id


def _session_hash(raw_token):
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _sha256_hex(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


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


def _linkedin_oauth_connections_enabled():
    """Keep OAuth off by default until controlled technical rollout and consent checks."""
    return os.environ.get(
        "LINKEDIN_OAUTH_CONNECTIONS_ENABLED", "false"
    ).strip().lower() in {"1", "true", "yes", "on"}


def _required_config():
    client_id = os.environ.get("LINKEDIN_CLIENT_ID", "").strip()
    client_secret = os.environ.get("LINKEDIN_CLIENT_SECRET", "").strip()
    # Accept the deployed legacy redirect variable, but keep the callback
    # contract pinned to the single registered HTTPS URI.
    redirect_uri = (
        os.environ.get("LINKEDIN_CUSTOMER_REDIRECT_URI", "").strip()
        or os.environ.get("LINKEDIN_REDIRECT_URI", "").strip()
        or CUSTOMER_REDIRECT_URI
    )
    if not client_id or not client_secret:
        raise RuntimeError("linkedin_oauth_credentials_unavailable")
    try:
        parsed = urllib.parse.urlsplit(redirect_uri)
        parsed_port = parsed.port
    except ValueError:
        raise RuntimeError("Customer LinkedIn redirect URI is invalid") from None
    if (
        redirect_uri != CUSTOMER_REDIRECT_URI
        or parsed.scheme != "https"
        or parsed.hostname != APP_LINK_HOST
        or parsed.path != "/api/v1/linkedin/oauth/callback"
        or parsed_port not in (None, 443)
        or parsed.username or parsed.password or parsed.query or parsed.fragment
    ):
        raise RuntimeError("Customer LinkedIn redirect URI must match the canonical HTTPS callback")
    return client_id, client_secret, CUSTOMER_REDIRECT_URI


def _log_oauth_start_failure(error):
    reason = " ".join(str(error).split())[:240] or "unspecified"
    for key in ("LINKEDIN_CLIENT_SECRET", "DATABASE_URL", "TOKEN_ENCRYPTION_KEY"):
        secret = os.environ.get(key, "").strip()
        if secret:
            reason = reason.replace(secret, "[REDACTED]")
    logger.error(json.dumps({
        "event": "oauth_start_failed",
        "provider": "linkedin",
        "error_type": type(error).__name__,
        "reason": reason,
    }, ensure_ascii=False))


def _read_provider_json(response):
    # OAuth token, introspection and userinfo payloads are small JSON objects.
    # Bound reads so a malformed/upstream response cannot consume unbounded RAM.
    raw = response.read(MAX_PROVIDER_JSON_BYTES + 1)
    if len(raw) > MAX_PROVIDER_JSON_BYTES:
        raise ValueError("LinkedIn OAuth provider response exceeds size limit")
    return json.loads(raw.decode("utf-8"))


def _post_form(url, values, timeout=15):
    body = urllib.parse.urlencode(values).encode("utf-8")
    req = urllib.request.Request(
        url, data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 "Accept": "application/json"},
        method="POST",
    )
    try:
        with open_no_redirect(req, timeout=timeout) as response:
            payload = _read_provider_json(response)
    except urllib.error.HTTPError as error:
        # Do not read/log provider response bodies; they can contain sensitive data.
        raise RuntimeError(f"LinkedIn OAuth provider returned HTTP {error.code}") from None
    if not isinstance(payload, dict):
        raise ValueError("Invalid LinkedIn OAuth response")
    return payload


def _get_userinfo(access_token):
    req = urllib.request.Request(
        USERINFO_URL,
        headers={"Authorization": "Bearer " + access_token,
                 "Accept": "application/json"},
        method="GET",
    )
    try:
        with open_no_redirect(req, timeout=15) as response:
            payload = _read_provider_json(response)
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"LinkedIn userinfo returned HTTP {error.code}") from None
    if not isinstance(payload, dict):
        raise ValueError("Invalid LinkedIn userinfo response")
    subject = payload.get("sub")
    if (not isinstance(subject, str) or not subject.strip() or len(subject) > 255
            or any(ch.isspace() for ch in subject)):
        raise ValueError("LinkedIn userinfo subject is invalid")
    # Do not read or persist profile claims. The publisher needs only the OIDC
    # subject; the client displays a generic connection label.
    return subject.strip(), "LinkedIn member"


def _introspect_and_validate(access_token, client_id, client_secret):
    payload = _post_form(INTROSPECT_URL, {
        "client_id": client_id,
        "client_secret": client_secret,
        "token": access_token,
    })
    if payload.get("active") is not True or payload.get("status") not in (None, "active"):
        raise ValueError("LinkedIn access token is not active")
    raw_scope = payload.get("scope")
    if not isinstance(raw_scope, str):
        raise ValueError("LinkedIn token introspection omitted granted scopes")
    granted = frozenset(item.strip() for item in raw_scope.split(",") if item.strip())
    if granted != PUBLISHING_SCOPES:
        raise ValueError("LinkedIn granted scopes do not match the publishing allowlist")
    return granted


@linkedin_oauth_bp.post("/api/v1/linkedin/oauth/start")
def linkedin_oauth_start():
    if not _linkedin_oauth_connections_enabled():
        return _error("A conexão OAuth LinkedIn está desabilitada nesta implantação.", 403)
    raw_token, tenant_id = _bearer_and_tenant()
    if not raw_token:
        return _error("Autenticação Bearer e tenant ativo são obrigatórios.", 401)
    try:
        client_id, _client_secret, redirect_uri = _required_config()
        state = secrets.token_urlsafe(32)
        state_hash = _sha256_hex(state)
        with _db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT public.kappa_linkedin_publish_consent_is_granted_for_session(%s,%s)",
                    (_session_hash(raw_token), tenant_id),
                )
                consent_granted = bool(cur.fetchone()[0])
                if not consent_granted:
                    return _error(
                        "A autorização específica de publicação LinkedIn precisa estar vigente antes do OAuth.",
                        428,
                    )
                cur.execute(
                    "SELECT public.kappa_create_linkedin_oauth_state_for_session(%s,%s,%s,%s)",
                    (_session_hash(raw_token), tenant_id, state_hash, STATE_TTL_SECONDS),
                )
                created = bool(cur.fetchone()[0])
            conn.commit()
        if not created:
            return _error("Não foi possível iniciar a autorização LinkedIn.", 403)
        params = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": state,
            "scope": " ".join(sorted(PUBLISHING_SCOPES)),
        }
        response = jsonify({
            "status": "authorization_required",
            "purpose": "linkedin_publish",
            "authorization_url": AUTH_URL + "?" + urllib.parse.urlencode(params),
            "scopes": sorted(PUBLISHING_SCOPES),
        })
        response.headers["Cache-Control"] = "no-store"
        return response
    except Exception as error:
        _log_oauth_start_failure(error)
        database_reason = getattr(getattr(error, "diag", None), "message_primary", "")
        if database_reason == "Active recently authenticated session and tenant membership required":
            return _error(
                "A sessão não atende ao requisito de autenticação recente ou o vínculo com o espaço de trabalho está inativo. Entre novamente com o código OTP e tente outra vez.",
                428,
            )
        return _error("Não foi possível iniciar a autorização LinkedIn. Verifique sessão, membership e configuração OAuth.", 503)


@linkedin_oauth_bp.get("/api/v1/linkedin/oauth/callback")
def linkedin_oauth_callback():
    state = request.args.get("state", "")
    code = request.args.get("code", "")
    if not STATE_PATTERN.fullmatch(state):
        return _error("Estado OAuth ausente ou inválido.", 400)
    if not _linkedin_oauth_connections_enabled():
        # Consume any outstanding state without exchanging the provider code.
        try:
            with _db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT public.kappa_consume_linkedin_oauth_state_denial(%s)",
                        (_sha256_hex(state),),
                    )
                    state_consumed = bool(cur.fetchone()[0])
                conn.commit()
            if not state_consumed:
                return _error("Estado OAuth expirado, consumido ou inválido.", 403)
            return _error("A conexão OAuth LinkedIn está desabilitada nesta implantação.", 403)
        except Exception:
            return _error("Não foi possível encerrar a tentativa OAuth com segurança.", 502)
    if request.args.get("error"):
        # A provider denial is still a callback: atomically consume its state
        # so it cannot be replayed or reused for a later authorization response.
        try:
            with _db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT public.kappa_consume_linkedin_oauth_state_denial(%s)",
                        (_sha256_hex(state),),
                    )
                    state_consumed = bool(cur.fetchone()[0])
                conn.commit()
            if not state_consumed:
                return _error("Estado OAuth expirado, consumido ou inválido.", 403)
            return _app_link_redirect("denied")
        except Exception:
            return _error("Não foi possível encerrar a tentativa OAuth com segurança.", 502)
    if not code or len(code) > 4096:
        return _error("Código de autorização LinkedIn ausente ou inválido.", 400)

    state_hash = _sha256_hex(state)
    try:
        client_id, client_secret, redirect_uri = _required_config()
        # Do not exchange a provider code for a state that is already invalid.
        # The completion capability consumes it atomically after token validation.
        with _db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT public.kappa_linkedin_oauth_state_valid_for_callback(%s)",
                    (state_hash,),
                )
                state_valid = bool(cur.fetchone()[0])
        if not state_valid:
            return _error("Estado OAuth expirado, consumido ou inválido.", 403)

        token_data = _post_form(TOKEN_URL, {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "client_secret": client_secret,
        })
        access_token = token_data.get("access_token")
        expires_in = token_data.get("expires_in")
        if (
            not isinstance(access_token, str) or not access_token
            or len(access_token) > 4096
            or isinstance(expires_in, bool) or not isinstance(expires_in, int)
            or not 60 <= expires_in <= 60 * 60 * 24 * 90
        ):
            raise ValueError("Invalid LinkedIn token response")

        granted_scopes = _introspect_and_validate(access_token, client_id, client_secret)
        provider_subject, account_label = _get_userinfo(access_token)
        # Persist only a one-way pseudonymous identifier, never the raw OIDC sub.
        external_account_id = hashlib.sha256(provider_subject.encode("utf-8")).hexdigest()
        encrypted_access_token = _fernet().encrypt(access_token.encode("utf-8"))
        ticket = secrets.token_hex(32)
        ticket_hash = _sha256_hex(ticket)
        connection_id = uuid.uuid4()
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=expires_in)

        with _db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT public.kappa_complete_linkedin_oauth_for_state(
                           %s,%s,%s,%s,%s,%s,%s,%s,%s
                       )""",
                    (state_hash, ticket_hash, connection_id, external_account_id,
                     account_label, sorted(granted_scopes), encrypted_access_token,
                     expires_at, TICKET_TTL_SECONDS),
                )
                completed = bool(cur.fetchone()[0])
            conn.commit()
        if not completed:
            return _error("Não foi possível concluir a conexão LinkedIn.", 409)

        return _app_link_redirect("connected", ticket)
    except Exception:
        return _error("Não foi possível validar e concluir a autorização LinkedIn. Nenhum token foi retornado ao aplicativo.", 502)


@linkedin_oauth_bp.post("/api/v1/linkedin/oauth/complete")
def linkedin_oauth_complete():
    raw_token, tenant_id = _bearer_and_tenant()
    if not raw_token:
        return _error("Autenticação Bearer e tenant ativo são obrigatórios.", 401)
    data = request.get_json(silent=True)
    ticket = data.get("completion_ticket") if isinstance(data, dict) else None
    if not isinstance(ticket, str) or not TICKET_PATTERN.fullmatch(ticket):
        return _error("Ticket de conclusão inválido.", 400)
    try:
        with _db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT external_connection_id
                         FROM public.kappa_consume_linkedin_oauth_ticket_for_session(%s,%s,%s)""",
                    (_session_hash(raw_token), tenant_id, _sha256_hex(ticket)),
                )
                row = cur.fetchone()
            conn.commit()
        if not row:
            return _error("Ticket expirado, consumido ou não pertence a esta sessão.", 403)
        response = jsonify({
            "status": "conectado",
            "provedor": "linkedin",
            "external_connection_id": str(row[0]),
        })
        response.headers["Cache-Control"] = "no-store"
        return response
    except Exception:
        return _error("Não foi possível confirmar a conexão LinkedIn.", 403)


@linkedin_oauth_bp.get("/api/v1/linkedin/oauth/status")
def linkedin_oauth_status():
    raw_token, tenant_id = _bearer_and_tenant()
    if not raw_token:
        return _error("Autenticação Bearer e tenant ativo são obrigatórios.", 401)
    try:
        with _db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT external_connection_id,external_account_id,account_label,
                              granted_scopes,connection_status,token_expires_at,
                              revoked_at,updated_at
                         FROM public.kappa_read_linkedin_connection_status_for_session(%s,%s)""",
                    (_session_hash(raw_token), tenant_id),
                )
                rows = cur.fetchall()
        response = jsonify({
            "status": "ok",
            "connections": [{
                "external_connection_id": str(row[0]),
                "account_label": row[2],
                "granted_scopes": list(row[3] or []),
                "connection_status": row[4],
                "token_expires_at": row[5].isoformat() if row[5] else None,
                "revoked_at": row[6].isoformat() if row[6] else None,
                "updated_at": row[7].isoformat() if row[7] else None,
            } for row in rows],
        })
        response.headers["Cache-Control"] = "no-store"
        return response
    except Exception:
        return _error("Não foi possível consultar a conexão LinkedIn.", 403)


@linkedin_oauth_bp.post("/api/v1/linkedin/oauth/revoke")
def linkedin_oauth_revoke():
    raw_token, tenant_id = _bearer_and_tenant()
    if not raw_token:
        return _error("Autenticação Bearer e tenant ativo são obrigatórios.", 401)
    data = request.get_json(silent=True)
    try:
        connection_id = uuid.UUID(str(data.get("external_connection_id", ""))) if isinstance(data, dict) else None
    except (ValueError, TypeError, AttributeError):
        connection_id = None
    if connection_id is None:
        return _error("Identificador da conexão inválido.", 400)
    try:
        with _db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT public.kappa_revoke_linkedin_connection_for_session(%s,%s,%s)",
                    (_session_hash(raw_token), tenant_id, connection_id),
                )
                revoked = bool(cur.fetchone()[0])
            conn.commit()
        response = jsonify({"status": "ok", "revoked": revoked})
        response.headers["Cache-Control"] = "no-store"
        return response
    except Exception:
        return _error("Não foi possível revogar a conexão LinkedIn.", 403)
