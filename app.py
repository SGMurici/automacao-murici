import os
import json
import secrets
import hashlib
import ipaddress
import urllib.parse
import urllib.request
import urllib.error
import uuid
import hmac

from concurrent.futures import ThreadPoolExecutor, as_completed

from datetime import datetime, timezone, timedelta

from flask import Flask, jsonify, redirect, request, session
import psycopg
from cryptography.fernet import Fernet

import identity_core
import linkedin_publication_gate
import identity_auth_core
import authorization_core
import identity_lookup
import otp_core
import email_delivery
import otp_email_outbox
import account_deletion_core
import global_admin_core
from gmail_workflow import build_triage_item, merge_triage_summaries, summarize_triage_items
from linkedin_oauth import CUSTOMER_REDIRECT_URI, linkedin_oauth_bp
from linkedin_publications_api import create_linkedin_publications_blueprint
from admob_ssv_api import create_admob_ssv_blueprint
from kappa_ai_api import create_kappa_ai_blueprint
from kappa_sync_api import create_kappa_sync_api_blueprint
from linkedin_immediate_publish_api import create_linkedin_immediate_publish_blueprint
from gmail_recruitment_api import create_gmail_recruitment_blueprint
from kappa_visual_kit_api import create_visual_kit_blueprint
from kappa_telemetry_api import create_cost_telemetry_blueprint


DEPLOYMENT_PROFILE = os.environ.get("KAPPA_DEPLOYMENT_PROFILE", "full").strip().lower()
if DEPLOYMENT_PROFILE not in {"full", "linkedin_publisher"}:
    raise RuntimeError("KAPPA_DEPLOYMENT_PROFILE must be 'full' or 'linkedin_publisher'")

if DEPLOYMENT_PROFILE == "full":
    from gmail_oauth import gmail_oauth_bp


app = Flask(__name__)

if DEPLOYMENT_PROFILE == "full":
    app.register_blueprint(gmail_oauth_bp)
app.register_blueprint(linkedin_oauth_bp)


PUBLISHER_DISABLED_ROUTE_PREFIXES = (
    "/google",
    "/google-drive",
    "/internal/gmail",
    "/linkedin/login",
    "/linkedin/callback",
    "/linkedin/publish",
    "/scheduler",
    "/analytics",
    "/db-test",
    "/crypto-test",
    "/storage-test",
    "/api/v1/sync",
)


@app.before_request
def disable_non_publisher_routes():
    if DEPLOYMENT_PROFILE != "linkedin_publisher":
        return None
    path = request.path.rstrip("/") or "/"
    if any(
        path == prefix or path.startswith(prefix + "/")
        for prefix in PUBLISHER_DISABLED_ROUTE_PREFIXES
    ):
        return jsonify({
            "status": "not_found",
            "mensagem": "Rota indisponível neste perfil de implantação.",
        }), 404
    return None

app.secret_key = os.environ.get("FLASK_SECRET_KEY")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(
        os.environ.get("FLASK_ENV", "").lower() == "production"
        or os.environ.get("RENDER", "").lower() == "true"
    ),
    MAX_CONTENT_LENGTH=1 * 1024 * 1024,
)


@app.after_request
def add_security_headers(response):
    """Apply defensive HTTP headers consistently to every response."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'")
    return response


DATABASE_URL = os.environ.get("DATABASE_URL")

LINKEDIN_CLIENT_ID = os.environ.get("LINKEDIN_CLIENT_ID")
LINKEDIN_CLIENT_SECRET = os.environ.get("LINKEDIN_CLIENT_SECRET")

GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID")
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET")

TOKEN_ENCRYPTION_KEY = os.environ.get("TOKEN_ENCRYPTION_KEY")
IDENTITY_ENCRYPTION_KEY = os.environ.get("IDENTITY_ENCRYPTION_KEY")

PUBLISH_SECRET = os.environ.get("PUBLISH_SECRET")
GMAIL_MONITOR_SECRET = os.environ.get("GMAIL_MONITOR_SECRET")
GMAIL_MONITORED_ACCOUNTS = ("SG", "Drive1")
GOOGLE_GMAIL_READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
GOOGLE_DRIVE_READONLY_SCOPE = "https://www.googleapis.com/auth/drive.readonly"
GOOGLE_GMAIL_API_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"
GMAIL_MONITOR_LOCK_KEY = 83746293

AUTH_ROUTES_ENABLED = os.environ.get("AUTH_ROUTES_ENABLED", "false").strip().lower() in {"1", "true", "yes", "on"}

LINKEDIN_ACCOUNT_NAME = "LinkedIn Principal"


LINKEDIN_REDIRECT_URI = (
    "https://automacao-murici.onrender.com/linkedin/callback"
)

GOOGLE_REDIRECT_URI = (
    "https://automacao-murici.onrender.com/google/callback"
)


LINKEDIN_AUTH_URL = "https://www.linkedin.com/oauth/v2/authorization"
LINKEDIN_TOKEN_URL = "https://www.linkedin.com/oauth/v2/accessToken"
LINKEDIN_USERINFO_URL = "https://api.linkedin.com/v2/userinfo"

LINKEDIN_PUBLISH_URL = "https://api.linkedin.com/rest/posts"
LINKEDIN_API_VERSION = os.environ.get("LINKEDIN_API_VERSION", "202608")

LINKEDIN_ANALYTICS_URL = (
    "https://api.linkedin.com/rest/memberCreatorPostAnalytics"
)

LINKEDIN_ANALYTICS_VERSION = os.environ.get(
    "LINKEDIN_ANALYTICS_VERSION",
    "202608",
)

# Coleta automatica desativada por padrao; as metricas serao analisadas a partir de relatorios enviados manualmente.
LINKEDIN_ANALYTICS_AUTOMATIC_ENABLED = (
    os.environ.get("LINKEDIN_ANALYTICS_AUTOMATIC_ENABLED", "false").strip().lower()
    in {"1", "true", "yes", "on"}
)

LINKEDIN_OAUTH_SCOPE = os.environ.get(
    "LINKEDIN_OAUTH_SCOPE",
    "openid profile email w_member_social",
)

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"

GOOGLE_DRIVE_FILES_URL = "https://www.googleapis.com/drive/v3/files"
GOOGLE_DRIVE_ART_FOLDER_ID = os.environ.get("GOOGLE_DRIVE_ART_FOLDER_ID", "").strip()



SCHEDULER_LOCK_KEY = 83746291


class LinkedInAnalyticsError(RuntimeError):
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self.payload = payload
        super().__init__(
            f"LinkedIn analytics retornou HTTP {status_code}."
        )


def get_db_connection():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL nao configurado.")

    return psycopg.connect(DATABASE_URL, connect_timeout=10)


if DEPLOYMENT_PROFILE == "full":
    app.register_blueprint(
        create_kappa_sync_api_blueprint(
            get_db_connection,
            identity_core.validate_session,
            authorization_core.active_tenant_role,
        )
    )


def require_session_secret():
    """Evita iniciar fluxos OAuth com sessoes Flask sem chave segura."""
    if not app.secret_key:
        app.logger.error("FLASK_SECRET_KEY nao configurado")
        return jsonify({
            "status": "erro",
            "mensagem": "Configuracao de sessao indisponivel no servidor.",
        }), 500
    return None


def consume_oauth_state(state_key, received_state):
    """
    Valida e remove o state do snapshot de sessao atual.

    A sessao Flask padrao e assinada no cliente; isto nao oferece
    protecao anti-replay global contra a reutilizacao de um cookie antigo.
    Para essa garantia, sera necessario armazenamento server-side com TTL.
    """
    expected_state = session.pop(state_key, None)

    if not isinstance(received_state, str) or not received_state:
        return False
    if not isinstance(expected_state, str) or not expected_state:
        return False

    try:
        received_bytes = received_state.encode("ascii")
        expected_bytes = expected_state.encode("ascii")
    except UnicodeEncodeError:
        return False

    return secrets.compare_digest(received_bytes, expected_bytes)


def get_oauth_browser_id():
    """Vincula o fluxo OAuth ao navegador que o iniciou."""
    browser_id = session.get("oauth_browser_id")
    if not isinstance(browser_id, str) or len(browser_id) < 32:
        browser_id = secrets.token_urlsafe(32)
        session["oauth_browser_id"] = browser_id
    return browser_id


def create_server_oauth_state(provider, state, browser_id, account_name=None):
    """Persiste somente o hash do state; o valor bruto segue apenas ao provedor."""
    if provider not in {"google", "linkedin"}:
        raise ValueError("Provedor OAuth inválido.")
    if not isinstance(state, str) or not state or not isinstance(browser_id, str) or not browser_id:
        raise ValueError("Contexto OAuth inválido.")
    state_hash = hashlib.sha256(state.encode("utf-8")).hexdigest()
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM oauth_states WHERE expires_at <= NOW();")
            cur.execute(
                """INSERT INTO oauth_states
                   (state_hash, provider, browser_session_id, account_name, created_at, expires_at)
                   VALUES (%s, %s, %s, %s, NOW(), NOW() + INTERVAL '10 minutes')""",
                (state_hash, provider, browser_id, account_name),
            )
        conn.commit()
    return state


def consume_server_oauth_state(provider, received_state, browser_id):
    """Consome state em uma única operação SQL, com TTL, provedor e navegador vinculados."""
    if provider not in {"google", "linkedin"}:
        return None
    if not isinstance(received_state, str) or not received_state:
        return None
    if not isinstance(browser_id, str) or not browser_id:
        return None
    state_hash = hashlib.sha256(received_state.encode("utf-8")).hexdigest()
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """DELETE FROM oauth_states
                   WHERE state_hash = %s
                     AND provider = %s
                     AND browser_session_id = %s
                     AND expires_at > NOW()
                   RETURNING account_name""",
                (state_hash, provider, browser_id),
            )
            row = cur.fetchone()
        conn.commit()
    if not row:
        return None
    return {"provider": provider, "account_name": row[0]}


def safe_error_response(message="Falha interna. Consulte os logs do servidor.", status=500):
    """Resposta externa sem expor SQL, tokens ou detalhes internos."""
    return jsonify({"status": "erro", "mensagem": message}), status


if DEPLOYMENT_PROFILE == "full":
    app.register_blueprint(create_kappa_ai_blueprint(get_db_connection))


def get_fernet():
    if not TOKEN_ENCRYPTION_KEY:
        raise RuntimeError("TOKEN_ENCRYPTION_KEY nao configurado.")

    return Fernet(TOKEN_ENCRYPTION_KEY.encode())


def encrypt_value(value):
    if value is None:
        return None

    fernet = get_fernet()
    return fernet.encrypt(value.encode()).decode()


def get_identity_fernet():
    key = os.environ.get("IDENTITY_ENCRYPTION_KEY") or IDENTITY_ENCRYPTION_KEY
    if not key:
        raise RuntimeError("IDENTITY_ENCRYPTION_KEY nao configurado.")
    return Fernet(key.encode("ascii"))


def encrypt_identity_value(value):
    if value is None:
        return None
    return get_identity_fernet().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_value(value):
    if value is None:
        return None

    fernet = get_fernet()
    return fernet.decrypt(value.encode()).decode()


def require_analytics_schema():
    """Fail closed when the analytics migration has not been applied.

    This function is read-only. Schema changes are managed exclusively by
    versioned migrations outside HTTP request and scheduler execution paths.
    """
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """SELECT id, editorial_post_id, linkedin_post_id, measured_at,
                          impressions, members_reached, reactions, comments,
                          reposts, post_saves, post_sends, link_clicks,
                          premium_cta_clicks, followers_gained_from_content,
                          profile_views_from_content, engagement_total, source,
                          created_at
                   FROM linkedin_post_metrics
                   LIMIT 0"""
            )
            cur.execute(
                """SELECT id, started_at, finished_at, status, posts_found,
                          posts_updated, metrics_saved, error_message, created_at
                   FROM linkedin_metrics_collection_runs
                   LIMIT 0"""
            )
            cur.execute(
                """SELECT EXISTS (
                       SELECT 1 FROM pg_indexes
                       WHERE schemaname = current_schema()
                         AND tablename = 'linkedin_post_metrics'
                         AND indexname = 'linkedin_post_metrics_unique_snapshot'
                   )"""
            )
            if not cur.fetchone()[0]:
                raise RuntimeError(
                    "Migration 0015 operational scheduler/analytics schema is required."
                )


def require_scheduler_schema():
    """Validate scheduler schema and its non-retryable reservation index without DDL."""
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """SELECT id, post_number, title, content, scheduled_for, status,
                          attempts, locked_at, reconciliation_required_at,
                          published_at, linkedin_post_id, editorial_post_id,
                          error_message, created_at, updated_at
                   FROM linkedin_publish_queue
                   LIMIT 0"""
            )
            cur.execute(
                """SELECT EXISTS (
                       SELECT 1 FROM pg_indexes
                       WHERE schemaname = current_schema()
                         AND tablename = 'linkedin_publish_queue'
                         AND indexname = 'uq_linkedin_publish_queue_legacy_reserved_post_number'
                   )"""
            )
            if not cur.fetchone()[0]:
                raise RuntimeError(
                    "Migration 0015 operational scheduler/analytics schema is required."
                )


def linkedin_token_from_database():
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT access_token
                FROM linkedin_accounts
                WHERE account_name = %s
                LIMIT 1
                """,
                (LINKEDIN_ACCOUNT_NAME,),
            )

            row = cur.fetchone()

            if not row:
                return None

            encrypted_token = row[0]

            if not encrypted_token:
                return None

            return decrypt_value(encrypted_token)


def linkedin_member_id_from_database():
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT linkedin_member_id
                FROM linkedin_accounts
                WHERE account_name = %s
                LIMIT 1
                """,
                (LINKEDIN_ACCOUNT_NAME,),
            )

            row = cur.fetchone()

            if not row:
                return None

            return row[0]


def normalize_google_account_name(account_name):
    """Restringe as operacoes do projeto exclusivamente a conta Google Drive5."""
    if account_name is None or not str(account_name).strip():
        return "Drive5"
    normalized = str(account_name).strip()
    if normalized != "Drive5":
        raise ValueError(
            "Esta automacao esta configurada para usar exclusivamente "
            "a conta Drive5."
        )
    return "Drive5"


def normalize_google_oauth_account_name(account_name):
    """Allow only the two approved Gmail accounts plus the internal Drive5 account."""
    if account_name is None or not str(account_name).strip():
        return "Drive5"
    normalized = str(account_name).strip()
    allowed = {"SG", "Drive1", "Drive5"}
    if normalized not in allowed:
        raise ValueError("Conta Google não autorizada para este fluxo.")
    return normalized


def normalize_gmail_account_name(account_name):
    """Restrict Gmail access to the explicitly approved SG and Drive1 mailboxes."""
    normalized = str(account_name or "").strip().casefold()
    allowed = {name.casefold(): name for name in GMAIL_MONITORED_ACCOUNTS}
    if normalized not in allowed:
        raise ValueError("Conta Gmail fora da lista autorizada.")
    return allowed[normalized]


def google_tokens_from_database(account_name="Drive5"):
    """Recupera tokens criptografados da conta Google informada."""
    account_name = normalize_google_account_name(account_name)
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT access_token, refresh_token, token_expires_at
                FROM google_accounts
                WHERE account_name = %s
                LIMIT 1
                """,
                (account_name,),
            )
            row = cur.fetchone()
    if not row:
        return None, None, None
    access_token = decrypt_value(row[0]) if row[0] else None
    refresh_token = decrypt_value(row[1]) if row[1] else None
    return access_token, refresh_token, row[2]


def google_authorized_accounts():
    """Lista somente metadados das contas Google autorizadas."""
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT account_name, provider, token_expires_at, updated_at
                FROM google_accounts
                ORDER BY account_name;
                """
            )
            rows = cur.fetchall()
    return [
        {
            "account_name": row[0],
            "provider": row[1],
            "token_expires_at": row[2].isoformat() if row[2] else None,
            "updated_at": row[3].isoformat() if row[3] else None,
        }
        for row in rows
    ]


def refresh_google_access_token(account_name="Drive5"):
    """Renova o access token da conta Google informada."""
    account_name = normalize_google_account_name(account_name)
    _, refresh_token, _ = google_tokens_from_database(account_name)
    if not refresh_token:
        raise RuntimeError(f"Refresh token do Google {account_name} nao encontrado no banco.")
    token_payload = urllib.parse.urlencode(
        {
            "client_id": GOOGLE_CLIENT_ID,
            "client_secret": GOOGLE_CLIENT_SECRET,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        }
    ).encode("utf-8")
    token_request = urllib.request.Request(
        GOOGLE_TOKEN_URL,
        data=token_payload,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(token_request, timeout=30) as response:
            token_data = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8")
        try:
            detail = json.loads(body)
        except json.JSONDecodeError:
            detail = body
        raise RuntimeError(
            "Falha ao renovar o token do Google: "
            f"HTTP {error.code}: {json.dumps(detail)}"
        )
    new_access_token = token_data.get("access_token")
    expires_in = token_data.get("expires_in")
    if not new_access_token:
        raise RuntimeError("Google nao retornou um novo access token.")
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE google_accounts
                SET access_token = %s,
                    token_expires_at = NOW() + (%s * INTERVAL '1 second'),
                    updated_at = NOW()
                WHERE account_name = %s;
                """,
                (encrypt_value(new_access_token), expires_in or 0, account_name),
            )
        conn.commit()
    return new_access_token


def google_drive_access_token(account_name="Drive5"):
    """Retorna um access token valido e renova quando necessario."""
    account_name = normalize_google_account_name(account_name)
    access_token, refresh_token, token_expires_at = google_tokens_from_database(account_name)
    if not access_token:
        raise RuntimeError(f"Token de acesso do Google {account_name} nao encontrado no banco.")
    if not refresh_token:
        raise RuntimeError(f"Refresh token do Google {account_name} nao encontrado no banco.")
    should_refresh = token_expires_at is None
    if token_expires_at is not None:
        now = datetime.now(timezone.utc)
        expires_at = token_expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        should_refresh = expires_at <= now + timedelta(minutes=5)
    return refresh_google_access_token(account_name) if should_refresh else access_token


def google_drive_api_request(method, url, data=None, account_name="Drive5"):
    """Faz uma chamada autenticada à Google Drive API v3."""
    account_name = normalize_google_account_name(account_name)
    access_token = google_drive_access_token(account_name)
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Content-Type": "application/json",
    }
    status_code, response_data, response_headers = http_json_request(
        url, method=method, headers=headers, data=data
    )
    if status_code not in (200, 201):
        raise RuntimeError(
            "Google Drive recusou a requisicao. "
            f"HTTP {status_code}: {json.dumps(response_data)}"
        )
    return response_data, response_headers


def google_drive_readonly_check(account_name="Drive5"):
    """Valida acesso real à Google Drive API sem criar, alterar ou excluir arquivos."""
    account_name = normalize_google_account_name(account_name)
    query = urllib.parse.urlencode(
        {
            "pageSize": "1",
            "fields": "files(id)",
        }
    )
    response_data, _ = google_drive_api_request(
        "GET", f"{GOOGLE_DRIVE_FILES_URL}?{query}", account_name=account_name
    )
    files = response_data.get("files", [])
    return {
        "status": "ok",
        "mensagem": "Acesso somente leitura à Google Drive API confirmado para a conta autorizada.",
        "conta": account_name,
        "arquivos_acessiveis": len(files),
        "teste": "somente_leitura",
    }

def google_drive_list_art_folder(account_name="Drive5"):
    """Lista metadados dos arquivos da pasta configurada, sem baixar ou alterar arquivos."""
    account_name = normalize_google_account_name(account_name)
    folder_id = GOOGLE_DRIVE_ART_FOLDER_ID
    if not folder_id:
        raise RuntimeError("GOOGLE_DRIVE_ART_FOLDER_ID nao configurado.")

    files = []
    page_token = None
    # Limite de seguranca: no maximo 10 paginas de 100 arquivos.
    for _ in range(10):
        params = {
            "q": f"'{folder_id}' in parents and trashed = false",
            "pageSize": "100",
            "orderBy": "name",
            "supportsAllDrives": "true",
            "includeItemsFromAllDrives": "true",
            "fields": "nextPageToken,files(id,name,mimeType,size,modifiedTime,webViewLink,parents)",
        }
        if page_token:
            params["pageToken"] = page_token
        query = urllib.parse.urlencode(params)
        response_data, _ = google_drive_api_request(
            "GET", f"{GOOGLE_DRIVE_FILES_URL}?{query}", account_name=account_name
        )
        page_files = response_data.get("files", [])
        if isinstance(page_files, list):
            for item in page_files:
                if not isinstance(item, dict):
                    continue
                files.append({
                    "id": item.get("id"),
                    "name": item.get("name"),
                    "mimeType": item.get("mimeType"),
                    "size": item.get("size"),
                    "modifiedTime": item.get("modifiedTime"),
                    "webViewLink": item.get("webViewLink"),
                    "parents": item.get("parents", []),
                })
        page_token = response_data.get("nextPageToken")
        if not page_token:
            break

    return {
        "status": "ok",
        "mensagem": "Metadados listados em modo somente leitura; nenhum arquivo foi baixado ou alterado.",
        "conta": account_name,
        "pasta_id": folder_id,
        "quantidade": len(files),
        "limite_paginas": 10,
        "arquivos": files,
    }


def google_drive_health_check():
    """Verifica exclusivamente Drive5, sem modificar o Google Drive."""
    resultado = {"conta": "Drive5", "status": "erro"}
    try:
        teste = google_drive_readonly_check("Drive5")
        resultado.update({
            "status": "ok",
            "arquivos_acessiveis": teste.get("arquivos_acessiveis", 0),
            "teste": "somente_leitura",
        })
    except Exception:
        app.logger.exception(
            "Falha na verificacao somente leitura do Google Drive para conta=Drive5"
        )
        resultado["mensagem"] = "Falha na verificacao; consulte os logs do servidor."
    return {
        "status": resultado["status"],
        "total_contas": 1,
        "contas_ok": 1 if resultado["status"] == "ok" else 0,
        "contas_com_erro": 0 if resultado["status"] == "ok" else 1,
        "contas": [resultado],
    }


def google_drive_route_account(preferred_account=None):
    """Valida exclusivamente Drive5; nunca tenta usar contas alternativas."""
    if preferred_account:
        normalize_google_account_name(preferred_account)
    google_drive_readonly_check("Drive5")
    return {
        "status": "ok",
        "conta_selecionada": "Drive5",
        "preferida": "Drive5",
        "mensagem": "Drive5 validada em modo somente leitura; nenhuma conta alternativa sera usada.",
    }


def google_drive_test(account_name="Drive5"):
    """Cria uma pasta de teste na conta Google Drive autorizada."""
    account_name = normalize_google_account_name(account_name)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    folder_name = f"Automacao Murici - Teste {account_name} - {timestamp}"
    payload = {
        "name": folder_name,
        "mimeType": "application/vnd.google-apps.folder",
    }
    response_data, _ = google_drive_api_request(
        "POST", GOOGLE_DRIVE_FILES_URL, data=payload, account_name=account_name
    )
    folder_id = response_data.get("id")
    if not folder_id:
        raise RuntimeError("Google Drive criou a resposta, mas nao retornou o ID da pasta.")
    return {
        "status": "ok",
        "mensagem": "Acesso real a Google Drive API confirmado. Uma pasta de teste foi criada na conta autorizada.",
        "conta": account_name,
        "pasta_teste": folder_name,
        "folder_id": folder_id,
    }

def http_json_request(
    url,
    method="GET",
    headers=None,
    data=None,
):
    if headers is None:
        headers = {}

    request_data = None

    if data is not None:
        request_data = json.dumps(data).encode("utf-8")

    req = urllib.request.Request(
        url,
        data=request_data,
        headers=headers,
        method=method,
    )

    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            body = response.read().decode("utf-8")

            if not body:
                return response.status, {}, response.headers

            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                payload = {"raw": body}

            return response.status, payload, response.headers

    except urllib.error.HTTPError as error:
        error_body = error.read().decode("utf-8")

        try:
            payload = json.loads(error_body)
        except json.JSONDecodeError:
            payload = {"raw": error_body}

        return error.code, payload, error.headers

    except urllib.error.URLError as error:
        raise RuntimeError(
            f"Erro de comunicacao externa: {error.reason}"
        )


def publish_linkedin_text(commentary):
    """
    Publica um post de texto no perfil pessoal autorizado.
    """
    linkedin_publication_gate.log_legacy_publication_path_blocked("legacy_direct_publish")
    raise RuntimeError("linkedin_legacy_publication_path_retired")

    access_token = linkedin_token_from_database()
    member_id = linkedin_member_id_from_database()

    if not access_token:
        raise RuntimeError(
            "Token do LinkedIn nao encontrado no banco."
        )

    if not member_id:
        raise RuntimeError(
            "LinkedIn Member ID nao encontrado no banco."
        )

    author_urn = f"urn:li:person:{member_id}"

    payload = {
        "author": author_urn,
        "commentary": commentary,
        "visibility": "PUBLIC",
        "distribution": {
            "feedDistribution": "MAIN_FEED",
            "targetEntities": [],
            "thirdPartyDistributionChannels": [],
        },
        "lifecycleState": "PUBLISHED",
        "isReshareDisabledByAuthor": False,
    }

    headers = {
        "Authorization": f"Bearer {access_token}",
        "Linkedin-Version": LINKEDIN_API_VERSION,
        "X-Restli-Protocol-Version": "2.0.0",
        "Content-Type": "application/json",
    }

    status_code, response_data, response_headers = http_json_request(
        LINKEDIN_PUBLISH_URL,
        method="POST",
        headers=headers,
        data=payload,
    )

    if status_code not in (200, 201):
        raise RuntimeError(
            f"LinkedIn recusou a publicacao. "
            f"HTTP {status_code}: {json.dumps(response_data)}"
        )

    post_id = response_headers.get("x-restli-id")

    if not post_id and isinstance(response_data, dict):
        post_id = response_data.get("id")

    if not post_id:
        raise RuntimeError(
            "LinkedIn publicou, mas nao retornou o ID da publicacao."
        )

    return post_id


def analytics_metric_type(element):
    metric_type = element.get("metricType")

    if isinstance(metric_type, str):
        return metric_type

    if isinstance(metric_type, dict):
        for value in metric_type.values():
            if isinstance(value, str):
                return value

    return None


def analytics_count(element):
    value = element.get("count")

    if value is None:
        value = element.get("value")

    if isinstance(value, bool):
        return None

    if isinstance(value, int):
        return value if value >= 0 else None

    if isinstance(value, float):
        return int(value) if value >= 0 else None

    if isinstance(value, str):
        try:
            parsed = int(value)
            return parsed if parsed >= 0 else None
        except ValueError:
            return None

    return None


def linkedin_post_analytics(post_id):
    """
    Consulta as metricas oficiais de uma publicacao especifica.

    A API do LinkedIn exige o tipo de URN correto no finder `entity`:
    `ugc` para urn:li:ugcPost e `share` para urn:li:share.
    """

    if not isinstance(post_id, str):
        raise ValueError("linkedin_post_id deve ser uma URN do LinkedIn.")
    if post_id.startswith("urn:li:ugcPost:"):
        entity_type = "ugc"
    elif post_id.startswith("urn:li:share:"):
        entity_type = "share"
    else:
        raise ValueError(
            "Tipo de linkedin_post_id nao reconhecido; esperado urn:li:ugcPost ou urn:li:share."
        )

    access_token = linkedin_token_from_database()

    if not access_token:
        raise RuntimeError(
            "Token do LinkedIn nao encontrado no banco."
        )

    metric_types = [
        "IMPRESSION",
        "MEMBERS_REACHED",
        "RESHARE",
        "REACTION",
        "COMMENT",
        "POST_SAVE",
        "POST_SEND",
        "LINK_CLICKS",
        "PREMIUM_CTA_CLICKS",
        "FOLLOWER_GAINED_FROM_CONTENT",
        "PROFILE_VIEW_FROM_CONTENT",
    ]

    encoded_urn = urllib.parse.quote(post_id, safe="")
    entity_filter = f"({entity_type}:{encoded_urn})"

    headers = {
        "Authorization": f"Bearer {access_token}",
        "Linkedin-Version": LINKEDIN_ANALYTICS_VERSION,
        "X-Restli-Protocol-Version": "2.0.0",
        "Content-Type": "application/json",
    }

    metrics = {}
    raw_elements = []

    for metric_type in metric_types:
        url = (
            f"{LINKEDIN_ANALYTICS_URL}"
            f"?q=entity"
            f"&entity={entity_filter}"
            f"&queryType={urllib.parse.quote(metric_type, safe='')}"
            f"&aggregation=TOTAL"
        )

        status_code, response_data, _ = http_json_request(
            url,
            method="GET",
            headers=headers,
        )

        if status_code != 200:
            raise LinkedInAnalyticsError(
                status_code,
                response_data,
            )

        elements = response_data.get("elements", [])

        if not isinstance(elements, list):
            elements = []

        for element in elements:
            if not isinstance(element, dict):
                continue

            detected_metric = analytics_metric_type(element)
            count = analytics_count(element)

            if detected_metric and count is not None:
                metrics[detected_metric] = count

            raw_elements.append(element)

    return metrics, {"elements": raw_elements}


def calculate_engagement_total(metrics):
    engagement_fields = [
        "REACTION",
        "COMMENT",
        "RESHARE",
        "POST_SAVE",
        "POST_SEND",
        "LINK_CLICKS",
        "PREMIUM_CTA_CLICKS",
    ]

    return sum(
        int(metrics.get(field, 0) or 0)
        for field in engagement_fields
    )


def require_publish_secret():
    if not PUBLISH_SECRET:
        return (
            jsonify(
                {
                    "status": "erro",
                    "mensagem": "PUBLISH_SECRET nao configurado.",
                }
            ),
            500,
        )

    provided_secret = request.headers.get("X-Publish-Secret")

    if not provided_secret:
        return (
            jsonify(
                {
                    "status": "erro",
                    "mensagem": "Chave de publicacao nao informada.",
                }
            ),
            401,
        )

    try:
        provided_secret_bytes = provided_secret.encode("ascii")
        expected_secret_bytes = PUBLISH_SECRET.encode("ascii")
    except UnicodeEncodeError:
        return (
            jsonify(
                {
                    "status": "erro",
                    "mensagem": "Chave de publicacao invalida.",
                }
            ),
            403,
        )

    if not secrets.compare_digest(provided_secret_bytes, expected_secret_bytes):
        return (
            jsonify(
                {
                    "status": "erro",
                    "mensagem": "Chave de publicacao invalida.",
                }
            ),
            403,
        )

    return None


def parse_scheduled_for(value):
    """
    Converte uma data ISO 8601 em datetime com timezone.

    A fila exige timezone explicito para evitar erro entre
    horario do Brasil e UTC.
    """

    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            "scheduled_for e obrigatorio e deve ser uma data ISO 8601."
        )

    normalized = value.strip()

    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"

    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        raise ValueError(
            "scheduled_for invalido. Use ISO 8601, por exemplo "
            "2026-10-10T14:30:00-03:00."
        )

    if parsed.tzinfo is None:
        raise ValueError(
            "scheduled_for precisa informar o timezone."
        )

    return parsed.astimezone(timezone.utc)


app.register_blueprint(create_linkedin_publications_blueprint(get_db_connection, parse_scheduled_for, safe_error_response))

if DEPLOYMENT_PROFILE == "full":
    app.register_blueprint(create_linkedin_immediate_publish_blueprint(get_db_connection, safe_error_response))
    app.register_blueprint(create_gmail_recruitment_blueprint(get_db_connection))
    app.register_blueprint(create_visual_kit_blueprint(get_db_connection))
    app.register_blueprint(create_cost_telemetry_blueprint(get_db_connection))

if DEPLOYMENT_PROFILE == "full":
    app.register_blueprint(create_admob_ssv_blueprint(get_db_connection, safe_error_response))


def scheduler_recover_expired_processing(lease_minutes=15):
    """Move abandoned processing rows to an explicit, non-retryable state.

    A worker crash can happen after the provider accepted a post but before
    the local transaction records its ID. Therefore expiry is always treated
    as uncertain and never as permission to publish again.
    """
    if isinstance(lease_minutes, bool) or not isinstance(lease_minutes, int) or lease_minutes <= 0:
        raise ValueError("lease_minutes deve ser um inteiro positivo.")

    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE linkedin_publish_queue
                SET
                    status = 'incerto',
                    reconciliation_required_at = COALESCE(
                        reconciliation_required_at, NOW()
                    ),
                    error_message = CASE
                        WHEN linkedin_post_id IS NOT NULL
                            THEN 'RECONCILIACAO NECESSARIA: existe identificador do LinkedIn; confirme o resultado externo antes de qualquer nova tentativa.'
                        ELSE 'RESULTADO INCERTO: o lease expirou durante o processamento. Verifique o LinkedIn antes de qualquer nova tentativa.'
                    END,
                    locked_at = NULL,
                    updated_at = NOW()
                WHERE tenant_id IS NULL
                  AND status = 'processando'
                  AND locked_at IS NOT NULL
                  AND locked_at <= NOW() - (%s * INTERVAL '1 minute')
                RETURNING id;
                """,
                (lease_minutes,),
            )
            recovered_ids = [row[0] for row in cur.fetchall()]
        conn.commit()

    return len(recovered_ids)


def scheduler_publish_one():
    """
    Localiza e processa no maximo uma publicacao vencida.

    Mantem uma conexao dedicada aberta durante toda a operacao para que
    o advisory lock continue ativo enquanto a chamada ao LinkedIn ocorre.
    """
    linkedin_publication_gate.log_legacy_publication_path_blocked("legacy_scheduler")
    return {
        "status": "blocked",
        "code": "linkedin_legacy_path_requires_human_approval",
        "mensagem": "Rota legada desativada: publicação exige aprovação humana vinculada à sessão e ao tenant.",
    }

    require_scheduler_schema()

    lock_conn = get_db_connection()
    lock_acquired = False

    try:
        with lock_conn.cursor() as cur:
            cur.execute(
                "SELECT pg_try_advisory_lock(%s);",
                (SCHEDULER_LOCK_KEY,),
            )
            lock_row = cur.fetchone()
            lock_acquired = bool(lock_row and lock_row[0])

        if not lock_acquired:
            return {
                "status": "busy",
                "mensagem": "Outra execucao do scheduler ja esta em andamento.",
            }

        recovered_count = scheduler_recover_expired_processing()

        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT
                        id,
                        post_number,
                        title,
                        content,
                        scheduled_for,
                        attempts
                    FROM linkedin_publish_queue
                    WHERE tenant_id IS NULL
                      AND status = 'agendado'
                      AND scheduled_for <= NOW()
                    ORDER BY scheduled_for ASC, id ASC
                    LIMIT 1
                    FOR UPDATE SKIP LOCKED;
                    """
                )
                row = cur.fetchone()

                if not row:
                    return {
                        "status": "idle",
                        "mensagem": "Nenhuma publicacao vencida na fila.",
                        "recuperadas_para_reconciliacao": recovered_count,
                    }

                (
                    queue_id,
                    post_number,
                    title,
                    content,
                    scheduled_for,
                    attempts,
                ) = row

                cur.execute(
                    """
                    UPDATE linkedin_publish_queue
                    SET
                        status = 'processando',
                        attempts = attempts + 1,
                        locked_at = NOW(),
                        updated_at = NOW(),
                        error_message = NULL
                    WHERE id = %s;
                    """,
                    (queue_id,),
                )
            conn.commit()

        try:
            post_id = publish_linkedin_text(content)

            with get_db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO editorial_posts (
                            post_number,
                            title,
                            content,
                            status,
                            published_at,
                            linkedin_post_id,
                            updated_at
                        )
                        VALUES (%s, %s, %s, %s, NOW(), %s, NOW())
                        RETURNING id;
                        """,
                        (post_number, title, content, "publicado", post_id),
                    )
                    editorial_post_id = cur.fetchone()[0]

                    cur.execute(
                        """
                        UPDATE linkedin_publish_queue
                        SET
                            status = 'publicado',
                            published_at = NOW(),
                            linkedin_post_id = %s,
                            editorial_post_id = %s,
                            updated_at = NOW(),
                            locked_at = NULL,
                            error_message = NULL
                        WHERE id = %s;
                        """,
                        (post_id, editorial_post_id, queue_id),
                    )
                conn.commit()

            return {
                "status": "publicado",
                "mensagem": "Publicacao da fila realizada no LinkedIn.",
                "queue_id": queue_id,
                "post_number": post_number,
                "linkedin_post_id": post_id,
                "editorial_post_id": editorial_post_id,
                "recuperadas_para_reconciliacao": recovered_count,
            }

        except Exception as error:
            app.logger.exception(
                "Falha no processamento da fila id=%s, post_number=%s; "
                "post_id_retornado=%s",
                queue_id,
                post_number,
                bool(locals().get("post_id")),
            )
            # If LinkedIn returned an ID, publication may already exist even if
            # the local DB write failed. Keep the row out of automatic retries.
            if locals().get("post_id"):
                safe_message = (
                    "O LinkedIn pode ter recebido a publicacao, mas o registro local falhou. "
                    "Confira a publicacao no LinkedIn antes de qualquer nova tentativa."
                )
                stored_error = (
                    "RECONCILIACAO MANUAL NECESSARIA: LinkedIn retornou um identificador, "
                    "mas o processamento local falhou. Consulte os logs do servidor."
                )
            else:
                safe_message = (
                    "Nao foi possivel confirmar o resultado da publicacao. "
                    "Verifique o LinkedIn antes de qualquer nova tentativa."
                )
                stored_error = (
                    "RESULTADO INCERTO: a chamada ao LinkedIn terminou sem confirmacao. "
                    "Verifique a publicacao externamente antes de qualquer nova tentativa."
                )
            try:
                with get_db_connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            """
                            UPDATE linkedin_publish_queue
                            SET
                                status = 'incerto',
                                error_message = %s,
                                linkedin_post_id = COALESCE(%s, linkedin_post_id),
                                reconciliation_required_at = NOW(),
                                updated_at = NOW(),
                                locked_at = NULL
                            WHERE id = %s;
                            """,
                            (stored_error, locals().get("post_id"), queue_id),
                        )
                    conn.commit()
            except Exception:
                app.logger.exception(
                    "Tambem falhou a gravacao do erro na fila id=%s", queue_id
                )

            return {
                "status": "incerto",
                "mensagem": safe_message,
                "queue_id": queue_id,
                "post_number": post_number,
                "reconciliacao_manual": True,
                "recuperadas_para_reconciliacao": recovered_count,
            }

    finally:
        if lock_acquired:
            try:
                with lock_conn.cursor() as cur:
                    cur.execute("SELECT pg_advisory_unlock(%s);", (SCHEDULER_LOCK_KEY,))
            except Exception:
                app.logger.exception("Falha ao liberar bloqueio do scheduler")
        lock_conn.close()


@app.get("/")
def home():
    return jsonify(
        {
            "projeto": "Automacao Murici",
            "status": "online"
        }
    )


@app.get("/health")
def health():
    return jsonify(
        {
            "status": "ok"
        }
    )


@app.get("/readiness")
def readiness():
    """Return configuration readiness for the selected deployment profile."""
    if DEPLOYMENT_PROFILE == "linkedin_publisher":
        required_settings = {
            "FLASK_SECRET_KEY": app.secret_key,
            "DATABASE_URL": DATABASE_URL,
            "LINKEDIN_CLIENT_ID": LINKEDIN_CLIENT_ID,
            "LINKEDIN_CLIENT_SECRET": LINKEDIN_CLIENT_SECRET,
            "LINKEDIN_CUSTOMER_REDIRECT_URI_CANONICAL": (
                "canonical"
                if os.environ.get(
                    "LINKEDIN_CUSTOMER_REDIRECT_URI", CUSTOMER_REDIRECT_URI
                ) == CUSTOMER_REDIRECT_URI
                else None
            ),
            "TOKEN_ENCRYPTION_KEY": TOKEN_ENCRYPTION_KEY,
            "ANDROID_APP_LINK_SHA256_CERT_FINGERPRINTS": os.environ.get(
                "ANDROID_APP_LINK_SHA256_CERT_FINGERPRINTS"
            ),
            "AUTH_ROUTES_CONFIGURATION": (
                "configured" if auth_routes_ready() else None
            ),
        }
        configured = sorted(
            name for name, value in required_settings.items()
            if isinstance(value, str) and value.strip()
        )
        missing = sorted(set(required_settings) - set(configured))
        return jsonify({
            "status": "ready" if not missing else "configuration_incomplete",
            "deployment_profile": DEPLOYMENT_PROFILE,
            "configured_count": len(configured),
            "required_count": len(required_settings),
            "missing_settings": missing,
            "features": {
                "linkedin_oauth_configured": bool(LINKEDIN_CLIENT_ID and LINKEDIN_CLIENT_SECRET),
                "tenant_linkedin_oauth_enabled": os.environ.get(
                    "LINKEDIN_OAUTH_CONNECTIONS_ENABLED", "false"
                ).strip().lower() in {"1", "true", "yes", "on"},
                "tenant_linkedin_publications_enabled": linkedin_publication_gate.linkedin_publication_enabled(),
                "scheduled_dispatch_enabled": linkedin_publication_gate.linkedin_publication_enabled(),
                "scheduled_dispatch_authorization_required": True,
                "scheduled_dispatch_platform_approval_required": False,
                "scheduled_dispatch_release_approval_required": True,
                "editorial_ai_generation_enabled": os.environ.get(
                    "OPENAI_EDITORIAL_ENABLED", "false"
                ).strip().lower() in {"1", "true", "yes", "on"},
                "google_oauth_configured": False,
                "gmail_monitor_configured": False,
                "automatic_linkedin_analytics": False,
            },
            "secrets_exposed": False,
            "database_checked": False,
        }), (200 if not missing else 503)

    auth_error = require_publish_secret()
    if auth_error:
        return auth_error

    required_settings = {
        "FLASK_SECRET_KEY": app.secret_key,
        "DATABASE_URL": DATABASE_URL,
        "LINKEDIN_CLIENT_ID": LINKEDIN_CLIENT_ID,
        "LINKEDIN_CLIENT_SECRET": LINKEDIN_CLIENT_SECRET,
        "GOOGLE_CLIENT_ID": GOOGLE_CLIENT_ID,
        "GOOGLE_CLIENT_SECRET": GOOGLE_CLIENT_SECRET,
        "TOKEN_ENCRYPTION_KEY": TOKEN_ENCRYPTION_KEY,
        "PUBLISH_SECRET": PUBLISH_SECRET,
    }
    configured = sorted(
        name for name, value in required_settings.items()
        if isinstance(value, str) and value.strip()
    )
    missing = sorted(set(required_settings) - set(configured))

    return jsonify({
        "status": "ready" if not missing else "configuration_incomplete",
        "deployment_profile": DEPLOYMENT_PROFILE,
        "configured_count": len(configured),
        "required_count": len(required_settings),
        "missing_settings": missing,
        "features": {
            "linkedin_oauth_configured": bool(LINKEDIN_CLIENT_ID and LINKEDIN_CLIENT_SECRET),
            "google_oauth_configured": bool(GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET),
            "automatic_linkedin_analytics": LINKEDIN_ANALYTICS_AUTOMATIC_ENABLED,
            "gmail_monitor_configured": bool(GMAIL_MONITOR_SECRET),
            "gmail_accounts_allowlisted": list(GMAIL_MONITORED_ACCOUNTS),
        },
        "secrets_exposed": False,
        "database_checked": False,
    }), (200 if not missing else 503)



def auth_routes_ready(require_email_delivery=True):
    """Fail closed until the feature flag, independent keys and proxy allowlist are ready."""
    if not AUTH_ROUTES_ENABLED:
        return False
    try:
        pepper_names = (
            "IDENTITY_LOOKUP_PEPPER",
            "OTP_PEPPER",
            "OTP_RATE_LIMIT_PEPPER",
        )
        peppers = [identity_auth_core.required_pepper(name, os.environ) for name in pepper_names]
        if len(set(peppers)) != len(peppers):
            return False
        identity_key_value = os.environ.get("IDENTITY_ENCRYPTION_KEY") or IDENTITY_ENCRYPTION_KEY
        identity_key = identity_key_value.encode("ascii") if identity_key_value else b""
        if not identity_key or identity_key in peppers:
            return False
        Fernet(identity_key)
        token_key_value = os.environ.get("TOKEN_ENCRYPTION_KEY") or TOKEN_ENCRYPTION_KEY
        token_key = token_key_value.encode("ascii") if token_key_value else b""
        if not token_key or identity_key == token_key or token_key in peppers:
            return False
        otp_email_outbox.validate_key_configuration()
        if not os.environ.get("TERMS_POLICY_VERSION", "").strip():
            return False
        if not os.environ.get("PRIVACY_NOTICE_VERSION", "").strip():
            return False
        # SMTP configuration belongs to the isolated worker, not the HTTP API.
        # The API only needs the independent outbox encryption key validated above.
        hops = int(os.environ.get("TRUSTED_PROXY_HOPS", ""))
        networks = identity_auth_core.trusted_proxy_networks(os.environ)
        return 1 <= hops <= 5 and bool(networks)
    except (KeyError, TypeError, ValueError, RuntimeError, email_delivery.EmailDeliveryError):
        return False


def trusted_auth_client_ip():
    """Resolve the client IP from the fixed XFF depth supplied by a trusted ingress peer.

    TRUSTED_PROXY_CIDRS authenticates the immediate socket peer seen by Gunicorn.
    Render may place public edge/load-balancer addresses in X-Forwarded-For before
    the final loopback hop; those upstream addresses are not the Gunicorn peer and
    must not be compared with the socket-peer CIDR allowlist. The configured hop
    count selects the client address from the right-hand end of the header.
    """
    try:
        hops = int(os.environ.get("TRUSTED_PROXY_HOPS", ""))
        if not 1 <= hops <= 5:
            return None
        networks = identity_auth_core.trusted_proxy_networks(os.environ)
        peer = ipaddress.ip_address(request.remote_addr or "")
        if not any(peer.version == network.version and peer in network for network in networks):
            return None

        forwarded = request.headers.get("X-Forwarded-For", "")
        values = [item.strip() for item in forwarded.split(",") if item.strip()]
        if len(values) < hops:
            return None

        # The immediate Gunicorn peer is the trust boundary. Render's ingress
        # constructs/appends the forwarded chain; validating its public edge
        # addresses against the socket-peer CIDRs incorrectly rejects valid
        # requests. Keep a fixed, bounded hop depth to prevent fallback to an
        # attacker-controlled arbitrary leftmost value.
        candidate = ipaddress.ip_address(values[-hops])
        if isinstance(candidate, ipaddress.IPv6Address) and candidate.ipv4_mapped:
            candidate = candidate.ipv4_mapped
        if candidate.is_unspecified or candidate.is_loopback or candidate.is_multicast:
            return None
        return candidate.compressed
    except (ValueError, TypeError):
        return None



@app.get("/internal/admin/proxy-diagnostic")
def admin_proxy_diagnostic():
    """Return only a masked Gunicorn peer network and forwarded-hop count."""
    expected = os.environ.get("ADMIN_BOOTSTRAP_TOKEN", "")
    supplied = request.headers.get("X-Admin-Bootstrap-Token", "")
    if not expected or not supplied or not hmac.compare_digest(supplied, expected):
        return jsonify({"status": "unauthorized"}), 401
    try:
        peer = ipaddress.ip_address(request.remote_addr or "")
        prefix = 24 if peer.version == 4 else 16
        network = ipaddress.ip_network(f"{peer}/{prefix}", strict=False)
        forwarded = request.headers.get("X-Forwarded-For", "")
        hops = len([item for item in forwarded.split(",") if item.strip()])
        return jsonify({
            "remote_addr_cidr": str(network),
            "forwarded_for_hops": hops,
        })
    except ValueError:
        return jsonify({"status": "unavailable"}), 503


def _dispatch_otp_direct(challenge_id):
    """Deliver one committed outbox item; never retry after an ambiguous DATA phase."""
    job = None
    with get_db_connection() as conn:
        job = otp_email_outbox.claim_challenge(conn, challenge_id)
        conn.commit()
    if not job:
        return False

    try:
        payload = otp_email_outbox.decrypt_payload(job["ciphertext"])
        if payload["challenge_id"] != job["challenge_id"]:
            raise otp_email_outbox.OutboxPayloadError("OTP challenge mismatch")
    except Exception:
        with get_db_connection() as conn:
            otp_email_outbox.mark_failure(
                conn, job["challenge_id"], job["lease_token"], 8, True, "payload_invalid"
            )
            conn.commit()
        return False

    try:
        delivery = email_delivery.send_otp_email(
            payload["recipient"], payload["code"], payload["purpose"],
            expires_minutes=payload["expires_minutes"],
        )
    except email_delivery.EmailDeliveryUncertain as exc:
        app.logger.warning(
            "OTP SMTP delivery uncertain code=%s challenge_id=%s",
            exc.safe_code, job["challenge_id"],
        )
        with get_db_connection() as conn:
            otp_email_outbox.mark_uncertain(conn, job["challenge_id"], job["lease_token"])
            conn.commit()
        return False
    except email_delivery.EmailDeliveryError as exc:
        app.logger.warning(
            "OTP SMTP delivery failed code=%s challenge_id=%s",
            exc.safe_code, job["challenge_id"],
        )
        with get_db_connection() as conn:
            otp_email_outbox.mark_failure(
                conn, job["challenge_id"], job["lease_token"], 1, False, "provider_transient"
            )
            conn.commit()
        return False
    except Exception:
        with get_db_connection() as conn:
            otp_email_outbox.mark_uncertain(conn, job["challenge_id"], job["lease_token"])
            conn.commit()
        return False

    # If finalization fails after SMTP accepted DATA, lease expiry is reconciled
    # to uncertain; no blind resend is permitted.
    with get_db_connection() as conn:
        finalized = otp_email_outbox.mark_sent(
            conn, job["challenge_id"], job["lease_token"], delivery["message_id"]
        )
        conn.commit()
    return bool(finalized)


def _auth_pepper(name):
    return identity_auth_core.required_pepper(name, os.environ)


def _auth_accepted_response(challenge_id):
    response = jsonify({
        "status": "accepted",
        "challenge_id": str(challenge_id),
        "mensagem": "Se o endereço puder receber um código para esta operação, enviaremos uma mensagem.",
    })
    response.status_code = 202
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return response


def _optional_device_context(data):
    device_id = data.get("device_id")
    if device_id is None:
        return None
    if not isinstance(device_id, str) or len(device_id) > 64:
        raise ValueError("Identificador do dispositivo inválido.")
    try:
        return str(uuid.UUID(device_id))
    except (ValueError, AttributeError):
        raise ValueError("Identificador do dispositivo inválido.") from None


def request_auth_otp(purpose):
    """Start signup/login OTP with generic response and layered abuse limits."""
    if not auth_routes_ready(require_email_delivery=True):
        return safe_error_response("Autenticação temporariamente indisponível.", 503)
    if not request.is_json:
        return jsonify({"status": "erro", "mensagem": "Envie os dados em JSON."}), 400
    data = request.get_json(silent=True)
    email = data.get("email") if isinstance(data, dict) else None
    if not isinstance(email, str) or len(email) > 254:
        return jsonify({"status": "erro", "mensagem": "Endereço de e-mail inválido."}), 400
    if purpose == "signup" and (
        data.get("terms_accepted") is not True
        or data.get("privacy_notice_acknowledged") is not True
    ):
        return jsonify({
            "status": "erro",
            "mensagem": "É necessário aceitar os termos e confirmar a leitura do aviso de privacidade.",
        }), 400

    client_ip = trusted_auth_client_ip()
    if not client_ip:
        return safe_error_response("Não foi possível validar a origem da solicitação.", 503)

    try:
        device_id = _optional_device_context(data)
        normalized_email = identity_lookup.normalize_identity("email", email)
        identity_pepper = _auth_pepper("IDENTITY_LOOKUP_PEPPER")
        otp_pepper = _auth_pepper("OTP_PEPPER")
        rate_pepper = _auth_pepper("OTP_RATE_LIMIT_PEPPER")
        identity_hash = identity_lookup.hash_identity_lookup(
            "email", normalized_email, identity_pepper
        )
    except ValueError:
        return jsonify({"status": "erro", "mensagem": "Endereço de e-mail ou dispositivo inválido."}), 400

    response_challenge_id = str(uuid.uuid4())
    challenge = None
    try:
        with get_db_connection() as conn:
            allowed = identity_auth_core.reserve_request_limits(
                conn, normalized_email, client_ip, device_id, purpose, rate_pepper
            )
            if allowed:
                identity = identity_auth_core.find_email_identity(conn, identity_hash)
                if purpose == "signup":
                    if not identity:
                        ciphertext = encrypt_identity_value(normalized_email).encode("utf-8")
                        identity = identity_auth_core.ensure_pending_email_identity(
                            conn, identity_hash, ciphertext
                        )
                    eligible = bool(
                        identity
                        and identity["user_status"] == "pending"
                        and identity["verified_at"] is None
                    )
                else:
                    eligible = bool(
                        identity
                        and identity["user_status"] == "active"
                        and identity["verified_at"] is not None
                    )

                if eligible:
                    with conn.cursor() as cur:
                        cur.execute(
                            """UPDATE otp_challenges
                               SET consumed_at = NOW()
                               WHERE identity_type = 'email'
                                 AND identity_lookup_hash = %s
                                 AND purpose = %s
                                 AND consumed_at IS NULL
                                 AND delivery_status IN ('pending', 'sent')""",
                            (identity_hash, purpose),
                        )
                    challenge = otp_core.create_otp_challenge(
                        conn,
                        "email",
                        identity_hash,
                        purpose,
                        otp_pepper,
                        ttl_seconds=600,
                        max_attempts=5,
                        user_id=identity["user_id"],
                        terms_policy_version=(
                            os.environ["TERMS_POLICY_VERSION"].strip()
                            if purpose == "signup" else None
                        ),
                        privacy_notice_version=(
                            os.environ["PRIVACY_NOTICE_VERSION"].strip()
                            if purpose == "signup" else None
                        ),
                    )
                    response_challenge_id = challenge["challenge_id"]
                    # The challenge and encrypted delivery intent commit atomically.
                    otp_email_outbox.enqueue(
                        conn, challenge["challenge_id"], normalized_email,
                        challenge["code"], purpose, expires_minutes=10,
                    )
            conn.commit()
    except Exception:
        app.logger.exception("Falha interna ao preparar desafio de autenticação")
        return safe_error_response("Não foi possível iniciar a autenticação.")

    # The encrypted outbox intent is durable before the immediate SMTP attempt.
    # This first attempt runs inside the web request, so the Render web service
    # does not depend on a separately billed worker for initial OTP delivery.
    # Definite failures return the item to the outbox; ambiguous DATA failures
    # are marked uncertain and are never blindly resent.
    if challenge:
        try:
            _dispatch_otp_direct(response_challenge_id)
        except Exception:
            # Keep the generic accepted response; never expose recipient/provider details.
            app.logger.exception("Falha controlada na entrega direta de OTP")
    return _auth_accepted_response(response_challenge_id)


def verify_auth_otp(purpose):
    """Consume one challenge and activate/login the user transactionally."""
    if not auth_routes_ready(require_email_delivery=False):
        return safe_error_response("Autenticação temporariamente indisponível.", 503)
    if not request.is_json:
        return jsonify({"status": "erro", "mensagem": "Envie os dados em JSON."}), 400
    data = request.get_json(silent=True)
    challenge_id = data.get("challenge_id") if isinstance(data, dict) else None
    code = data.get("code") if isinstance(data, dict) else None
    try:
        challenge_id = str(uuid.UUID(str(challenge_id)))
    except (ValueError, TypeError, AttributeError):
        return jsonify({"status": "erro", "mensagem": "Código inválido ou expirado."}), 400
    if not isinstance(code, str) or len(code) != 8 or not code.isascii() or not code.isdigit():
        return jsonify({"status": "erro", "mensagem": "Código inválido ou expirado."}), 400

    client_ip = trusted_auth_client_ip()
    if not client_ip:
        return safe_error_response("Não foi possível validar a origem da solicitação.", 503)
    try:
        device_id = _optional_device_context(data)
        otp_pepper = _auth_pepper("OTP_PEPPER")
        rate_pepper = _auth_pepper("OTP_RATE_LIMIT_PEPPER")
    except ValueError:
        return jsonify({"status": "erro", "mensagem": "Dados de autenticação inválidos."}), 400

    device_label = data.get("device_label")
    if device_label is not None:
        if not isinstance(device_label, str) or len(device_label) > 120:
            return jsonify({"status": "erro", "mensagem": "Dispositivo inválido."}), 400
        device_label = device_label.strip() or None

    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT user_id, identity_type, identity_lookup_hash,
                              terms_policy_version, privacy_notice_version
                       FROM otp_challenges
                       WHERE id = %s AND purpose = %s
                       FOR UPDATE""",
                    (challenge_id, purpose),
                )
                challenge_row = cur.fetchone()
            if not challenge_row:
                return jsonify({"status": "erro", "mensagem": "Código inválido ou expirado."}), 400

            user_id, identity_type, identity_hash, terms_version, privacy_version = challenge_row
            allowed = identity_auth_core.reserve_verification_limits(
                conn, bytes(identity_hash).hex(), client_ip, device_id,
                purpose, rate_pepper,
            )
            if not allowed:
                return jsonify({"status": "erro", "mensagem": "Código inválido ou expirado."}), 400

            if not otp_core.verify_otp_challenge(
                conn, challenge_id, purpose, code, otp_pepper
            ):
                return jsonify({"status": "erro", "mensagem": "Código inválido ou expirado."}), 400

            with conn.cursor() as cur:
                cur.execute(
                    """SELECT u.id, u.status, ui.verified_at
                       FROM user_identities AS ui
                       JOIN app_users AS u ON u.id = ui.user_id
                       WHERE ui.user_id = %s
                         AND ui.identity_type = %s
                         AND ui.identity_lookup_hash = %s
                       FOR UPDATE OF ui, u""",
                    (user_id, identity_type, identity_hash),
                )
                identity_row = cur.fetchone()
            if not identity_row:
                return jsonify({"status": "erro", "mensagem": "Código inválido ou expirado."}), 400

            if purpose == "signup":
                if identity_row[1] != "pending" or identity_row[2] is not None:
                    return jsonify({"status": "erro", "mensagem": "Código inválido ou expirado."}), 400
                if not terms_version or not privacy_version:
                    return jsonify({"status": "erro", "mensagem": "Código inválido ou expirado."}), 400
                tenant_id = identity_auth_core.activate_verified_signup(
                    conn, user_id, bytes(identity_hash), data.get("display_name"),
                    signup_challenge_id=challenge_id,
                )
                if not tenant_id:
                    return jsonify({"status": "erro", "mensagem": "Código inválido ou expirado."}), 400
                authorization_core.record_consent_event(
                    conn, user_id, "terms_of_service", terms_version,
                    "granted", "signup", tenant_id=tenant_id,
                )
                authorization_core.record_audit_event(
                    conn, "privacy_notice.acknowledged", "success",
                    actor_user_id=user_id,
                    metadata={"policy_version": privacy_version},
                )
                authorization_core.record_audit_event(
                    conn, "identity.signup", "success", actor_user_id=user_id,
                    tenant_id=tenant_id, resource_type="user",
                    resource_id=str(user_id),
                )
            elif purpose == "login":
                if identity_row[1] != "active" or identity_row[2] is None:
                    return jsonify({"status": "erro", "mensagem": "Código inválido ou expirado."}), 400
                authorization_core.record_audit_event(
                    conn, "identity.login", "success", actor_user_id=user_id,
                    resource_type="user", resource_id=str(user_id),
                )
            else:
                return jsonify({"status": "erro", "mensagem": "Finalidade inválida."}), 400

            token = identity_core.issue_session(
                conn, user_id, ttl_seconds=604800, device_label=device_label
            )
            conn.commit()

        response = jsonify({
            "status": "ok",
            "token_type": "Bearer",
            "access_token": token,
            "expires_in": 604800,
            "usuario": {"id": str(user_id)},
        })
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return response
    except Exception:
        app.logger.exception("Falha interna ao verificar desafio de autenticação")
        return safe_error_response("Não foi possível concluir a autenticação.")


@app.post("/api/v1/auth/signup/request")
def api_signup_request():
    return request_auth_otp("signup")


@app.post("/api/v1/auth/signup/verify")
def api_signup_verify():
    return verify_auth_otp("signup")


@app.post("/api/v1/auth/login/request")
def api_login_request():
    return request_auth_otp("login")


@app.post("/api/v1/auth/login/verify")
def api_login_verify():
    return verify_auth_otp("login")


def bearer_session_token():
    """Lê token opaco somente do cabeçalho Authorization: Bearer."""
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


@app.post("/api/v1/consents/sync")
def api_sync_consent_events():
    """Synchronize append-only Android consent decisions for the active tenant."""
    token = bearer_session_token()
    if not token:
        return jsonify({"status": "erro", "mensagem": "Autenticação necessária."}), 401
    try:
        tenant_id = uuid.UUID(request.headers.get("X-Tenant-ID", ""))
    except (ValueError, TypeError, AttributeError):
        return jsonify({"status": "erro", "mensagem": "X-Tenant-ID inválido ou ausente."}), 400
    if not request.is_json:
        return jsonify({"status": "erro", "mensagem": "Envie os consentimentos em JSON."}), 400

    data = request.get_json(silent=True)
    events = data.get("events") if isinstance(data, dict) else None
    if not isinstance(events, list) or not 1 <= len(events) <= 6:
        return jsonify({"status": "erro", "mensagem": "Envie de um a seis eventos de consentimento."}), 400

    session_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    try:
        with get_db_connection() as conn:
            user_id = identity_core.validate_session(conn, token)
            if not user_id:
                return jsonify({"status": "erro", "mensagem": "Sessão inválida ou expirada."}), 401
            if not authorization_core.active_tenant_role(conn, user_id, tenant_id):
                return jsonify({"status": "erro", "mensagem": "Tenant sem vínculo ativo para esta sessão."}), 403

            with conn.cursor() as cur:
                cur.execute(
                    """SELECT kappa_app.kappa_sync_consent_events_for_session(
                           %s,%s,%s::jsonb
                       )""",
                    (session_hash, tenant_id, json.dumps(events, separators=(",", ":"))),
                )
                processed = int(cur.fetchone()[0])
            authorization_core.record_audit_event(
                conn,
                action="consent.sync",
                result="success",
                actor_user_id=user_id,
                tenant_id=tenant_id,
                metadata={"event_count": processed},
            )
            conn.commit()

        response = jsonify({"status": "ok", "synced_events": processed})
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return response
    except psycopg.Error as error:
        if error.sqlstate == "22023":
            return jsonify({"status": "erro", "mensagem": "Evento de consentimento inválido ou versão desatualizada."}), 400
        if error.sqlstate == "28000":
            return jsonify({"status": "erro", "mensagem": "Sessão ou vínculo de tenant inválido."}), 401
        app.logger.exception("Falha ao sincronizar decisões de consentimento")
        return safe_error_response("Não foi possível sincronizar as decisões de consentimento.", 503)
    except Exception:
        app.logger.exception("Falha ao sincronizar decisões de consentimento")
        return safe_error_response("Não foi possível sincronizar as decisões de consentimento.", 503)


@app.get("/api/v1/me")
def api_current_user():
    """Retorna somente o usuário autenticado e seus tenants ativos."""
    token = bearer_session_token()
    if not token:
        return jsonify({"status": "erro", "mensagem": "Autenticação necessária."}), 401

    try:
        with get_db_connection() as conn:
            user_id = identity_core.validate_session(conn, token)
            if not user_id:
                return jsonify({"status": "erro", "mensagem": "Sessão inválida ou expirada."}), 401

            # Legacy/partially provisioned accounts receive a personal owner tenant
            # before the tenant list is returned. Provisioning is idempotent per user.
            identity_auth_core.ensure_personal_owner_tenant(conn, user_id)
            with conn.cursor() as cur:
                cur.execute(
                    """SELECT t.id, t.tenant_type, t.display_name, m.role
                       FROM tenant_memberships AS m
                       JOIN tenants AS t ON t.id = m.tenant_id
                       WHERE m.user_id = %s
                         AND m.status = 'active'
                       ORDER BY CASE WHEN t.tenant_type = 'personal' THEN 0 ELSE 1 END,
                                t.created_at, t.id""",
                    (user_id,),
                )
                memberships = cur.fetchall()

        response = jsonify({
            "status": "ok",
            "usuario": {"id": str(user_id)},
            "tenants": [
                {
                    "id": str(row[0]),
                    "tipo": row[1],
                    "nome": row[2],
                    "papel": row[3],
                }
                for row in memberships
            ],
        })
        response.headers["Cache-Control"] = "no-store"
        return response
    except Exception:
        app.logger.exception("Falha ao consultar identidade autenticada")
        return safe_error_response("Não foi possível validar a sessão.")


@app.get("/api/v1/admin/session")
def api_global_admin_session():
    """Expose a minimal admin capability check to an authenticated global admin."""
    token = bearer_session_token()
    if not token:
        return jsonify({"status": "erro", "mensagem": "Autenticação necessária."}), 401

    try:
        with get_db_connection() as conn:
            user_id = identity_core.validate_session(conn, token)
            if not user_id:
                return jsonify({"status": "erro", "mensagem": "Sessão inválida ou expirada."}), 401

            if not identity_core.is_recent_session(conn, token, max_age_seconds=900):
                authorization_core.record_audit_event(
                    conn,
                    action="global_admin.session.read",
                    result="denied",
                    actor_user_id=user_id,
                    resource_type="admin_session",
                    metadata={"scope": "global_admin", "reason": "reauthentication_required"},
                )
                return jsonify({
                    "status": "erro",
                    "mensagem": "Confirme novamente sua identidade para acessar a administração global.",
                }), 401

            try:
                global_admin_core.require_global_admin(conn, user_id)
            except PermissionError:
                authorization_core.record_audit_event(
                    conn,
                    action="global_admin.session.read",
                    result="denied",
                    actor_user_id=user_id,
                    resource_type="admin_session",
                    metadata={"scope": "global_admin"},
                )
                return jsonify({"status": "erro", "mensagem": "Acesso administrativo não autorizado."}), 403

            authorization_core.record_audit_event(
                conn,
                action="global_admin.session.read",
                result="success",
                actor_user_id=user_id,
                resource_type="admin_session",
                metadata={"scope": "global_admin"},
            )

        response = jsonify({
            "status": "ok",
            "usuario": {"id": str(user_id)},
            "administrador_global": True,
        })
        response.headers["Cache-Control"] = "no-store"
        return response
    except Exception:
        app.logger.exception("Falha ao validar sessão administrativa global")
        return safe_error_response("Não foi possível validar a sessão administrativa.")


@app.post("/api/v1/session/rotate")
def api_rotate_session():
    """Troca um token válido por outro token opaco, revogando o anterior."""
    token = bearer_session_token()
    if not token:
        return jsonify({"status": "erro", "mensagem": "Autenticação necessária."}), 401

    try:
        with get_db_connection() as conn:
            new_token = identity_core.rotate_session(conn, token)
            if not new_token:
                return jsonify({"status": "erro", "mensagem": "Sessão inválida ou expirada."}), 401

        response = jsonify({
            "status": "ok",
            "token_type": "Bearer",
            "access_token": new_token,
            "expires_in": 604800,
        })
        response.headers["Cache-Control"] = "no-store"
        return response
    except Exception:
        app.logger.exception("Falha ao rotacionar sessão autenticada")
        return safe_error_response("Não foi possível renovar a sessão.")


@app.post("/api/v1/account/deletion-request")
def api_request_account_deletion():
    """Queue deletion after explicit confirmation and immediately lock account access."""
    token = bearer_session_token()
    if not token:
        return jsonify({"status": "erro", "mensagem": "Autenticação necessária."}), 401
    if not request.is_json:
        return jsonify({"status": "erro", "mensagem": "Envie a confirmação em JSON."}), 400

    data = request.get_json(silent=True)
    if not isinstance(data, dict) or data.get("confirmacao") != account_deletion_core.CONFIRMATION_PHRASE:
        return jsonify({
            "status": "erro",
            "mensagem": "Confirmação inválida. Digite EXCLUIR MINHA CONTA para continuar.",
        }), 400

    try:
        with get_db_connection() as conn:
            user_id = identity_core.validate_session(conn, token)
            if not user_id:
                return jsonify({"status": "erro", "mensagem": "Sessão inválida ou expirada."}), 401
            if not identity_core.is_recent_session(conn, token, max_age_seconds=900):
                return jsonify({
                    "status": "erro",
                    "mensagem": "Por segurança, confirme novamente sua identidade e tente excluir a conta em até 15 minutos.",
                }), 401
            deletion = account_deletion_core.request_account_deletion(conn, user_id)

        response = jsonify({
            "status": "requested",
            "mensagem": (
                "Solicitação registrada. O acesso à conta foi bloqueado e as sessões "
                "foram revogadas. A exclusão só será considerada concluída após a "
                "confirmação de todos os sistemas e etapas de retenção aplicáveis."
            ),
            "request_id": deletion["request_id"],
            "comprovante_exclusao": deletion["receipt"],
            "aviso": "Guarde este comprovante; ele será exibido somente nesta resposta.",
        })
        response.status_code = 202
        response.headers["Cache-Control"] = "no-store"
        return response
    except account_deletion_core.DeletionAlreadyRequested:
        return jsonify({
            "status": "erro",
            "mensagem": "Já existe uma solicitação de exclusão em andamento.",
        }), 409
    except account_deletion_core.GlobalAdministratorMustBeRevoked:
        return jsonify({
            "status": "erro",
            "mensagem": (
                "A conta possui um privilégio de administrador global. "
                "Um administrador autorizado deve revogar esse privilégio antes "
                "de iniciar a exclusão da conta."
            ),
        }), 409
    except account_deletion_core.AccountNotEligibleForDeletion:
        return jsonify({
            "status": "erro",
            "mensagem": "A conta não está em situação que permita iniciar uma nova exclusão.",
        }), 409
    except Exception:
        app.logger.exception("Falha ao registrar solicitação de exclusão de conta")
        return safe_error_response("Não foi possível registrar a solicitação de exclusão.")


@app.get("/api/v1/account/deletion-status")
def api_account_deletion_status():
    """Expose only deletion progress to a holder of the one-time receipt."""
    receipt = request.headers.get("X-Deletion-Receipt", "")
    if not receipt:
        return jsonify({"status": "erro", "mensagem": "Comprovante de exclusão necessário."}), 401
    try:
        with get_db_connection() as conn:
            deletion_status = account_deletion_core.get_deletion_status(conn, receipt)
        if not deletion_status:
            return jsonify({"status": "erro", "mensagem": "Comprovante inválido ou expirado."}), 404
        response = jsonify(deletion_status)
        response.headers["Cache-Control"] = "no-store"
        return response
    except Exception:
        app.logger.exception("Falha ao consultar status de exclusão de conta")
        return safe_error_response("Não foi possível consultar o status da exclusão.")


@app.post("/api/v1/logout")
def api_logout():
    """Revoga a sessão apresentada no cabeçalho Bearer."""
    token = bearer_session_token()
    if not token:
        return jsonify({"status": "erro", "mensagem": "Autenticação necessária."}), 401

    try:
        with get_db_connection() as conn:
            user_id = identity_core.validate_session(conn, token)
            if not user_id:
                return jsonify({"status": "erro", "mensagem": "Sessão inválida ou expirada."}), 401
            identity_core.revoke_session(conn, token)

        return jsonify({"status": "ok", "mensagem": "Sessão encerrada."})
    except Exception:
        app.logger.exception("Falha ao encerrar sessão autenticada")
        return safe_error_response("Não foi possível encerrar a sessão.")


@app.get("/db-test")
def db_test():
    auth_error = require_publish_secret()
    if auth_error:
        return auth_error

    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT NOW();")
                result = cur.fetchone()

        return jsonify(
            {
                "status": "ok",
                "mensagem": "Conexao com PostgreSQL funcionando.",
                "servidor": str(result[0]),
            }
        )

    except Exception:
        app.logger.exception("Falha no teste de conexao com PostgreSQL")
        return safe_error_response("Falha na conexao com PostgreSQL. Consulte os logs do servidor.")


@app.get("/crypto-test")
def crypto_test():
    auth_error = require_publish_secret()
    if auth_error:
        return auth_error

    try:
        original = "automacao-murici-teste"

        encrypted = encrypt_value(original)
        decrypted = decrypt_value(encrypted)

        if decrypted != original:
            raise RuntimeError(
                "Falha na validacao da criptografia."
            )

        return jsonify(
            {
                "status": "ok",
                "mensagem": "Criptografia funcionando corretamente.",
            }
        )

    except Exception:
        app.logger.exception("Falha no teste de criptografia")
        return safe_error_response("Falha no teste de criptografia. Consulte os logs do servidor.")


@app.get("/google-drive/accounts")
def google_drive_accounts_route():
    auth_error = require_publish_secret()
    if auth_error:
        return auth_error
    try:
        return jsonify({"status": "ok", "contas": google_authorized_accounts()})
    except Exception:
        app.logger.exception("Falha na rota /google-drive/accounts")
        return jsonify({"status": "erro", "mensagem": "Falha interna. Consulte os logs do servidor."}), 500


@app.get("/google-drive/check")
def google_drive_check_route():
    """Verifica acesso ao Drive; pode renovar tokens armazenados no banco."""
    auth_error = require_publish_secret()
    if auth_error:
        return auth_error
    try:
        account_name = normalize_google_account_name(request.args.get("account", "Drive5"))
        return jsonify(google_drive_readonly_check(account_name))
    except ValueError as error:
        return jsonify({"status": "erro", "mensagem": str(error)}), 400
    except Exception:
        app.logger.exception("Falha na rota /google-drive/check")
        return jsonify({"status": "erro", "mensagem": "Falha interna. Consulte os logs do servidor."}), 500

@app.get("/google-drive/art-folder")
def google_drive_art_folder_route():
    """Lista os metadados dos arquivos da pasta de artes configurada."""
    auth_error = require_publish_secret()
    if auth_error:
        return auth_error
    try:
        account_name = normalize_google_account_name(request.args.get("account", "Drive5"))
        return jsonify(google_drive_list_art_folder(account_name))
    except ValueError as error:
        return jsonify({"status": "erro", "mensagem": str(error)}), 400
    except Exception:
        app.logger.exception("Falha na rota /google-drive/art-folder")
        return jsonify({"status": "erro", "mensagem": "Falha interna. Consulte os logs do servidor."}), 500


@app.post("/google-drive/test")
def google_drive_test_route():
    auth_error = require_publish_secret()
    if auth_error:
        return auth_error
    try:
        account_name = normalize_google_account_name(request.args.get("account", "Drive5"))
        return jsonify(google_drive_test(account_name))
    except ValueError as error:
        return jsonify({"status": "erro", "mensagem": str(error)}), 400
    except Exception:
        app.logger.exception("Falha na rota /google-drive/test")
        return jsonify({"status": "erro", "mensagem": "Falha interna. Consulte os logs do servidor."}), 500

@app.get("/google-drive/health")
def google_drive_health_route():
    auth_error = require_publish_secret()
    if auth_error:
        return auth_error
    try:
        return jsonify(google_drive_health_check())
    except Exception:
        app.logger.exception("Falha na rota /google-drive/health")
        return jsonify({"status": "erro", "mensagem": "Falha interna. Consulte os logs do servidor."}), 500


@app.get("/google-drive/router")
def google_drive_router_route():
    auth_error = require_publish_secret()
    if auth_error:
        return auth_error
    try:
        preferred = request.args.get("account")
        return jsonify(google_drive_route_account(preferred))
    except ValueError as error:
        return jsonify({"status": "erro", "mensagem": str(error)}), 400
    except Exception:
        app.logger.exception("Falha na rota /google-drive/router")
        return jsonify({"status": "erro", "mensagem": "Falha interna. Consulte os logs do servidor."}), 500


@app.post("/storage-test")
def storage_test():
    auth_error = require_publish_secret()
    if auth_error:
        return auth_error

    try:
        test_value = "teste-storage-automacao-murici"
        encrypted_value = encrypt_value(test_value)

        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO security_test (
                        encrypted_value
                    )
                    VALUES (%s)
                    RETURNING id;
                    """,
                    (encrypted_value,),
                )

                test_id = cur.fetchone()[0]

            conn.commit()

        return jsonify(
            {
                "status": "ok",
                "mensagem": (
                    "Gravacao criptografada no PostgreSQL "
                    "funcionando."
                ),
                "teste_id": test_id,
            }
        )

    except Exception:
        app.logger.exception("Falha no teste de armazenamento")
        return jsonify(
            {
                "status": "erro",
                "mensagem": "Falha no teste de armazenamento.",
            }
        ), 500


@app.get("/linkedin/login")
def linkedin_login():
    session_error = require_session_secret()
    if session_error:
        return session_error
    if not LINKEDIN_CLIENT_ID:
        return jsonify(
            {
                "status": "erro",
                "mensagem": "LINKEDIN_CLIENT_ID nao configurado.",
            }
        ), 500

    state = secrets.token_urlsafe(32)
    try:
        create_server_oauth_state("linkedin", state, get_oauth_browser_id())
    except Exception:
        app.logger.exception("Falha ao iniciar state OAuth do LinkedIn")
        return safe_error_response("Não foi possível iniciar a autorização do LinkedIn.", 503)

    params = {
        "response_type": "code",
        "client_id": LINKEDIN_CLIENT_ID,
        "redirect_uri": LINKEDIN_REDIRECT_URI,
        "state": state,
        "scope": LINKEDIN_OAUTH_SCOPE,
    }

    authorization_url = (
        LINKEDIN_AUTH_URL
        + "?"
        + urllib.parse.urlencode(params)
    )

    return redirect(authorization_url)


@app.get("/linkedin/callback")
def linkedin_callback():
    session_error = require_session_secret()
    if session_error:
        return session_error
    state = request.args.get("state")
    try:
        oauth_context = consume_server_oauth_state(
            "linkedin", state, session.get("oauth_browser_id")
        )
    except Exception:
        app.logger.exception("Falha ao consumir state OAuth do LinkedIn")
        return safe_error_response("Não foi possível validar a autorização do LinkedIn.", 503)
    if not oauth_context:
        return jsonify({
            "status": "erro",
            "mensagem": "Estado OAuth ausente, expirado ou já utilizado.",
        }), 403

    if request.args.get("error"):
        return jsonify({
            "status": "erro",
            "mensagem": "Autorização do LinkedIn recusada.",
        }), 400

    code = request.args.get("code")
    if not code:
        return jsonify({
            "status": "erro",
            "mensagem": "Código de autorização não recebido.",
        }), 400

    token_payload = urllib.parse.urlencode(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": LINKEDIN_REDIRECT_URI,
            "client_id": LINKEDIN_CLIENT_ID,
            "client_secret": LINKEDIN_CLIENT_SECRET,
        }
    ).encode("utf-8")

    token_request = urllib.request.Request(
        LINKEDIN_TOKEN_URL,
        data=token_payload,
        headers={
            "Content-Type": "application/x-www-form-urlencoded"
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(
            token_request,
            timeout=30
        ) as response:
            token_data = json.loads(
                response.read().decode("utf-8")
            )

    except urllib.error.HTTPError as error:
        app.logger.warning(
            "LinkedIn token endpoint respondeu HTTP %s", error.code
        )
        return jsonify({
            "status": "erro",
            "mensagem": "Falha ao obter token do LinkedIn.",
        }), 502

    access_token = token_data.get("access_token")
    expires_in = token_data.get("expires_in")

    if not access_token:
        return jsonify(
            {
                "status": "erro",
                "mensagem": "Token do LinkedIn nao recebido.",
            }
        ), 400

    userinfo_headers = {
        "Authorization": f"Bearer {access_token}",
    }

    userinfo_status, userinfo_data, _ = http_json_request(
        LINKEDIN_USERINFO_URL,
        method="GET",
        headers=userinfo_headers,
    )

    if userinfo_status != 200:
        app.logger.warning(
            "LinkedIn userinfo respondeu HTTP %s", userinfo_status
        )
        return jsonify({
            "status": "erro",
            "mensagem": "Não foi possível obter o identificador da conta LinkedIn.",
        }), 502

    member_id = userinfo_data.get("sub")

    if not member_id:
        return jsonify(
            {
                "status": "erro",
                "mensagem": "Member ID nao encontrado.",
            }
        ), 400

    encrypted_token = encrypt_value(access_token)

    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO linkedin_accounts (
                    account_name,
                    linkedin_member_id,
                    access_token,
                    token_expires_at,
                    updated_at
                )
                VALUES (
                    %s,
                    %s,
                    %s,
                    NOW() + (%s * INTERVAL '1 second'),
                    NOW()
                )
                ON CONFLICT (account_name)
                DO UPDATE SET
                    linkedin_member_id = EXCLUDED.linkedin_member_id,
                    access_token = EXCLUDED.access_token,
                    token_expires_at = EXCLUDED.token_expires_at,
                    updated_at = NOW();
                """,
                (
                    LINKEDIN_ACCOUNT_NAME,
                    member_id,
                    encrypted_token,
                    expires_in or 0,
                ),
            )

        conn.commit()

    session.pop("linkedin_oauth_state", None)

    return jsonify(
        {
            "status": "linkedin_autorizado",
            "projeto": "Automacao Murici",
            "mensagem": (
                "LinkedIn autorizado, Member ID obtido "
                "e token armazenado com criptografia."
            ),
            "token_recebido": True,
            "member_id_obtido": True,
            "expira_em": "armazenado no banco",
        }
    )


@app.post("/google/login")
def google_login():
    auth_error = require_publish_secret()
    if auth_error:
        return auth_error
    session_error = require_session_secret()
    if session_error:
        return session_error
    if not GOOGLE_CLIENT_ID:
        return jsonify(
            {
                "status": "erro",
                "mensagem": "GOOGLE_CLIENT_ID nao configurado.",
            }
        ), 500

    payload = request.get_json(silent=True) or {}
    try:
        account_name = normalize_google_oauth_account_name(payload.get("account", "Drive5"))
    except ValueError as error:
        return jsonify({"status": "erro", "mensagem": str(error)}), 400

    state = secrets.token_urlsafe(32)
    try:
        create_server_oauth_state(
            "google", state, get_oauth_browser_id(), account_name=account_name
        )
    except Exception:
        app.logger.exception("Falha ao iniciar state OAuth do Google")
        return safe_error_response("Não foi possível iniciar a autorização do Google.", 503)

    params = {
        "client_id": GOOGLE_CLIENT_ID,
        "redirect_uri": GOOGLE_REDIRECT_URI,
        "response_type": "code",
        "scope": (
            GOOGLE_GMAIL_READONLY_SCOPE
            if account_name in GMAIL_MONITORED_ACCOUNTS
            else GOOGLE_DRIVE_READONLY_SCOPE
        ),
        "access_type": "offline",
        "prompt": "consent",
        "state": state,
    }

    authorization_url = (
        GOOGLE_AUTH_URL
        + "?"
        + urllib.parse.urlencode(params)
    )

    return redirect(authorization_url)


@app.get("/google/callback")
def google_callback():
    session_error = require_session_secret()
    if session_error:
        return session_error
    state = request.args.get("state")
    try:
        oauth_context = consume_server_oauth_state(
            "google", state, session.get("oauth_browser_id")
        )
    except Exception:
        app.logger.exception("Falha ao consumir state OAuth do Google")
        return safe_error_response("Não foi possível validar a autorização do Google.", 503)
    if not oauth_context:
        return jsonify({
            "status": "erro",
            "mensagem": "Estado OAuth ausente, expirado ou já utilizado.",
        }), 403

    if request.args.get("error"):
        return jsonify({
            "status": "erro",
            "mensagem": "Autorização do Google recusada.",
        }), 400

    code = request.args.get("code")
    if not code:
        return jsonify({
            "status": "erro",
            "mensagem": "Código de autorização do Google não recebido.",
        }), 400

    try:
        account_name = normalize_google_oauth_account_name(
            oauth_context.get("account_name") or "Drive5"
        )
    except ValueError as error:
        return jsonify({"status": "erro", "mensagem": str(error)}), 400

    token_payload = urllib.parse.urlencode(
        {
            "code": code,
            "client_id": GOOGLE_CLIENT_ID,
            "client_secret": GOOGLE_CLIENT_SECRET,
            "redirect_uri": GOOGLE_REDIRECT_URI,
            "grant_type": "authorization_code",
        }
    ).encode("utf-8")

    token_request = urllib.request.Request(
        GOOGLE_TOKEN_URL,
        data=token_payload,
        headers={
            "Content-Type": "application/x-www-form-urlencoded"
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(
            token_request,
            timeout=30
        ) as response:
            token_data = json.loads(
                response.read().decode("utf-8")
            )

    except urllib.error.HTTPError as error:
        app.logger.warning(
            "Google token endpoint respondeu HTTP %s", error.code
        )
        return jsonify({
            "status": "erro",
            "mensagem": "Falha ao obter token do Google.",
        }), 502

    expected_scope = (
        GOOGLE_GMAIL_READONLY_SCOPE
        if account_name in GMAIL_MONITORED_ACCOUNTS
        else GOOGLE_DRIVE_READONLY_SCOPE
    )
    granted_scopes = token_data.get("scope")
    if not isinstance(granted_scopes, str) or expected_scope not in granted_scopes.split():
        return jsonify({
            "status": "erro",
            "mensagem": "O Google não concedeu o escopo somente leitura solicitado.",
        }), 403

    access_token = token_data.get("access_token")
    refresh_token = token_data.get("refresh_token")
    expires_in = token_data.get("expires_in")

    if account_name in GMAIL_MONITORED_ACCOUNTS and not refresh_token:
        return jsonify({
            "status": "erro",
            "mensagem": "O Google não retornou refresh token; reautorize com consentimento explícito.",
        }), 400

    if not access_token:
        return jsonify(
            {
                "status": "erro",
                "mensagem": "Token do Google nao recebido.",
            }
        ), 400

    encrypted_access_token = encrypt_value(access_token)

    encrypted_refresh_token = (
        encrypt_value(refresh_token)
        if refresh_token
        else None
    )

    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO google_accounts (
                    account_name,
                    provider,
                    access_token,
                    refresh_token,
                    token_expires_at,
                    updated_at
                )
                VALUES (
                    %s,
                    %s,
                    %s,
                    %s,
                    NOW() + (%s * INTERVAL '1 second'),
                    NOW()
                )
                ON CONFLICT (account_name)
                DO UPDATE SET
                    access_token = EXCLUDED.access_token,
                    refresh_token = COALESCE(
                        EXCLUDED.refresh_token,
                        google_accounts.refresh_token
                    ),
                    token_expires_at = EXCLUDED.token_expires_at,
                    updated_at = NOW();
                """,
                (
                    account_name,
                    "google",
                    encrypted_access_token,
                    encrypted_refresh_token,
                    expires_in or 0,
                ),
            )

        conn.commit()

    return jsonify(
        {
            "status": "google_autorizado",
            "projeto": "Automacao Murici",
            "conta": account_name,
            "mensagem": (
                "Google autorizado e token armazenado "
                "com criptografia."
            ),
            "token_recebido": True,
            "refresh_token_recebido": bool(refresh_token),
            "expira_em": "armazenado no banco",
        }
    )


def gmail_access_token(account_name):
    """Return a Gmail-readonly access token for one of the two approved mailboxes."""
    account_name = normalize_gmail_account_name(account_name)
    if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        raise RuntimeError("Google OAuth não está configurado.")
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """SELECT access_token, refresh_token, token_expires_at
                   FROM google_accounts
                   WHERE account_name = %s AND provider = 'google'
                   LIMIT 1""",
                (account_name,),
            )
            row = cur.fetchone()
    if not row:
        raise RuntimeError(f"Conta Gmail {account_name} ainda não foi autorizada.")
    access_token = decrypt_value(row[0]) if row[0] else None
    refresh_token = decrypt_value(row[1]) if row[1] else None
    expires_at = row[2]
    if not refresh_token:
        raise RuntimeError(f"Refresh token Gmail de {account_name} não encontrado.")
    if expires_at is not None and expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    if not access_token or expires_at is None or expires_at <= now + timedelta(minutes=5):
        payload = urllib.parse.urlencode({
            "client_id": GOOGLE_CLIENT_ID,
            "client_secret": GOOGLE_CLIENT_SECRET,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        }).encode("utf-8")
        req = urllib.request.Request(
            GOOGLE_TOKEN_URL,
            data=payload,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as response:
                token_data = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            raise RuntimeError(f"Renovação Gmail recusada (HTTP {error.code}).") from None
        except (urllib.error.URLError, TimeoutError):
            raise RuntimeError("Não foi possível renovar a autorização Gmail.") from None
        renewed_token = token_data.get("access_token")
        expires_in = token_data.get("expires_in")
        if not isinstance(renewed_token, str) or not renewed_token:
            raise RuntimeError("Google não retornou access token Gmail renovado.")
        if isinstance(expires_in, bool) or not isinstance(expires_in, int) or expires_in <= 0:
            raise RuntimeError("Expiração do token Gmail inválida.")
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """UPDATE google_accounts
                       SET access_token = %s,
                           token_expires_at = NOW() + (%s * INTERVAL '1 second'),
                           updated_at = NOW()
                       WHERE account_name = %s AND provider = 'google'""",
                    (encrypt_value(renewed_token), expires_in, account_name),
                )
                if cur.rowcount != 1:
                    raise RuntimeError("Conta Gmail deixou de existir durante a renovação.")
            conn.commit()
        access_token = renewed_token
    return access_token


def gmail_api_request(account_name, url):
    """Perform GET-only Gmail API requests; never expose provider response bodies."""
    token = gmail_access_token(account_name)
    req = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {token}"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"Gmail {normalize_gmail_account_name(account_name)} respondeu HTTP {error.code}.") from None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        raise RuntimeError("Falha de comunicação com a API Gmail.") from None


def _gmail_triage_one_account(account_name, query, max_results):
    account_name = normalize_gmail_account_name(account_name)
    params = urllib.parse.urlencode({"q": query, "maxResults": max_results})
    data = gmail_api_request(
        account_name,
        f"{GOOGLE_GMAIL_API_BASE}/messages?{params}",
    )
    items = []
    for item in data.get("messages", [])[:max_results]:
        message_id = item.get("id")
        if not isinstance(message_id, str) or not message_id:
            continue
        encoded_id = urllib.parse.quote(message_id, safe="")
        detail = gmail_api_request(
            account_name,
            f"{GOOGLE_GMAIL_API_BASE}/messages/{encoded_id}?format=full",
        )
        items.append(build_triage_item(detail, account_name))
    return {
        "status": "ok",
        "count": len(items),
        "summary": summarize_triage_items(items),
        "messages": items,
    }


@app.post("/internal/gmail/triage/run")
def internal_gmail_triage_run():
    """Read and classify only SG/Drive1; response is always aggregate-only."""
    if not GMAIL_MONITOR_SECRET:
        return jsonify({"status": "erro", "mensagem": "Monitor Gmail não configurado."}), 503
    supplied = request.headers.get("X-Gmail-Monitor-Secret", "")
    if not supplied or not hmac.compare_digest(supplied, GMAIL_MONITOR_SECRET):
        return jsonify({"status": "erro", "mensagem": "Não autorizado."}), 401

    lock_conn = None
    lock_acquired = False
    try:
        lock_conn = get_db_connection()
        with lock_conn.cursor() as cur:
            cur.execute("SELECT pg_try_advisory_lock(%s);", (GMAIL_MONITOR_LOCK_KEY,))
            row = cur.fetchone()
            lock_acquired = bool(row and row[0])
        if not lock_acquired:
            return jsonify({"status": "busy", "mensagem": "Já existe uma triagem Gmail em execução."}), 409

        query = "newer_than:7d -in:sent"
        max_results = 2
        report = {
            "status": "ok",
            "mode": "somente_leitura_com_triagem",
            "accounts": {},
        }
        with ThreadPoolExecutor(max_workers=len(GMAIL_MONITORED_ACCOUNTS)) as executor:
            futures = {
                executor.submit(_gmail_triage_one_account, account, query, max_results): account
                for account in GMAIL_MONITORED_ACCOUNTS
            }
            for future in as_completed(futures):
                account = futures[future]
                try:
                    report["accounts"][account] = future.result()
                except Exception:
                    app.logger.warning("Falha na triagem Gmail da conta %s.", account)
                    report["accounts"][account] = {
                        "status": "erro",
                        "count": 0,
                        "summary": {"total": 0, "categories": {}, "priorities": {}, "unclassified_signals": {}},
                        "message": f"Não foi possível consultar {account}; verifique a autorização Gmail.",
                    }
                    report["status"] = "parcial"

        report["accounts"] = {
            name: report["accounts"][name] for name in GMAIL_MONITORED_ACCOUNTS
        }
        # The caller cannot opt out: individual messages and identifiers never leave this function.
        for account_result in report["accounts"].values():
            account_result.pop("messages", None)
        report["summary"] = merge_triage_summaries(
            result.get("summary", {}) for result in report["accounts"].values()
        )
        app.logger.info(
            "Triagem Gmail concluída: status=%s; contas=%s; total=%s; categorias=%s",
            report["status"],
            ",".join(GMAIL_MONITORED_ACCOUNTS),
            report["summary"]["total"],
            json.dumps(report["summary"]["categories"], sort_keys=True),
        )
        response = jsonify(report)
        response.headers["Cache-Control"] = "no-store"
        return response, (200 if report["status"] == "ok" else 207)
    except Exception:
        app.logger.exception("Falha na triagem Gmail.")
        return safe_error_response("Falha na triagem Gmail. Consulte os logs do serviço.", 502)
    finally:
        if lock_conn is not None:
            if lock_acquired:
                try:
                    with lock_conn.cursor() as cur:
                        cur.execute("SELECT pg_advisory_unlock(%s);", (GMAIL_MONITOR_LOCK_KEY,))
                except Exception:
                    app.logger.exception("Falha ao liberar bloqueio da triagem Gmail.")
            lock_conn.close()


@app.post("/linkedin/publish")
def linkedin_publish():
    auth_error = require_publish_secret()

    if auth_error:
        return auth_error
    linkedin_publication_gate.log_legacy_publication_path_blocked("legacy_direct_publish_endpoint")
    return jsonify({
        "status": "bloqueado",
        "code": "linkedin_legacy_path_requires_human_approval",
        "mensagem": "Rota legada desativada. Use o fluxo autenticado com aprovação humana vinculada à sessão e ao tenant.",
    }), 403

    if not request.is_json:
        return jsonify(
            {
                "status": "erro",
                "mensagem": "A requisicao deve utilizar JSON.",
            }
        ), 400

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify(
            {
                "status": "erro",
                "mensagem": "JSON invalido.",
            }
        ), 400

    commentary = data.get("content")
    title = data.get("title")
    post_number = data.get("post_number")

    if not isinstance(commentary, str) or len(commentary.strip()) < 10:
        return jsonify(
            {
                "status": "erro",
                "mensagem": "O campo content deve conter ao menos 10 caracteres.",
            }
        ), 400

    if title is not None and not isinstance(title, str):
        return jsonify(
            {
                "status": "erro",
                "mensagem": "title deve ser texto ou nulo.",
            }
        ), 400

    if post_number is not None:
        if isinstance(post_number, bool):
            return jsonify({"status": "erro", "mensagem": "post_number deve ser um inteiro positivo."}), 400
        try:
            post_number = int(post_number)
        except (TypeError, ValueError):
            return jsonify({"status": "erro", "mensagem": "post_number deve ser um inteiro positivo."}), 400
        if post_number < 1:
            return jsonify({"status": "erro", "mensagem": "post_number deve ser um inteiro positivo."}), 400

    post_id = None
    try:
        post_id = publish_linkedin_text(commentary)

        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO editorial_posts (
                        post_number,
                        title,
                        content,
                        status,
                        published_at,
                        linkedin_post_id,
                        updated_at
                    )
                    VALUES (
                        %s,
                        %s,
                        %s,
                        %s,
                        NOW(),
                        %s,
                        NOW()
                    )
                    RETURNING id;
                    """,
                    (
                        post_number,
                        title,
                        commentary,
                        "publicado",
                        post_id,
                    ),
                )

                editorial_post_id = cur.fetchone()[0]

            conn.commit()

        return jsonify(
            {
                "status": "publicado",
                "mensagem": "Publicacao realizada no LinkedIn.",
                "linkedin_post_id": post_id,
                "editorial_post_id": editorial_post_id,
            }
        )

    except Exception:
        app.logger.exception(
            "Falha na publicacao direta; linkedin_post_id_retornado=%s",
            bool(post_id),
        )
        if post_id:
            return jsonify({
                "status": "reconciliacao_manual",
                "mensagem": (
                    "O LinkedIn retornou um identificador, mas o registro local falhou. "
                    "Confira a publicacao no LinkedIn antes de tentar novamente."
                ),
                "linkedin_post_id": post_id,
                "reconciliacao_manual": True,
            }), 500
        return safe_error_response(
            "Nao foi possivel confirmar a publicacao. Consulte os logs antes de tentar novamente."
        )


@app.post("/scheduler/queue")
def scheduler_queue():
    """
    Coloca uma publicacao na fila automatica.

    JSON esperado:

    {
        "post_number": 41,
        "title": "Titulo",
        "content": "Texto completo",
        "scheduled_for": "2026-10-10T14:30:00-03:00"
    }
    """

    auth_error = require_publish_secret()

    if auth_error:
        return auth_error

    if not request.is_json:
        return jsonify(
            {
                "status": "erro",
                "mensagem": "A requisicao deve utilizar JSON.",
            }
        ), 400

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify(
            {
                "status": "erro",
                "mensagem": "JSON invalido.",
            }
        ), 400

    content = data.get("content")
    title = data.get("title")
    post_number = data.get("post_number")
    scheduled_for = data.get("scheduled_for")

    if title is not None and not isinstance(title, str):
        return jsonify({"status": "erro", "mensagem": "title deve ser texto ou nulo."}), 400

    if post_number is not None:
        if isinstance(post_number, bool):
            return jsonify({"status": "erro", "mensagem": "post_number deve ser um inteiro positivo."}), 400
        try:
            post_number = int(post_number)
        except (TypeError, ValueError):
            return jsonify({"status": "erro", "mensagem": "post_number deve ser um inteiro positivo."}), 400
        if post_number < 1:
            return jsonify({"status": "erro", "mensagem": "post_number deve ser um inteiro positivo."}), 400

    if not content or not isinstance(content, str):
        return jsonify(
            {
                "status": "erro",
                "mensagem": "O campo content e obrigatorio.",
            }
        ), 400

    if len(content.strip()) < 10:
        return jsonify(
            {
                "status": "erro",
                "mensagem": "O campo content nao pode estar vazio.",
            }
        ), 400

    try:
        scheduled_datetime = parse_scheduled_for(
            scheduled_for
        )
    except ValueError as error:
        return jsonify(
            {
                "status": "erro",
                "mensagem": str(error),
            }
        ), 400

    try:
        require_scheduler_schema()

        with get_db_connection() as conn:
            with conn.cursor() as cur:

                if post_number is not None:
                    cur.execute(
                        """
                        SELECT id
                        FROM editorial_posts
                        WHERE post_number = %s
                        LIMIT 1;
                        """,
                        (post_number,),
                    )

                    existing_published = cur.fetchone()

                    if existing_published:
                        return jsonify(
                            {
                                "status": "erro",
                                "mensagem": (
                                    "Esse post_number ja possui "
                                    "uma publicacao registrada."
                                ),
                                "post_number": post_number,
                                "editorial_post_id": (
                                    existing_published[0]
                                ),
                            }
                        ), 409

                cur.execute(
                    """
                    INSERT INTO linkedin_publish_queue (
                        post_number,
                        title,
                        content,
                        scheduled_for,
                        status,
                        attempts,
                        created_at,
                        updated_at
                    )
                    VALUES (
                        %s,
                        %s,
                        %s,
                        %s,
                        'agendado',
                        0,
                        NOW(),
                        NOW()
                    )
                    RETURNING id;
                    """,
                    (
                        post_number,
                        title,
                        content,
                        scheduled_datetime,
                    ),
                )

                queue_id = cur.fetchone()[0]

            conn.commit()

        return jsonify(
            {
                "status": "agendado",
                "mensagem": (
                    "Publicacao adicionada a fila automatica."
                ),
                "queue_id": queue_id,
                "post_number": post_number,
                "scheduled_for": scheduled_datetime.isoformat(),
            }
        )

    except psycopg.errors.UniqueViolation:
        return jsonify(
            {
                "status": "erro",
                "mensagem": (
                    "Esse post_number ja possui uma entrada ativa "
                    "na fila."
                ),
            }
        ), 409

    except Exception:
        app.logger.exception("Falha ao enfileirar publicacao")
        return safe_error_response("Falha ao adicionar a publicacao na fila. Consulte os logs do servidor.")


@app.post("/scheduler/recover")
def scheduler_recover():
    """Watchdog endpoint for abandoned publication leases.

    Uses the same session-level advisory lock as the dispatcher so it cannot
    classify a still-running provider call as abandoned.
    """
    auth_error = require_publish_secret()

    if auth_error:
        return auth_error

    lock_conn = None
    lock_acquired = False
    try:
        require_scheduler_schema()
        lock_conn = get_db_connection()
        with lock_conn.cursor() as cur:
            cur.execute("SELECT pg_try_advisory_lock(%s);", (SCHEDULER_LOCK_KEY,))
            lock_row = cur.fetchone()
            lock_acquired = bool(lock_row and lock_row[0])

        if not lock_acquired:
            return jsonify({
                "status": "busy",
                "mensagem": "O dispatcher esta em execucao; tente novamente depois.",
            }), 409

        recovered_count = scheduler_recover_expired_processing()
        return jsonify({
            "status": "ok",
            "recuperadas_para_reconciliacao": recovered_count,
            "mensagem": "Watchdog concluido; resultados incertos exigem reconciliacao antes de retry.",
        }), 200

    except Exception:
        app.logger.exception("Falha na recuperacao de leases do scheduler")
        return safe_error_response("Falha na recuperacao da fila. Consulte os logs do servidor.")

    finally:
        if lock_conn is not None:
            if lock_acquired:
                try:
                    with lock_conn.cursor() as cur:
                        cur.execute("SELECT pg_advisory_unlock(%s);", (SCHEDULER_LOCK_KEY,))
                except Exception:
                    app.logger.exception("Falha ao liberar bloqueio do watchdog")
            lock_conn.close()


@app.get("/scheduler/reconciliation")
def scheduler_reconciliation():
    """List uncertain queue items for controlled external reconciliation."""
    auth_error = require_publish_secret()

    if auth_error:
        return auth_error

    try:
        require_scheduler_schema()
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT
                        id,
                        post_number,
                        title,
                        scheduled_for,
                        attempts,
                        linkedin_post_id,
                        reconciliation_required_at
                    FROM linkedin_publish_queue
                    WHERE status = 'incerto'
                    ORDER BY reconciliation_required_at ASC NULLS FIRST,
                             scheduled_for ASC,
                             id ASC
                    LIMIT 100;
                    """
                )
                rows = cur.fetchall()

        items = [
            {
                "queue_id": row[0],
                "post_number": row[1],
                "title": row[2],
                "scheduled_for": row[3].isoformat() if row[3] else None,
                "attempts": row[4],
                "linkedin_post_id": row[5],
                "reconciliation_required_at": row[6].isoformat() if row[6] else None,
            }
            for row in rows
        ]
        return jsonify({"status": "ok", "itens": items, "limite": 100}), 200

    except Exception:
        app.logger.exception("Falha ao consultar publicacoes incertas")
        return safe_error_response("Falha ao consultar itens para reconciliacao. Consulte os logs do servidor.")


@app.get("/scheduler/status")
def scheduler_status():
    """
    Consulta o estado atual da fila.
    """

    auth_error = require_publish_secret()

    if auth_error:
        return auth_error

    try:
        require_scheduler_schema()

        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT
                        status,
                        COUNT(*)
                    FROM linkedin_publish_queue
                    GROUP BY status
                    ORDER BY status;
                    """
                )

                counts_rows = cur.fetchall()

                counts = {
                    row[0]: row[1]
                    for row in counts_rows
                }

                cur.execute(
                    """
                    SELECT
                        id,
                        post_number,
                        title,
                        scheduled_for,
                        status,
                        attempts
                    FROM linkedin_publish_queue
                    WHERE status = 'agendado'
                    ORDER BY scheduled_for ASC, id ASC
                    LIMIT 1;
                    """
                )

                next_row = cur.fetchone()

        next_publication = None

        if next_row:
            (
                queue_id,
                post_number,
                title,
                scheduled_for,
                status,
                attempts,
            ) = next_row

            next_publication = {
                "queue_id": queue_id,
                "post_number": post_number,
                "title": title,
                "scheduled_for": scheduled_for.isoformat(),
                "status": status,
                "attempts": attempts,
            }

        return jsonify(
            {
                "status": "ok",
                "mensagem": "Fila automatica funcionando.",
                "quantidades": counts,
                "proxima_publicacao": next_publication,
            }
        )

    except Exception:
        app.logger.exception("Falha ao consultar status do scheduler")
        return safe_error_response("Falha ao consultar a fila. Consulte os logs do servidor.")


def cleanup_expired_pending_signups():
    """Purge unverified pending accounts after the configured retention window."""
    try:
        ttl_hours = int(os.environ.get("PENDING_SIGNUP_TTL_HOURS", "24"))
        if not 1 <= ttl_hours <= 168:
            raise ValueError("Prazo de retenção de cadastro pendente inválido.")
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT to_regclass('app_users')")
                if not cur.fetchone()[0]:
                    return 0
                cur.execute(
                    """DELETE FROM app_users
                       WHERE status = 'pending'
                         AND created_at <= NOW() - (%s * INTERVAL '1 hour')
                       RETURNING id""",
                    (ttl_hours,),
                )
                deleted = cur.fetchall()
        return len(deleted)
    except Exception:
        app.logger.error("Falha ao limpar cadastros pendentes expirados.")
        return 0


def scheduler_run_cycle():
    """Run web-owned cleanup and editorial queues.

    OTP delivery is deliberately excluded from this web process. It is owned
    by the dedicated otp_email_outbox_service process and its restricted DB
    principal. The web scheduler must never fall back to DATABASE_URL for OTP.
    """
    otp_result = {"status": "delegated_to_dedicated_worker"}

    try:
        purged_pending_signups = cleanup_expired_pending_signups()
        cleanup_result = {
            "status": "completed",
            "removed": purged_pending_signups,
        }
        if purged_pending_signups:
            app.logger.info(
                "Cadastros pendentes expirados removidos: %s",
                purged_pending_signups,
            )
    except Exception:
        app.logger.exception("Falha na limpeza de cadastros pendentes expirados")
        cleanup_result = {"status": "error"}

    try:
        result = scheduler_publish_one()
    except Exception:
        app.logger.exception("Falha no processamento da fila editorial")
        result = {
            "status": "error",
            "mensagem": "Falha na execução da fila editorial.",
        }

    result["otp_delivery"] = otp_result
    result["pending_signup_cleanup"] = cleanup_result
    return result

@app.post("/scheduler/run")
def scheduler_run():
    """
    Executa uma publicacao vencida da fila.

    O endpoint e protegido pelo PUBLISH_SECRET.
    """

    auth_error = require_publish_secret()

    if auth_error:
        return auth_error

    try:
        result = scheduler_run_cycle()

        if result["status"] == "publicado":
            return jsonify(result), 200

        if result["status"] == "idle":
            return jsonify(result), 200

        if result["status"] == "busy":
            return jsonify(result), 409

        if result["status"] == "blocked":
            return jsonify(result), 403

        if result["status"] == "incerto":
            return jsonify(result), 202

        return jsonify(result), 500

    except Exception:
        app.logger.exception("Falha na execucao do scheduler")
        return safe_error_response("Falha na execucao do scheduler. Consulte os logs do servidor.")


@app.get("/analytics/prepare")
def analytics_prepare():
    auth_error = require_publish_secret()

    if auth_error:
        return auth_error

    try:
        require_analytics_schema()

        return jsonify(
            {
                "status": "ok",
                "mensagem": (
                    "Estrutura de armazenamento de métricas validada. Nenhuma alteração de schema foi executada."
                ),
                "tabelas": [
                    "linkedin_post_metrics",
                    "linkedin_metrics_collection_runs",
                ],
            }
        )

    except Exception:
        app.logger.exception("Falha ao preparar tabelas de analytics")
        return safe_error_response("Falha ao preparar as tabelas de analytics. Consulte os logs do servidor.")


@app.post("/analytics/record")
def analytics_record():
    """
    Recebe uma coleta de metricas e grava no PostgreSQL.

    Esta rota nao consulta o LinkedIn.
    """

    auth_error = require_publish_secret()

    if auth_error:
        return auth_error

    if not request.is_json:
        return jsonify(
            {
                "status": "erro",
                "mensagem": "A requisicao deve utilizar JSON.",
            }
        ), 400

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify(
            {
                "status": "erro",
                "mensagem": "JSON invalido.",
            }
        ), 400

    linkedin_post_id = data.get("linkedin_post_id")

    if not isinstance(linkedin_post_id, str) or not linkedin_post_id.strip():
        return jsonify(
            {
                "status": "erro",
                "mensagem": "linkedin_post_id deve ser um texto nao vazio.",
            }
        ), 400
    linkedin_post_id = linkedin_post_id.strip()
    if len(linkedin_post_id) > 512:
        return jsonify(
            {
                "status": "erro",
                "mensagem": "linkedin_post_id excede o tamanho permitido.",
            }
        ), 400

    metric_fields = (
        "impressions", "members_reached", "reactions", "comments", "reposts",
        "post_saves", "post_sends", "link_clicks", "premium_cta_clicks",
        "followers_gained_from_content", "profile_views_from_content", "engagement_total",
    )
    for field in metric_fields:
        value = data.get(field)
        if value is not None and (
            isinstance(value, bool) or not isinstance(value, int) or value < 0
        ):
            return jsonify(
                {
                    "status": "erro",
                    "mensagem": f"{field} deve ser um inteiro nao negativo ou nulo.",
                }
            ), 400

    source = data.get("source", "manual")
    if not isinstance(source, str) or source not in {"manual", "linkedin_api"}:
        return jsonify(
            {
                "status": "erro",
                "mensagem": "source deve ser 'manual' ou 'linkedin_api'.",
            }
        ), 400

    try:
        require_analytics_schema()

        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id
                    FROM editorial_posts
                    WHERE linkedin_post_id = %s
                    ORDER BY id DESC
                    LIMIT 1;
                    """,
                    (linkedin_post_id,),
                )

                row = cur.fetchone()
                editorial_post_id = row[0] if row else None

                impressions = data.get("impressions")
                members_reached = data.get("members_reached")
                reactions = data.get("reactions")
                comments = data.get("comments")
                reposts = data.get("reposts")
                post_saves = data.get("post_saves")
                post_sends = data.get("post_sends")
                link_clicks = data.get("link_clicks")
                premium_cta_clicks = data.get(
                    "premium_cta_clicks"
                )

                followers_gained = data.get(
                    "followers_gained_from_content"
                )

                profile_views = data.get(
                    "profile_views_from_content"
                )

                engagement_total = data.get(
                    "engagement_total"
                )

                if engagement_total is None:
                    engagement_total = calculate_engagement_total(
                        {
                            "REACTION": reactions,
                            "COMMENT": comments,
                            "RESHARE": reposts,
                            "POST_SAVE": post_saves,
                            "POST_SEND": post_sends,
                            "LINK_CLICKS": link_clicks,
                            "PREMIUM_CTA_CLICKS": (
                                premium_cta_clicks
                            ),
                        }
                    )

                cur.execute(
                    """
                    INSERT INTO linkedin_post_metrics (
                        editorial_post_id,
                        linkedin_post_id,
                        measured_at,
                        impressions,
                        members_reached,
                        reactions,
                        comments,
                        reposts,
                        post_saves,
                        post_sends,
                        link_clicks,
                        premium_cta_clicks,
                        followers_gained_from_content,
                        profile_views_from_content,
                        engagement_total,
                        source
                    )
                    VALUES (
                        %s,
                        %s,
                        NOW(),
                        %s,
                        %s,
                        %s,
                        %s,
                        %s,
                        %s,
                        %s,
                        %s,
                        %s,
                        %s,
                        %s,
                        %s,
                        %s
                    )
                    RETURNING id;
                    """,
                    (
                        editorial_post_id,
                        linkedin_post_id,
                        impressions,
                        members_reached,
                        reactions,
                        comments,
                        reposts,
                        post_saves,
                        post_sends,
                        link_clicks,
                        premium_cta_clicks,
                        followers_gained,
                        profile_views,
                        engagement_total,
                        source,
                    ),
                )

                metric_id = cur.fetchone()[0]

            conn.commit()

        return jsonify(
            {
                "status": "ok",
                "mensagem": "Metricas armazenadas no PostgreSQL.",
                "metric_id": metric_id,
                "editorial_post_id": editorial_post_id,
            }
        )

    except Exception:
        app.logger.exception("Falha ao registrar metricas do LinkedIn")
        return jsonify(
            {
                "status": "erro",
                "mensagem": "Nao foi possivel registrar as metricas. Consulte os logs do servidor.",
            }
        ), 500


@app.post("/analytics/collect")
def analytics_collect():
    """
    Coleta automatica opcional. Fica desativada enquanto as metricas
    forem tratadas por relatorios enviados manualmente.
    """

    if not LINKEDIN_ANALYTICS_AUTOMATIC_ENABLED:
        return jsonify(
            {
                "status": "desativado",
                "mensagem": (
                    "A coleta automatica esta desativada. Envie os relatorios "
                    "do LinkedIn manualmente para analise."
                ),
            }
        ), 410

    auth_error = require_publish_secret()

    if auth_error:
        return auth_error

    run_id = None
    posts_found = 0
    posts_updated = 0
    metrics_saved = 0

    try:
        require_analytics_schema()

        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO linkedin_metrics_collection_runs (
                        status
                    )
                    VALUES ('started')
                    RETURNING id;
                    """
                )

                run_id = cur.fetchone()[0]

            conn.commit()

        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT DISTINCT ON (linkedin_post_id)
                        id,
                        linkedin_post_id
                    FROM editorial_posts
                    WHERE linkedin_post_id IS NOT NULL
                      AND TRIM(linkedin_post_id) <> ''
                    ORDER BY linkedin_post_id, id DESC;
                    """
                )

                posts = cur.fetchall()

        posts_found = len(posts)

        for editorial_post_id, linkedin_post_id in posts:

            try:
                metrics, _raw_payload = linkedin_post_analytics(
                    linkedin_post_id
                )

                impressions = metrics.get("IMPRESSION")
                members_reached = metrics.get(
                    "MEMBERS_REACHED"
                )
                reactions = metrics.get("REACTION")
                comments = metrics.get("COMMENT")
                reposts = metrics.get("RESHARE")
                post_saves = metrics.get("POST_SAVE")
                post_sends = metrics.get("POST_SEND")
                link_clicks = metrics.get("LINK_CLICKS")

                premium_cta_clicks = metrics.get(
                    "PREMIUM_CTA_CLICKS"
                )

                followers_gained = metrics.get(
                    "FOLLOWER_GAINED_FROM_CONTENT"
                )

                profile_views = metrics.get(
                    "PROFILE_VIEW_FROM_CONTENT"
                )

                engagement_total = calculate_engagement_total(
                    metrics
                )

                with get_db_connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            """
                            INSERT INTO linkedin_post_metrics (
                                editorial_post_id,
                                linkedin_post_id,
                                measured_at,
                                impressions,
                                members_reached,
                                reactions,
                                comments,
                                reposts,
                                post_saves,
                                post_sends,
                                link_clicks,
                                premium_cta_clicks,
                                followers_gained_from_content,
                                profile_views_from_content,
                                engagement_total,
                                source
                            )
                            VALUES (
                                %s,
                                %s,
                                NOW(),
                                %s,
                                %s,
                                %s,
                                %s,
                                %s,
                                %s,
                                %s,
                                %s,
                                %s,
                                %s,
                                %s,
                                %s,
                                'linkedin_api'
                            );
                            """,
                            (
                                editorial_post_id,
                                linkedin_post_id,
                                impressions,
                                members_reached,
                                reactions,
                                comments,
                                reposts,
                                post_saves,
                                post_sends,
                                link_clicks,
                                premium_cta_clicks,
                                followers_gained,
                                profile_views,
                                engagement_total,
                            ),
                        )

                    conn.commit()

                posts_updated += 1
                metrics_saved += 1

            except LinkedInAnalyticsError as error:

                with get_db_connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            """
                            UPDATE linkedin_metrics_collection_runs
                            SET
                                finished_at = NOW(),
                                status = %s,
                                posts_found = %s,
                                posts_updated = %s,
                                metrics_saved = %s,
                                error_message = %s
                            WHERE id = %s;
                            """,
                            (
                                (
                                    "permission_required"
                                    if error.status_code == 403
                                    else "error"
                                ),
                                posts_found,
                                posts_updated,
                                metrics_saved,
                                json.dumps(error.payload),
                                run_id,
                            ),
                        )

                    conn.commit()

                if error.status_code == 403:
                    return jsonify(
                        {
                            "status": "permission_required",
                            "mensagem": (
                                "O LinkedIn recusou a consulta de "
                                "analytics. A aplicacao ainda precisa "
                                "de acesso oficial a "
                                "r_member_postAnalytics / "
                                "Community Management API."
                            ),
                            "http_linkedin": error.status_code,
                            "run_id": run_id,
                            "posts_found": posts_found,
                            "posts_updated": posts_updated,
                        }
                    ), 403

                return jsonify(
                    {
                        "status": "erro",
                        "mensagem": (
                            "Falha ao consultar analytics "
                            "do LinkedIn."
                        ),
                        "http_linkedin": error.status_code,
                        "detalhe": error.payload,
                        "run_id": run_id,
                        "posts_found": posts_found,
                        "posts_updated": posts_updated,
                    }
                ), 502

            except Exception as error:

                with get_db_connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            """
                            UPDATE linkedin_metrics_collection_runs
                            SET
                                finished_at = NOW(),
                                status = 'error',
                                posts_found = %s,
                                posts_updated = %s,
                                metrics_saved = %s,
                                error_message = %s
                            WHERE id = %s;
                            """,
                            (
                                posts_found,
                                posts_updated,
                                metrics_saved,
                                str(error),
                                run_id,
                            ),
                        )

                    conn.commit()

                app.logger.exception("Falha na coleta de analytics do LinkedIn para run_id=%s", run_id)
                return jsonify(
                    {
                        "status": "erro",
                        "mensagem": "Falha na coleta de analytics. Consulte os logs do servidor.",
                        "run_id": run_id,
                        "posts_found": posts_found,
                        "posts_updated": posts_updated,
                    }
                ), 500

        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE linkedin_metrics_collection_runs
                    SET
                        finished_at = NOW(),
                        status = 'completed',
                        posts_found = %s,
                        posts_updated = %s,
                        metrics_saved = %s,
                        error_message = NULL
                    WHERE id = %s;
                    """,
                    (
                        posts_found,
                        posts_updated,
                        metrics_saved,
                        run_id,
                    ),
                )

            conn.commit()

        return jsonify(
            {
                "status": "completed",
                "mensagem": (
                    "Coleta de metricas do LinkedIn concluida."
                ),
                "run_id": run_id,
                "posts_found": posts_found,
                "posts_updated": posts_updated,
                "metrics_saved": metrics_saved,
            }
        )

    except Exception as error:

        if run_id is not None:
            try:
                with get_db_connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            """
                            UPDATE linkedin_metrics_collection_runs
                            SET
                                finished_at = NOW(),
                                status = 'error',
                                posts_found = %s,
                                posts_updated = %s,
                                metrics_saved = %s,
                                error_message = %s
                            WHERE id = %s;
                            """,
                            (
                                posts_found,
                                posts_updated,
                                metrics_saved,
                                str(error),
                                run_id,
                            ),
                        )

                    conn.commit()

            except Exception:
                pass

        app.logger.exception("Falha geral na coleta de analytics do LinkedIn para run_id=%s", run_id)
        return jsonify(
            {
                "status": "erro",
                "mensagem": "Falha na coleta de analytics. Consulte os logs do servidor.",
                "run_id": run_id,
                "posts_found": posts_found,
                "posts_updated": posts_updated,
                "metrics_saved": metrics_saved,
            }
        ), 500


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
    )
