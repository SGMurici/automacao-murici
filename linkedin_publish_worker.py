"""Dedicated tenant-scoped LinkedIn text publication worker.

Only database capabilities can claim a tenant queue row or reveal encrypted
token material. This worker never uses the legacy global LinkedIn credential.
"""
from __future__ import annotations

import json
import logging
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import psycopg
from cryptography.fernet import Fernet, InvalidToken

import linkedin_publish_capabilities as capabilities
import linkedin_publication_gate
from linkedin_http import open_no_redirect


logger = logging.getLogger("kappa.linkedin.publisher")
PUBLISH_URL = "https://api.linkedin.com/rest/posts"
USERINFO_URL = "https://api.linkedin.com/v2/userinfo"
MAX_USERINFO_RESPONSE_BYTES = 16 * 1024
APPROVED_SCOPES = frozenset({"openid", "w_member_social"})
LEASE_SECONDS = 120
MAX_ATTEMPTS = 5
MAX_PROVIDER_RESPONSE_BYTES = 64 * 1024


class RetryableLinkedInError(RuntimeError):
    def __init__(self, code, delay_seconds=60):
        self.code = code
        self.delay_seconds = max(15, min(int(delay_seconds), 3600))
        super().__init__(code)


class AmbiguousLinkedInOutcome(RuntimeError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


class ReauthorizationRequired(RuntimeError):
    pass


class PermanentLinkedInError(RuntimeError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _fernet(key):
    if not isinstance(key, str) or not key:
        raise ValueError("TOKEN_ENCRYPTION_KEY is required")
    try:
        return Fernet(key.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError("TOKEN_ENCRYPTION_KEY is invalid") from exc


def _decrypt_access_token(ciphertext, cipher):
    if not isinstance(ciphertext, (bytes, bytearray)):
        raise PermanentLinkedInError("access_token_ciphertext_missing")
    try:
        token = cipher.decrypt(bytes(ciphertext)).decode("utf-8")
    except (InvalidToken, UnicodeDecodeError) as exc:
        raise PermanentLinkedInError("access_token_decryption_failed") from exc
    if not token or len(token) > 4096:
        raise PermanentLinkedInError("access_token_invalid")
    return token


def _get_linkedin_member_subject(access_token):
    """Resolve the provider Person subject in memory; never persist or log it."""
    if not isinstance(access_token, str) or not access_token or len(access_token) > 4096:
        raise PermanentLinkedInError("linkedin_access_token_invalid")

    req = urllib.request.Request(
        USERINFO_URL,
        headers={
            "Authorization": "Bearer " + access_token,
            "Accept": "application/json",
        },
        method="GET",
    )
    try:
        with open_no_redirect(req, timeout=15) as response:
            status = getattr(response, "status", 200)
            if status in (401, 403):
                raise ReauthorizationRequired("linkedin_userinfo_authorization_rejected")
            if status == 429:
                retry_after = response.headers.get("Retry-After")
                try:
                    delay = int(retry_after) if retry_after else 60
                except (TypeError, ValueError):
                    delay = 60
                raise RetryableLinkedInError("linkedin_userinfo_rate_limited", delay)
            if status == 408 or status >= 500:
                raise RetryableLinkedInError("linkedin_userinfo_temporarily_unavailable", 60)
            if status != 200:
                raise PermanentLinkedInError("linkedin_userinfo_request_rejected")
            raw = response.read(MAX_USERINFO_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as error:
        if error.code in (401, 403):
            raise ReauthorizationRequired("linkedin_userinfo_authorization_rejected") from None
        if error.code == 429:
            retry_after = error.headers.get("Retry-After") if error.headers else None
            try:
                delay = int(retry_after) if retry_after else 60
            except (TypeError, ValueError):
                delay = 60
            raise RetryableLinkedInError("linkedin_userinfo_rate_limited", delay) from None
        if error.code == 408 or error.code >= 500:
            raise RetryableLinkedInError("linkedin_userinfo_temporarily_unavailable", 60) from None
        raise PermanentLinkedInError("linkedin_userinfo_request_rejected") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        # UserInfo is an idempotent GET and runs before durable dispatch intent.
        raise RetryableLinkedInError("linkedin_userinfo_network_error", 60) from None

    if len(raw) > MAX_USERINFO_RESPONSE_BYTES:
        raise PermanentLinkedInError("linkedin_userinfo_response_too_large")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise PermanentLinkedInError("linkedin_userinfo_response_invalid") from None
    subject = payload.get("sub") if isinstance(payload, dict) else None
    if (
        not isinstance(subject, str)
        or not subject.strip()
        or len(subject) > 255
        or any(ch.isspace() for ch in subject)
    ):
        raise PermanentLinkedInError("linkedin_userinfo_subject_invalid")
    return subject.strip()


def _provider_publish(access_token, member_subject, content, api_version):
    if (
        not isinstance(member_subject, str)
        or not member_subject
        or len(member_subject) > 255
        or any(ch.isspace() for ch in member_subject)
    ):
        raise PermanentLinkedInError("linkedin_member_subject_invalid")
    if not isinstance(content, str) or not 10 <= len(content.strip()) <= 3000:
        raise PermanentLinkedInError("approved_text_payload_invalid")

    payload = {
        "author": f"urn:li:person:{member_subject}",
        "commentary": content,
        "visibility": "PUBLIC",
        "distribution": {
            "feedDistribution": "MAIN_FEED",
            "targetEntities": [],
            "thirdPartyDistributionChannels": [],
        },
        "lifecycleState": "PUBLISHED",
        "isReshareDisabledByAuthor": False,
    }
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        PUBLISH_URL,
        data=body,
        headers={
            "Authorization": "Bearer " + access_token,
            "Linkedin-Version": api_version,
            "X-Restli-Protocol-Version": "2.0.0",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with open_no_redirect(req, timeout=30) as response:
            status = getattr(response, "status", 200)
            response_headers = response.headers
    except urllib.error.HTTPError as error:
        status = error.code
        retry_after = error.headers.get("Retry-After") if error.headers else None
        if status == 408:
            # A request timeout does not prove that LinkedIn rejected the POST.
            raise AmbiguousLinkedInOutcome("linkedin_provider_timeout") from None
        if status == 429:
            try:
                delay = int(retry_after) if retry_after else 60
            except (TypeError, ValueError):
                delay = 60
            raise RetryableLinkedInError("linkedin_rate_limited", delay) from None
        if status in (401, 403):
            raise ReauthorizationRequired("linkedin_authorization_rejected") from None
        if status >= 500:
            # A provider 5xx after POST is treated as ambiguous; never blindly resend.
            raise AmbiguousLinkedInOutcome("linkedin_provider_5xx") from None
        raise PermanentLinkedInError("linkedin_request_rejected") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        # The request may have reached LinkedIn even if the response was lost.
        raise AmbiguousLinkedInOutcome("linkedin_network_outcome_unknown") from None

    if status not in (200, 201):
        if status >= 500:
            raise AmbiguousLinkedInOutcome("linkedin_provider_5xx")
        raise PermanentLinkedInError("linkedin_unexpected_response")

    post_id = response_headers.get("x-restli-id")
    if not post_id:
        # A successful POST may already have been accepted. Bound response
        # parsing to avoid unbounded memory use, but quarantine oversized
        # responses rather than retrying a publication with unknown outcome.
        raw = response.read(MAX_PROVIDER_RESPONSE_BYTES + 1)
        if len(raw) > MAX_PROVIDER_RESPONSE_BYTES:
            raise AmbiguousLinkedInOutcome("linkedin_provider_response_too_large")
        try:
            response_payload = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            response_payload = {}
        post_id = response_payload.get("id") if isinstance(response_payload, dict) else None
    if not isinstance(post_id, str) or not post_id or len(post_id) > 512:
        raise AmbiguousLinkedInOutcome("linkedin_success_without_post_id")

    post_url = "https://www.linkedin.com/feed/update/" + urllib.parse.quote(post_id, safe=":")
    return post_id, post_url


def process_one(connection_factory, *, token_encryption_key, linkedin_api_version=None):
    if linkedin_publication_gate.block_if_linkedin_publication_disabled("tenant_queue_worker"):
        return {"status": "blocked", "code": "linkedin_publication_disabled"}
    # Validate local credentials/configuration before claiming a queue row.
    # A malformed key or API version must never strand a post after dispatch intent.
    cipher = _fernet(token_encryption_key)
    api_version = (
        linkedin_api_version
        if linkedin_api_version is not None
        else os.environ.get("LINKEDIN_API_VERSION")
    )
    if not isinstance(api_version, str) or not re.fullmatch(r"[0-9]{4}(0[1-9]|1[0-2])", api_version):
        raise ValueError("LINKEDIN_API_VERSION is required and must use YYYYMM format")

    lease_token = uuid.uuid4()
    with connection_factory() as conn:
        capabilities.recover_expired_leases(conn)
        delivery = capabilities.claim_one(conn, lease_token, LEASE_SECONDS)
        conn.commit()
    if delivery is None:
        return {"status": "idle"}

    queue_id = delivery["queue_id"]
    lease = delivery["lease_token"]

    try:
        with connection_factory() as conn:
            token_data = capabilities.read_token(conn, queue_id, lease)
            conn.commit()
        if token_data is None:
            with connection_factory() as conn:
                marked = capabilities.mark_reauthorization_required(conn, queue_id, lease)
                if not marked:
                    capabilities.fail(conn, queue_id, lease, "linkedin_connection_unavailable")
                conn.commit()
            return {"status": "reauthorization_required", "queue_id": queue_id}

        if (
            token_data["tenant_id"] != delivery["tenant_id"]
            or token_data["requested_by_user_id"] != delivery["requested_by_user_id"]
            or token_data["external_connection_id"] != delivery["external_connection_id"]
        ):
            raise PermanentLinkedInError("linkedin_connection_scope_mismatch")

        scopes = frozenset(token_data["granted_scopes"] or [])
        if scopes != APPROVED_SCOPES:
            raise ReauthorizationRequired("linkedin_scope_mismatch")

        expires_at = token_data["token_expires_at"]
        if not expires_at or expires_at <= datetime.now(timezone.utc) + timedelta(minutes=2):
            with connection_factory() as conn:
                marked = capabilities.mark_reauthorization_required(conn, queue_id, lease)
                if not marked:
                    capabilities.fail(conn, queue_id, lease, "linkedin_token_expired")
                conn.commit()
            return {"status": "reauthorization_required", "queue_id": queue_id}

        access_token = _decrypt_access_token(token_data["access_token_ciphertext"], cipher)
        member_subject = _get_linkedin_member_subject(access_token)

        # UserInfo is a read-only preflight. Only after it succeeds do we
        # serialize dispatch intent against concurrent OAuth revocation.
        with connection_factory() as conn:
            dispatch_intent = capabilities.mark_dispatch_intent(conn, queue_id, lease)
            conn.commit()
        if not dispatch_intent:
            raise ReauthorizationRequired("linkedin_dispatch_intent_rejected")

        post_id, post_url = _provider_publish(
            access_token, member_subject, delivery["content"], api_version
        )

        with connection_factory() as conn:
            finalized = capabilities.finalize_success(
                conn, queue_id, lease, post_id, post_url
            )
            conn.commit()
        if not finalized:
            # Lease was lost after provider success. Leave recovery to mark it uncertain.
            return {"status": "outcome_uncertain", "queue_id": queue_id}
        return {"status": "published", "queue_id": queue_id, "linkedin_post_id": post_id}

    except ReauthorizationRequired:
        with connection_factory() as conn:
            marked = capabilities.mark_reauthorization_required(conn, queue_id, lease)
            if not marked:
                capabilities.fail(conn, queue_id, lease, "linkedin_reauthorization_required")
            conn.commit()
        return {"status": "reauthorization_required", "queue_id": queue_id}
    except RetryableLinkedInError as exc:
        with connection_factory() as conn:
            retried = capabilities.retry(
                conn, queue_id, lease, exc.code, exc.delay_seconds
            )
            conn.commit()
        return {"status": "retry_scheduled" if retried else "lease_lost", "queue_id": queue_id}
    except AmbiguousLinkedInOutcome as exc:
        with connection_factory() as conn:
            marked = capabilities.mark_uncertain(conn, queue_id, lease, exc.code)
            conn.commit()
        return {"status": "incerto" if marked else "lease_lost", "queue_id": queue_id}
    except PermanentLinkedInError as exc:
        with connection_factory() as conn:
            failed = capabilities.fail(conn, queue_id, lease, exc.code)
            conn.commit()
        return {"status": "failed" if failed else "lease_lost", "queue_id": queue_id}
    except Exception:
        logger.exception("LinkedIn worker failed for queue_id=%s; provider outcome is treated as uncertain", queue_id)
        with connection_factory() as conn:
            marked = capabilities.mark_uncertain(
                conn, queue_id, lease, "linkedin_worker_unexpected_error"
            )
            conn.commit()
        return {"status": "incerto" if marked else "recovery_pending", "queue_id": queue_id}


def run_forever(connection_factory, *, token_encryption_key, linkedin_api_version=None,
                idle_seconds=5):
    if isinstance(idle_seconds, bool) or not isinstance(idle_seconds, (int, float)) or not 1 <= idle_seconds <= 60:
        raise ValueError("idle_seconds must be between 1 and 60")
    while True:
        result = process_one(
            connection_factory,
            token_encryption_key=token_encryption_key,
            linkedin_api_version=linkedin_api_version,
        )
        if result["status"] in {"idle", "blocked"}:
            time.sleep(idle_seconds)
        else:
            logger.info("LinkedIn publication worker result: status=%s queue_id=%s",
                        result["status"], result.get("queue_id"))



def _verify_worker_connection(conn, expected_login):
    """Fail closed unless this connection is the dedicated least-privilege worker."""
    if not isinstance(expected_login, str) or not expected_login or len(expected_login) > 63:
        raise RuntimeError("LINKEDIN_WORKER_EXPECTED_LOGIN is required and must be a valid PostgreSQL role name")

    # The LOGIN must have a direct SET-capable membership in this NOLOGIN role.
    # Switching role makes the capability grants effective without granting
    # direct table or sequence privileges to the LOGIN.
    conn.execute("SET ROLE kappa_linkedin_publish_worker_executor")
    row = conn.execute(
        """SELECT session_user::text,current_user::text,
                  login.rolcanlogin,login.rolinherit,login.rolsuper,
                  login.rolcreatedb,login.rolcreaterole,login.rolreplication,
                  login.rolbypassrls,executor.rolcanlogin,executor.rolinherit,
                  executor.rolsuper,executor.rolcreatedb,executor.rolcreaterole,
                  executor.rolreplication,executor.rolbypassrls,
                  membership.inherit_option,membership.set_option,membership.admin_option,
                  EXISTS (
                      SELECT 1 FROM pg_catalog.pg_auth_members AS extra
                       WHERE extra.member=login.oid AND extra.roleid<>executor.oid
                  ),
                  EXISTS (
                      SELECT 1 FROM pg_catalog.pg_auth_members AS granted
                       WHERE granted.roleid=login.oid
                  ),
                  EXISTS (
                      SELECT 1 FROM pg_catalog.pg_auth_members AS extra
                       WHERE extra.member=executor.oid
                  ),
                  EXISTS (
                      SELECT 1 FROM pg_catalog.pg_auth_members AS granted
                       WHERE granted.roleid=executor.oid AND granted.member<>login.oid
                  )
             FROM pg_catalog.pg_roles AS login
             JOIN pg_catalog.pg_roles AS executor
               ON executor.rolname='kappa_linkedin_publish_worker_executor'
             JOIN pg_catalog.pg_auth_members AS membership
               ON membership.member=login.oid
              AND membership.roleid=executor.oid
            WHERE login.rolname=%s""",
        (expected_login,),
    ).fetchone()
    if row is None:
        raise RuntimeError("LinkedIn worker database identity or direct role membership is invalid")

    (
        session_login,current_role,login_can_login,login_inherit,login_super,
        login_createdb,login_createrole,login_replication,login_bypassrls,
        executor_can_login,executor_inherit,executor_super,executor_createdb,executor_createrole,
        executor_replication,executor_bypassrls,_inherit_option,set_option,admin_option,
        has_extra_memberships,has_members_of_login,executor_has_memberships,executor_has_members,
    ) = row
    if (
        session_login != expected_login
        or current_role != "kappa_linkedin_publish_worker_executor"
        or login_can_login is not True
        or login_inherit is not False
        or any((login_super,login_createdb,login_createrole,login_replication,login_bypassrls))
        or has_extra_memberships is not False
        or has_members_of_login is not False
        or executor_can_login is not False
        or executor_inherit is not False
        or any((executor_super,executor_createdb,executor_createrole,executor_replication,executor_bypassrls))
        or executor_has_memberships is not False
        or executor_has_members is not False
        or _inherit_option is not False
        or set_option is not True
        or admin_option is not False
    ):
        raise RuntimeError("LinkedIn worker database identity violates least-privilege requirements")
    return conn


@contextmanager
def _worker_connection_factory(database_url, expected_login):
    """Open and verify every worker DB connection before using capabilities."""
    with psycopg.connect(database_url, connect_timeout=10) as conn:
        _verify_worker_connection(conn, expected_login)
        yield conn

def run_once(connection_factory, *, token_encryption_key, linkedin_api_version=None):
    """Process at most one eligible queue item and return; safe for scheduled invocations."""
    return process_one(
        connection_factory,
        token_encryption_key=token_encryption_key,
        linkedin_api_version=linkedin_api_version,
    )


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description="Tenant-scoped LinkedIn publication worker")
    parser.add_argument(
        "--once",
        action="store_true",
        help="process at most one eligible publication and exit (for scheduled jobs)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify worker database identity and exit without claiming or publishing",
    )
    args = parser.parse_args([] if argv is None else argv)

    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    database_url = os.environ.get("LINKEDIN_WORKER_DATABASE_URL")
    if not database_url:
        raise RuntimeError("LINKEDIN_WORKER_DATABASE_URL is required")
    expected_login = os.environ.get("LINKEDIN_WORKER_EXPECTED_LOGIN")
    if not expected_login:
        raise RuntimeError("LINKEDIN_WORKER_EXPECTED_LOGIN is required")

    connection_factory = lambda: _worker_connection_factory(database_url, expected_login)
    if args.check:
        # Identity preflight deliberately does not require publication secrets.
        # It validates the dedicated DB role without touching queue/token capabilities.
        with connection_factory():
            pass
        logger.info("LinkedIn worker database identity preflight passed")
        return {"status": "ready"}

    automatic_publishing_enabled = linkedin_publication_gate.linkedin_publication_enabled()
    if not automatic_publishing_enabled:
        raise RuntimeError(
            "Scheduled LinkedIn publishing is disabled until explicitly authorized for rollout after technical readiness checks"
        )

    token_key = os.environ.get("TOKEN_ENCRYPTION_KEY")
    if not token_key:
        raise RuntimeError("TOKEN_ENCRYPTION_KEY is required")
    api_version = os.environ.get("LINKEDIN_API_VERSION")
    if not isinstance(api_version, str) or not re.fullmatch(r"[0-9]{4}(0[1-9]|1[0-2])", api_version):
        raise RuntimeError("LINKEDIN_API_VERSION is required and must use YYYYMM format")

    if args.once:
        result = run_once(
            connection_factory,
            token_encryption_key=token_key,
            linkedin_api_version=api_version,
        )
        logger.info("LinkedIn scheduled worker completed one cycle: %s", result)
        return result

    run_forever(
        connection_factory,
        token_encryption_key=token_key,
        linkedin_api_version=api_version,
    )


if __name__ == "__main__":
    main(sys.argv[1:])
