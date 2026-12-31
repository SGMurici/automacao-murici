"""PostgreSQL integration tests for the feature-gated email OTP auth routes."""
import os
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import psycopg
from cryptography.fernet import Fernet
from psycopg import sql

import app as application
import identity_lookup
import otp_outbox_legacy_adapter


DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS = (
    ROOT / "migrations" / "0001_oauth_states.sql",
    ROOT / "migrations" / "0002_identity_core.sql",
    ROOT / "migrations" / "0005_otp_request_limits.sql",
    ROOT / "migrations" / "0006_session_authentication_freshness.sql",
    ROOT / "migrations" / "0009_identity_otp_hardening.sql",
    ROOT / "migrations" / "0010_otp_signup_policy_versions.sql",
    ROOT / "migrations" / "0011_otp_email_transactional_outbox.sql",
    ROOT / "migrations" / "0013_otp_delivery_uncertainty.sql",
    ROOT / "migrations" / "0014_identity_hash_format_constraints.sql",
)


@unittest.skipUnless(DATABASE_URL, "TEST_DATABASE_URL não configurado")
class EmailOtpAuthRoutePostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = "auth_routes_" + uuid.uuid4().hex
        cls.admin = psycopg.connect(DATABASE_URL, autocommit=True)
        cls.admin.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(cls.schema)))
        cls.admin.execute("CREATE SCHEMA kappa_app")
        conn = psycopg.connect(DATABASE_URL, autocommit=True)
        conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(cls.schema)))
        try:
            for migration in MIGRATIONS:
                source = migration.read_text(encoding="utf-8")
                for statement in source.split(";"):
                    if statement.strip():
                        conn.execute(statement, prepare=False)
            conn.execute("""
                CREATE TABLE kappa_ai_credit_balances (
                    tenant_id uuid NOT NULL,
                    user_id uuid NOT NULL,
                    balance integer NOT NULL DEFAULT 0,
                    PRIMARY KEY (tenant_id,user_id)
                )
            """)
            conn.execute("""
                CREATE TABLE kappa_ai_credit_ledger (
                    tenant_id uuid NOT NULL,
                    user_id uuid NOT NULL,
                    credits integer NOT NULL,
                    idempotency_key text NOT NULL UNIQUE
                )
            """)
            conn.execute("""
                CREATE FUNCTION kappa_app.kappa_grant_signup_welcome_credits(p_user_id uuid,p_tenant_id uuid,p_signup_challenge_id uuid)
                RETURNS TABLE(granted boolean,balance integer,reason text)
                LANGUAGE plpgsql AS $welcome$
                DECLARE v_entry_id integer; v_balance integer;
                BEGIN
                    IF NOT EXISTS (SELECT 1 FROM otp_challenges c WHERE c.id=p_signup_challenge_id AND c.user_id=p_user_id AND c.purpose='signup' AND c.consumed_at IS NOT NULL) THEN
                        RETURN QUERY SELECT false,NULL::integer,'signup_challenge_not_verified';
                        RETURN;
                    END IF;
                    IF NOT EXISTS (
                        SELECT 1 FROM app_users u
                        JOIN tenant_memberships m ON m.user_id=u.id
                        JOIN tenants t ON t.id=m.tenant_id
                        WHERE u.id=p_user_id AND u.status='active'
                          AND t.id=p_tenant_id AND t.tenant_type='personal'
                          AND m.role='owner' AND m.status='active'
                    ) THEN
                        RETURN QUERY SELECT false,NULL::integer,'unauthorized';
                        RETURN;
                    END IF;
                    INSERT INTO kappa_ai_credit_ledger(tenant_id,user_id,credits,idempotency_key)
                    VALUES(p_tenant_id,p_user_id,15,'welcome-signup:'||p_tenant_id::text||':'||p_user_id::text)
                    ON CONFLICT(idempotency_key) DO NOTHING RETURNING 1 INTO v_entry_id;
                    IF v_entry_id IS NULL THEN
                        SELECT b.balance INTO v_balance FROM kappa_ai_credit_balances b
                        WHERE b.tenant_id=p_tenant_id AND b.user_id=p_user_id;
                        RETURN QUERY SELECT false,COALESCE(v_balance,0),'already_granted';
                        RETURN;
                    END IF;
                    INSERT INTO kappa_ai_credit_balances(tenant_id,user_id,balance)
                    VALUES(p_tenant_id,p_user_id,15)
                    ON CONFLICT(tenant_id,user_id)
                    DO UPDATE SET balance=kappa_ai_credit_balances.balance+15
                    RETURNING kappa_ai_credit_balances.balance INTO v_balance;
                    RETURN QUERY SELECT true,v_balance,'granted';
                END;
                $welcome$
            """)
        except Exception:
            cls.admin.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(cls.schema)))
            conn.close()
            cls.admin.close()
            raise
        conn.close()

    @classmethod
    def tearDownClass(cls):
        cls.admin.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(cls.schema)))
        cls.admin.execute("DROP SCHEMA IF EXISTS kappa_app CASCADE")
        cls.admin.close()

    def _connection(self):
        conn = psycopg.connect(DATABASE_URL)
        conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(self.schema)))
        return conn

    def setUp(self):
        with self._connection() as conn:
            conn.execute("TRUNCATE app_users, tenants, otp_request_limits CASCADE")

    def _env(self):
        return {
            "IDENTITY_LOOKUP_PEPPER": "identity-lookup-pepper-for-tests-32-bytes",
            "OTP_PEPPER": "otp-pepper-for-auth-route-tests-32-bytes",
            "OTP_RATE_LIMIT_PEPPER": "rate-limit-pepper-for-auth-tests-32-bytes",
            "IDENTITY_ENCRYPTION_KEY": Fernet.generate_key().decode("ascii"),
            "TOKEN_ENCRYPTION_KEY": Fernet.generate_key().decode("ascii"),
            "OTP_DELIVERY_ENCRYPTION_KEY": Fernet.generate_key().decode("ascii"),
            "TRUSTED_PROXY_HOPS": "1",
            "TRUSTED_PROXY_CIDRS": "10.0.0.0/8",
            "TERMS_POLICY_VERSION": "terms-test-v1",
            "PRIVACY_NOTICE_VERSION": "privacy-test-v1",
            "SMTP_HOST": "email-smtp.sa-east-1.amazonaws.com",
            "SMTP_PORT": "587",
            "SMTP_FROM": "no-reply@example.com",
            "SMTP_USERNAME": "smtp-test-user",
            "SMTP_PASSWORD": "smtp-test-password",
            "SMTP_USE_TLS": "true",
            "SMTP_USE_SSL": "false",
        }

    def _post(self, client, path, payload, ip="198.51.100.10"):
        return client.post(
            path,
            json=payload,
            headers={"X-Forwarded-For": ip},
            environ_overrides={"REMOTE_ADDR": "10.0.0.1"},
        )

    def test_signup_verifies_email_activates_user_creates_tenant_and_login_works(self):
        sent = []

        def send_email(recipient, code, purpose, expires_minutes=10):
            sent.append((recipient, code, purpose))
            return {"message_id": f"<test-{len(sent)}@mail.example>"}

        client = application.app.test_client()
        with (
            patch.dict(os.environ, self._env(), clear=False),
            patch.object(application, "AUTH_ROUTES_ENABLED", True),
            patch.object(application, "get_db_connection", side_effect=self._connection),
            patch.object(application.email_delivery, "send_otp_email", side_effect=send_email),
        ):
            requested = self._post(
                client, "/api/v1/auth/signup/request", {
                    "email": "New.User@example.com",
                    "terms_accepted": True,
                    "privacy_notice_acknowledged": True,
                }
            )
            import otp_email_outbox_worker
            otp_outbox_legacy_adapter.run_worker(self._connection)
            self.assertEqual(requested.status_code, 202)
            self.assertEqual(requested.get_json()["status"], "accepted")
            self.assertEqual(len(sent), 1)
            self.assertEqual(sent[0][0], "new.user@example.com")
            self.assertEqual(sent[0][2], "signup")
            with self._connection() as conn:
                pending_user_id = conn.execute(
                    "SELECT user_id FROM otp_challenges WHERE id = %s",
                    (requested.get_json()["challenge_id"],),
                ).fetchone()[0]
                preverification_consent_count = conn.execute(
                    "SELECT COUNT(*) FROM consent_events WHERE user_id = %s",
                    (pending_user_id,),
                ).fetchone()[0]
            self.assertEqual(preverification_consent_count, 0)
            signup_verified = self._post(
                client,
                "/api/v1/auth/signup/verify",
                {"challenge_id": requested.get_json()["challenge_id"], "code": sent[0][1]},
            )
            self.assertEqual(signup_verified.status_code, 200)
            signup_token = signup_verified.get_json()["access_token"]
            self.assertTrue(signup_token)

            user_id = signup_verified.get_json()["usuario"]["id"]
            with self._connection() as conn:
                user = conn.execute(
                    "SELECT status FROM app_users WHERE id = %s", (user_id,)
                ).fetchone()
                identity = conn.execute(
                    """SELECT verified_at, identity_value_ciphertext
                       FROM user_identities WHERE user_id = %s""",
                    (user_id,),
                ).fetchone()
                membership = conn.execute(
                    """SELECT t.tenant_type, m.role
                       FROM tenant_memberships AS m
                       JOIN tenants AS t ON t.id = m.tenant_id
                       WHERE m.user_id = %s""",
                    (user_id,),
                ).fetchone()
            self.assertEqual(user[0], "active")
            self.assertIsNotNone(identity[0])
            self.assertNotIn(b"new.user@example.com", bytes(identity[1]))
            self.assertEqual(membership, ("personal", "owner"))
            with self._connection() as conn:
                welcome_balance = conn.execute(
                    """SELECT balance FROM kappa_ai_credit_balances
                       WHERE user_id = %s AND tenant_id = (
                           SELECT tenant_id FROM tenant_memberships WHERE user_id = %s
                       )""",
                    (user_id, user_id),
                ).fetchone()
                welcome_entries = conn.execute(
                    """SELECT COUNT(*) FROM kappa_ai_credit_ledger
                       WHERE user_id = %s AND credits = 15""",
                    (user_id,),
                ).fetchone()[0]
            self.assertEqual(welcome_balance, (15,))
            self.assertEqual(welcome_entries, 1)
            with self._connection() as conn:
                terms = conn.execute(
                    """SELECT policy_version, decision FROM consent_events
                       WHERE user_id = %s AND purpose = 'terms_of_service'""",
                    (user_id,),
                ).fetchone()
                privacy = conn.execute(
                    """SELECT metadata->>'policy_version' FROM audit_events
                       WHERE actor_user_id = %s AND action = 'privacy_notice.acknowledged'""",
                    (user_id,),
                ).fetchone()
            self.assertEqual(terms, ("terms-test-v1", "granted"))
            self.assertEqual(privacy[0], "privacy-test-v1")

            login_requested = self._post(
                client, "/api/v1/auth/login/request", {"email": "new.user@example.com"},
                ip="198.51.100.21",
            )
            otp_outbox_legacy_adapter.run_worker(self._connection)
            self.assertEqual(login_requested.status_code, 202)
            self.assertEqual(len(sent), 2)
            self.assertEqual(sent[1][2], "login")
            login_verified = self._post(
                client,
                "/api/v1/auth/login/verify",
                {
                    "challenge_id": login_requested.get_json()["challenge_id"],
                    "code": sent[1][1],
                },
                ip="198.51.100.21",
            )
            self.assertEqual(login_verified.status_code, 200)
            self.assertNotEqual(login_verified.get_json()["access_token"], signup_token)

    def test_signup_and_login_requests_do_not_disclose_unknown_or_existing_accounts(self):
        sent = []
        env = self._env()
        registered_email = "registered@example.com"
        user_id = uuid.uuid4()
        lookup_hash = identity_lookup.hash_identity_lookup(
            "email", registered_email, env["IDENTITY_LOOKUP_PEPPER"].encode("utf-8")
        )
        ciphertext = Fernet(env["IDENTITY_ENCRYPTION_KEY"].encode("ascii")).encrypt(
            registered_email.encode("utf-8")
        )
        with self._connection() as conn:
            conn.execute("INSERT INTO app_users (id, status) VALUES (%s, 'active')", (user_id,))
            conn.execute(
                """INSERT INTO user_identities
                   (id, user_id, identity_type, identity_lookup_hash,
                    identity_value_ciphertext, verified_at, is_primary)
                   VALUES (%s, %s, 'email', %s, %s, NOW(), TRUE)""",
                (uuid.uuid4(), user_id, lookup_hash, ciphertext),
            )

        def send_email(recipient, code, purpose, expires_minutes=10):
            sent.append((recipient, code, purpose))
            return {"message_id": f"<test-{len(sent)}@mail.example>"}

        client = application.app.test_client()
        with (
            patch.dict(os.environ, env, clear=False),
            patch.object(application, "AUTH_ROUTES_ENABLED", True),
            patch.object(application, "get_db_connection", side_effect=self._connection),
            patch.object(application.email_delivery, "send_otp_email", side_effect=send_email),
        ):
            unknown = self._post(
                client, "/api/v1/auth/login/request", {"email": "unknown@example.com"}
            )
            registered = self._post(
                client, "/api/v1/auth/login/request", {"email": registered_email},
                ip="198.51.100.11",
            )
            import otp_email_outbox_worker
            otp_outbox_legacy_adapter.run_worker(self._connection)
            self.assertEqual(unknown.status_code, registered.status_code)
            self.assertEqual(set(unknown.get_json()), set(registered.get_json()))
            self.assertEqual(unknown.get_json()["status"], "accepted")
            self.assertEqual(registered.get_json()["status"], "accepted")
            self.assertEqual(len(sent), 1)
            self.assertEqual(sent[0][0], registered_email)

    def test_scheduler_purges_expired_pending_accounts_but_keeps_active_accounts(self):
        pending_id = uuid.uuid4()
        active_id = uuid.uuid4()
        with self._connection() as conn:
            conn.execute(
                """INSERT INTO app_users (id, status, created_at)
                   VALUES (%s, 'pending', NOW() - INTERVAL '25 hours')""",
                (pending_id,),
            )
            conn.execute(
                """INSERT INTO app_users (id, status, created_at)
                   VALUES (%s, 'active', NOW() - INTERVAL '25 hours')""",
                (active_id,),
            )
            conn.execute(
                """INSERT INTO user_identities
                   (id, user_id, identity_type, identity_lookup_hash,
                    identity_value_ciphertext, is_primary)
                   VALUES (%s, %s, 'email', %s, %s, TRUE)""",
                (uuid.uuid4(), pending_id, b"p" * 32, b"encrypted-pending"),
            )

        with patch.object(application, "get_db_connection", side_effect=self._connection):
            removed = application.cleanup_expired_pending_signups()

        self.assertEqual(removed, 1)
        with self._connection() as conn:
            self.assertIsNone(
                conn.execute("SELECT id FROM app_users WHERE id = %s", (pending_id,)).fetchone()
            )
            self.assertIsNotNone(
                conn.execute("SELECT id FROM app_users WHERE id = %s", (active_id,)).fetchone()
            )
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) FROM user_identities WHERE user_id = %s",
                    (pending_id,),
                ).fetchone()[0],
                0,
            )

    def test_signup_requires_explicit_terms_and_privacy_notice_acknowledgement(self):
        client = application.app.test_client()
        with (
            patch.dict(os.environ, self._env(), clear=False),
            patch.object(application, "AUTH_ROUTES_ENABLED", True),
            patch.object(application, "get_db_connection", side_effect=self._connection),
        ):
            response = client.post(
                "/api/v1/auth/signup/request",
                json={"email": "person@example.com"},
            )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["status"], "erro")

    def test_routes_fail_closed_when_feature_flag_or_proxy_chain_is_missing(self):
        client = application.app.test_client()
        with patch.object(application, "AUTH_ROUTES_ENABLED", False):
            disabled = client.post(
                "/api/v1/auth/signup/request", json={"email": "person@example.com"}
            )
        self.assertEqual(disabled.status_code, 503)

        with (
            patch.dict(os.environ, self._env(), clear=False),
            patch.object(application, "AUTH_ROUTES_ENABLED", True),
        ):
            missing_proxy = client.post(
                "/api/v1/auth/signup/request",
                json={
                    "email": "person@example.com",
                    "terms_accepted": True,
                    "privacy_notice_acknowledged": True,
                },
                environ_overrides={"REMOTE_ADDR": "10.0.0.1"},
            )
        self.assertEqual(missing_proxy.status_code, 503)

    def test_trusted_proxy_ip_uses_rightmost_configured_hop_count(self):
        with patch.dict(os.environ, {"TRUSTED_PROXY_HOPS": "2", "TRUSTED_PROXY_CIDRS": "10.0.0.0/8"}, clear=False):
            with application.app.test_request_context(
                "/",
                headers={"X-Forwarded-For": "203.0.113.9, 10.0.0.1"},
                environ_overrides={"REMOTE_ADDR": "10.0.0.2"},
            ):
                self.assertEqual(application.trusted_auth_client_ip(), "203.0.113.9")


if __name__ == "__main__":
    unittest.main()
