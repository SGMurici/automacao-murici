"""Route-level PostgreSQL tests for the restricted LinkedIn publication API."""
import os
import base64
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event
import time
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from pathlib import Path

import psycopg
from psycopg import sql
from flask import Flask

import app as application
import identity_core
import linkedin_publications_api as publications_api
from linkedin_publications_api import create_linkedin_publications_blueprint


DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
ROOT = Path(__file__).resolve().parents[1]
API_MIGRATION = ROOT / "migrations" / "0052_linkedin_publication_api_capabilities.sql"
RECONCILIATION_MIGRATION = ROOT / "migrations" / "0054_linkedin_publication_uncertain_reconciliation.sql"
APPROVAL_MIGRATION = ROOT / "migrations" / "0057_linkedin_server_side_editorial_approval.sql"
EDITORIAL_BUDGET_MIGRATION = ROOT / "migrations" / "0066_linkedin_editorial_generation_budget.sql"


class LinkedInScheduleTimestampUnitTests(unittest.TestCase):
    def test_parser_requires_explicit_timezone(self):
        with self.assertRaises(ValueError):
            application.parse_scheduled_for("2026-12-10T14:30:00")

    def test_parser_normalizes_non_utc_offset_to_utc(self):
        parsed = application.parse_scheduled_for("2026-12-10T14:30:00-03:00")
        self.assertEqual(parsed.isoformat(), "2026-12-10T17:30:00+00:00")

    def test_parser_accepts_utc_z_suffix(self):
        parsed = application.parse_scheduled_for("2026-12-10T17:30:00Z")
        self.assertEqual(parsed.isoformat(), "2026-12-10T17:30:00+00:00")


@unittest.skipUnless(DATABASE_URL, "TEST_DATABASE_URL não configurado")
class LinkedInPublicationsApiIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        suffix = uuid.uuid4().hex[:12]
        cls.schema = "linkedin_api_" + suffix
        cls.owner = "kappa_oauth_capability_owner_" + suffix
        cls.executor = "kappa_api_oauth_executor_" + suffix
        cls.worker = "kappa_linkedin_worker_executor_" + suffix
        cls.admin = psycopg.connect(DATABASE_URL, autocommit=True)
        cls.admin.execute("SET statement_timeout='20s'")
        cls.admin.execute("SET lock_timeout='5s'")
        for role in (cls.owner, cls.executor, cls.worker):
            cls.admin.execute(sql.SQL(
                "CREATE ROLE {} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"
            ).format(sql.Identifier(role)))
        cls.admin.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(cls.schema)))
        cls.admin.execute(sql.SQL("GRANT USAGE,CREATE ON SCHEMA {} TO {}").format(
            sql.Identifier(cls.schema), sql.Identifier(cls.owner)
        ))
        cls.admin.execute(sql.SQL("GRANT USAGE ON SCHEMA {} TO {},{}").format(
            sql.Identifier(cls.schema), sql.Identifier(cls.executor), sql.Identifier(cls.worker)
        ))
        with cls.admin.cursor() as cur:
            cur.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(cls.schema)))
            cur.execute("""CREATE TABLE app_users (
                id UUID PRIMARY KEY,status VARCHAR(30) NOT NULL,deleted_at TIMESTAMPTZ
            )""")
            cur.execute("""CREATE TABLE auth_sessions (
                token_hash CHAR(64) PRIMARY KEY,user_id UUID NOT NULL REFERENCES app_users(id),
                authenticated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                revoked_at TIMESTAMPTZ,expires_at TIMESTAMPTZ NOT NULL
            )""")
            cur.execute("""CREATE TABLE tenants (
                id UUID PRIMARY KEY
            )""")
            cur.execute("""CREATE TABLE tenant_memberships (
                user_id UUID NOT NULL REFERENCES app_users(id),tenant_id UUID NOT NULL REFERENCES tenants(id),
                role VARCHAR(20) NOT NULL DEFAULT 'member',status VARCHAR(30) NOT NULL,
                PRIMARY KEY (user_id,tenant_id)
            )""")
            cur.execute("""CREATE TABLE linkedin_publish_queue (
                id BIGSERIAL PRIMARY KEY,tenant_id UUID,
                requested_by_user_id UUID REFERENCES app_users(id),
                client_post_id UUID,content_hash CHAR(64),post_number INTEGER,title TEXT,
                content TEXT NOT NULL,scheduled_for TIMESTAMPTZ NOT NULL,
                status VARCHAR(30) NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,
                reconciliation_required_at TIMESTAMPTZ,published_at TIMESTAMPTZ,
                linkedin_post_id TEXT,last_error_code VARCHAR(80),error_message TEXT,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),linkedin_post_url TEXT
            )""");
            cur.execute("""CREATE TABLE external_connections (
                id UUID PRIMARY KEY,
                user_id UUID NOT NULL REFERENCES app_users(id),
                tenant_id UUID NOT NULL,
                provider VARCHAR(30) NOT NULL,
                external_account_id VARCHAR(255) NOT NULL,
                access_token_ciphertext BYTEA,
                status VARCHAR(40) NOT NULL DEFAULT 'active'
            )""")
            cur.execute("""CREATE UNIQUE INDEX uq_test_linkedin_tenant_client_post
                ON linkedin_publish_queue(tenant_id,client_post_id)
                WHERE tenant_id IS NOT NULL AND client_post_id IS NOT NULL""")
            cur.execute("""CREATE UNIQUE INDEX uq_test_linkedin_tenant_post_number
                ON linkedin_publish_queue(tenant_id,post_number)
                WHERE tenant_id IS NOT NULL AND post_number IS NOT NULL
                  AND status IN ('aguardando_conexao','agendado','processando','publicado','incerto')""")
            cur.execute(sql.SQL("""CREATE FUNCTION {}.kappa_resolve_session_tenant_context(
                p_session_token_hash text,p_tenant_id uuid,p_require_recent_auth boolean DEFAULT false
            ) RETURNS TABLE(user_id uuid,tenant_id uuid,actor_role varchar(20))
            LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
            BEGIN
                IF p_session_token_hash IS NULL OR p_session_token_hash !~ '^[0-9a-f]{{64}}$'
                   OR p_tenant_id IS NULL THEN RETURN; END IF;
                RETURN QUERY
                SELECT s.user_id,m.tenant_id,m.role
                  FROM {}.auth_sessions s
                  JOIN {}.app_users u ON u.id=s.user_id
                  JOIN {}.tenant_memberships m ON m.user_id=s.user_id
                 WHERE s.token_hash=p_session_token_hash::char(64)
                   AND s.revoked_at IS NULL AND s.expires_at>pg_catalog.now()
                   AND u.status='active' AND u.deleted_at IS NULL
                   AND m.tenant_id=p_tenant_id AND m.status='active'
                   AND (NOT p_require_recent_auth OR
                        s.authenticated_at>=pg_catalog.now()-INTERVAL '15 minutes');
            END;
            $fn$""").format(
                sql.Identifier(cls.schema), sql.Identifier(cls.schema),
                sql.Identifier(cls.schema), sql.Identifier(cls.schema),
            ))
        cls.admin.execute(sql.SQL(
            "GRANT SELECT(token_hash,user_id,authenticated_at,expires_at,revoked_at) ON {}.auth_sessions TO {}"
        ).format(sql.Identifier(cls.schema), sql.Identifier(cls.owner)))
        cls.admin.execute(sql.SQL(
            "GRANT SELECT(id,status,deleted_at) ON {}.app_users TO {}"
        ).format(sql.Identifier(cls.schema), sql.Identifier(cls.owner)))
        cls.admin.execute(sql.SQL(
            "GRANT SELECT(tenant_id,user_id,role,status) ON {}.tenant_memberships TO {}"
        ).format(sql.Identifier(cls.schema), sql.Identifier(cls.owner)))
        cls.admin.execute(sql.SQL(
            "ALTER FUNCTION {}.kappa_resolve_session_tenant_context(text,uuid,boolean) OWNER TO {}"
        ).format(sql.Identifier(cls.schema), sql.Identifier(cls.owner)))
        migration = API_MIGRATION.read_text(encoding="utf-8")
        migration = migration.replace("public.", f'"{cls.schema}".')
        migration = migration.replace("kappa_oauth_capability_owner", cls.owner)
        migration = migration.replace("kappa_api_oauth_executor", cls.executor)
        migration = migration.replace("kappa_linkedin_publish_worker_executor", cls.worker)
        cls.admin.execute(migration, prepare=False)
        reconciliation_migration = RECONCILIATION_MIGRATION.read_text(encoding="utf-8")
        reconciliation_migration = reconciliation_migration.replace("public.", f'"{cls.schema}".')
        reconciliation_migration = reconciliation_migration.replace("kappa_oauth_capability_owner", cls.owner)
        reconciliation_migration = reconciliation_migration.replace("kappa_api_oauth_executor", cls.executor)
        reconciliation_migration = reconciliation_migration.replace("kappa_linkedin_publish_worker_executor", cls.worker)
        cls.admin.execute(reconciliation_migration, prepare=False)
        approval_migration = APPROVAL_MIGRATION.read_text(encoding="utf-8")
        approval_migration = approval_migration.replace("public.", f'"{cls.schema}".')
        approval_migration = approval_migration.replace("kappa_oauth_capability_owner", cls.owner)
        approval_migration = approval_migration.replace("kappa_api_oauth_executor", cls.executor)
        approval_migration = approval_migration.replace("kappa_linkedin_publish_worker_executor", cls.worker)
        cls.admin.execute(approval_migration, prepare=False)
        editorial_budget_migration = EDITORIAL_BUDGET_MIGRATION.read_text(encoding="utf-8")
        editorial_budget_migration = editorial_budget_migration.replace("public.", f'"{cls.schema}".')
        editorial_budget_migration = editorial_budget_migration.replace("kappa_oauth_capability_owner", cls.owner)
        editorial_budget_migration = editorial_budget_migration.replace("kappa_api_oauth_executor", cls.executor)
        editorial_budget_migration = editorial_budget_migration.replace("kappa_linkedin_publish_worker_executor", cls.worker)
        cls.admin.execute(editorial_budget_migration, prepare=False)

    @classmethod
    def tearDownClass(cls):
        cls.admin.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(cls.schema)))
        for role in (cls.worker, cls.executor, cls.owner):
            cls.admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))
        cls.admin.close()

    def setUp(self):
        self._hmac_env = patch.dict(os.environ, {"LINKEDIN_ENVELOPE_HMAC_KEY": base64.urlsafe_b64encode(bytes(range(32))).decode("ascii").rstrip("=")})
        self._hmac_env.start()
        self.addCleanup(self._hmac_env.stop)
        self.conn = psycopg.connect(DATABASE_URL)
        self.conn.execute("SET statement_timeout='20s'")
        self.conn.execute("SET lock_timeout='5s'")
        self.conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(self.schema)))
        self.conn.execute("TRUNCATE linkedin_editorial_generation_monthly_budget,linkedin_editorial_generation_reservations,linkedin_publish_queue,auth_sessions,tenant_memberships,tenants,app_users CASCADE")
        self.user_id = uuid.uuid4()
        self.tenant_id = uuid.uuid4()
        self.other_tenant_id = uuid.uuid4()
        self.token = "test-session-token-" + uuid.uuid4().hex + uuid.uuid4().hex
        self.conn.execute(
            "INSERT INTO app_users(id,status,deleted_at) VALUES (%s,'active',NULL)",
            (self.user_id,),
        )
        self.conn.execute(
            "INSERT INTO auth_sessions(token_hash,user_id,revoked_at,expires_at) VALUES (%s,%s,NULL,NOW()+INTERVAL '1 day')",
            (identity_core.hash_session_token(self.token), self.user_id),
        )
        self.conn.execute(
            "INSERT INTO tenants(id) VALUES (%s),(%s)",
            (self.tenant_id, self.other_tenant_id),
        )
        self.conn.execute(
            "INSERT INTO tenant_memberships(user_id,tenant_id,status) VALUES (%s,%s,'active')",
            (self.user_id, self.tenant_id),
        )
        self.conn.commit()

        def test_connection():
            connection = psycopg.connect(DATABASE_URL)
            connection.execute("SET statement_timeout='20s'")
            connection.execute("SET lock_timeout='15s'")
            connection.execute("SET application_name='kappa_linkedin_api_test'")
            connection.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(self.schema)))
            connection.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
            return connection

        self.test_app = Flask("linkedin-publications-api-test")
        self.test_app.register_blueprint(
            create_linkedin_publications_blueprint(
                test_connection, application.parse_scheduled_for,
                application.safe_error_response, capability_schema=self.schema,
            )
        )
        self.client = self.test_app.test_client()
        self.client_post_id = str(uuid.uuid4())
        self.payload = {
            "tenant_id": str(self.tenant_id),
            "client_post_id": self.client_post_id,
            "post_number": None,
            "title": "Post de teste",
            "content": "Texto de publicação textual para validar a fila.",
            "visibility": "PUBLIC",
            "scheduled_for": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
        }
        self.headers = {
            "Authorization": "Bearer " + self.token,
            "X-Tenant-ID": str(self.tenant_id),
        }

    def _post_publication(self, client, json, headers=None):
        approval = client.post(
            "/api/v1/linkedin/publications/approvals", json=json, headers=headers
        )
        if approval.status_code != 201:
            return approval
        approval_data = approval.get_json()
        approved_payload = dict(json, approval_id=approval_data["approval_id"], envelope_signature=approval_data["envelope_signature"])
        return client.post(
            "/api/v1/linkedin/publications", json=approved_payload, headers=headers
        )

    def tearDown(self):
        self.conn.rollback()
        self.conn.close()

    def test_approval_requires_explicit_public_visibility(self):
        for invalid_visibility in (None, "CONNECTIONS", ""):
            payload = dict(self.payload)
            if invalid_visibility is None:
                payload.pop("visibility", None)
            else:
                payload["visibility"] = invalid_visibility
            response = self.client.post(
                "/api/v1/linkedin/publications/approvals", json=payload, headers=self.headers
            )
            self.assertEqual(response.status_code, 400)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM linkedin_publication_approvals").fetchone()[0], 0)

    def test_approval_ticket_is_bound_to_explicit_visibility(self):
        approval = self.client.post(
            "/api/v1/linkedin/publications/approvals", json=self.payload, headers=self.headers
        )
        self.assertEqual(approval.status_code, 201)
        changed = dict(self.payload, visibility="CONNECTIONS", approval_id=approval.get_json()["approval_id"])
        response = self.client.post(
            "/api/v1/linkedin/publications", json=changed, headers=self.headers
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM linkedin_publish_queue").fetchone()[0], 0)

    def test_approval_returns_server_hmac_and_tampered_envelope_is_rejected(self):
        approval = self.client.post(
            "/api/v1/linkedin/publications/approvals", json=self.payload, headers=self.headers
        )
        self.assertEqual(approval.status_code, 201)
        approval_data = approval.get_json()
        self.assertEqual(approval_data["envelope_version"], 1)
        self.assertRegex(approval_data["envelope_signature"], r"^v1:[0-9a-f]{64}$")

        approved_payload = dict(
            self.payload,
            approval_id=approval_data["approval_id"],
            envelope_signature=approval_data["envelope_signature"],
        )
        tampered = dict(approved_payload, content="Texto adulterado após a aprovação.")
        response = self.client.post(
            "/api/v1/linkedin/publications", json=tampered, headers=self.headers
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            self.conn.execute("SELECT count(*) FROM linkedin_publish_queue").fetchone()[0],
            0,
        )

    def test_approval_fails_closed_when_backend_hmac_key_is_missing(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("LINKEDIN_ENVELOPE_HMAC_KEY", None)
            response = self.client.post(
                "/api/v1/linkedin/publications/approvals",
                json=self.payload,
                headers=self.headers,
            )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            self.conn.execute("SELECT count(*) FROM linkedin_publish_queue").fetchone()[0],
            0,
        )

    def test_create_rejects_missing_server_approval_ticket(self):
        response = self.client.post(
            "/api/v1/linkedin/publications", json=self.payload, headers=self.headers
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            self.conn.execute("SELECT count(*) FROM linkedin_publish_queue").fetchone()[0],
            0,
        )

    def test_server_approval_ticket_is_bound_to_payload_and_replay_is_idempotent(self):
        approval = self.client.post(
            "/api/v1/linkedin/publications/approvals",
            json=self.payload,
            headers=self.headers,
        )
        self.assertEqual(approval.status_code, 201)
        approval_data = approval.get_json()
        approval_id = approval_data["approval_id"]
        approved_payload = dict(self.payload, approval_id=approval_id, envelope_signature=approval_data["envelope_signature"])

        first = self.client.post(
            "/api/v1/linkedin/publications", json=approved_payload, headers=self.headers
        )
        replay = self.client.post(
            "/api/v1/linkedin/publications", json=approved_payload, headers=self.headers
        )
        changed = dict(approved_payload, content="Conte?do alterado ap?s aprova??o expl?cita.")
        mismatch = self.client.post(
            "/api/v1/linkedin/publications", json=changed, headers=self.headers
        )
        self.assertEqual(first.status_code, 201)
        self.assertEqual(replay.status_code, 200)
        self.assertEqual(first.get_json()["queue_id"], replay.get_json()["queue_id"])
        self.assertEqual(mismatch.status_code, 403)
        approval_state = self.conn.execute(
            "SELECT consumed_at,revoked_at FROM linkedin_publication_approvals WHERE approval_id=%s",
            (approval_id,),
        ).fetchone()
        self.assertIsNotNone(approval_state[0])
        self.assertIsNone(approval_state[1])

    def test_server_approval_ticket_cannot_be_replayed_by_another_member(self):
        approval = self.client.post(
            "/api/v1/linkedin/publications/approvals",
            json=self.payload,
            headers=self.headers,
        )
        self.assertEqual(approval.status_code, 201)
        other_user = uuid.uuid4()
        other_token = "approval-other-user-" + uuid.uuid4().hex
        self.conn.execute(
            "INSERT INTO app_users(id,status,deleted_at) VALUES (%s,'active',NULL)",
            (other_user,),
        )
        self.conn.execute(
            "INSERT INTO auth_sessions(token_hash,user_id,revoked_at,expires_at) VALUES (%s,%s,NULL,NOW()+INTERVAL '1 day')",
            (identity_core.hash_session_token(other_token), other_user),
        )
        self.conn.execute(
            "INSERT INTO tenant_memberships(user_id,tenant_id,status) VALUES (%s,%s,'active')",
            (other_user, self.tenant_id),
        )
        self.conn.commit()
        other_headers = {"Authorization": "Bearer " + other_token, "X-Tenant-ID": str(self.tenant_id)}
        approval_data = approval.get_json()
        payload = dict(self.payload, approval_id=approval_data["approval_id"], envelope_signature=approval_data["envelope_signature"])
        response = self.client.post(
            "/api/v1/linkedin/publications", json=payload, headers=other_headers
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM linkedin_publish_queue").fetchone()[0], 0)

    def test_expired_server_approval_ticket_is_rejected(self):
        approval = self.client.post(
            "/api/v1/linkedin/publications/approvals", json=self.payload, headers=self.headers
        )
        self.assertEqual(approval.status_code, 201)
        approval_id = approval.get_json()["approval_id"]
        self.conn.execute(
            "UPDATE linkedin_publication_approvals SET created_at=NOW()-INTERVAL '2 seconds',expires_at=NOW()-INTERVAL '1 second' WHERE approval_id=%s",
            (approval_id,),
        )
        self.conn.commit()
        response = self.client.post(
            "/api/v1/linkedin/publications",
            json=dict(self.payload, approval_id=approval_id, envelope_signature=approval.get_json()["envelope_signature"]),
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 409)

    def test_create_is_idempotent_for_same_tenant_and_payload(self):
        first = self._post_publication(self.client, json=self.payload, headers=self.headers)
        second = self._post_publication(self.client, json=self.payload, headers=self.headers)
        self.assertEqual(first.status_code, 201)
        self.assertTrue(first.get_json()["created"])
        self.assertEqual(second.status_code, 200)
        self.assertFalse(second.get_json()["created"])
        self.assertEqual(first.get_json()["queue_id"], second.get_json()["queue_id"])

    def test_approval_retry_waiting_on_queue_consumption_returns_same_ticket(self):
        approval = self.client.post(
            "/api/v1/linkedin/publications/approvals",
            json=self.payload,
            headers=self.headers,
        )
        self.assertEqual(approval.status_code, 201)
        approval_id = approval.get_json()["approval_id"]
        approval_uuid = uuid.UUID(approval_id)
        content_hash = self.conn.execute(
            "SELECT content_hash FROM linkedin_publication_approvals WHERE approval_id=%s",
            (approval_uuid,),
        ).fetchone()[0]

        queue_connection = psycopg.connect(DATABASE_URL)
        queue_connection.execute("SET statement_timeout='20s'")
        queue_connection.execute("SET lock_timeout='5s'")
        queue_connection.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(self.schema)))
        queue_connection.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
        scheduled_for = datetime.fromisoformat(self.payload["scheduled_for"])
        created = queue_connection.execute(sql.SQL("""
            SELECT * FROM {}.kappa_create_linkedin_publication_for_session(
                %s,%s,%s,%s,%s,%s,%s,%s,%s
            )
        """).format(sql.Identifier(self.schema)), (
            identity_core.hash_session_token(self.token), self.tenant_id,
            uuid.UUID(self.client_post_id), content_hash, None,
            self.payload["title"], self.payload["content"], scheduled_for,
            approval_uuid,
        )).fetchone()
        self.assertTrue(created[2])
        self.assertFalse(queue_connection.autocommit)
        queue_connection.execute("RESET ROLE")
        consumed_at = queue_connection.execute(
            "SELECT consumed_at FROM linkedin_publication_approvals WHERE approval_id=%s",
            (approval_uuid,),
        ).fetchone()[0]
        self.assertIsNotNone(consumed_at)

        started = Event()
        def retry_approval():
            connection = psycopg.connect(DATABASE_URL)
            try:
                connection.execute("SET statement_timeout='20s'")
                connection.execute("SET lock_timeout='15s'")
                connection.execute("SET application_name='kappa_linkedin_approval_retry_test'")
                connection.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(self.schema)))
                connection.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(self.executor)))
                started.set()
                row = connection.execute(sql.SQL("""
                    SELECT authorized,approval_id,expires_at
                      FROM {}.kappa_create_linkedin_publication_approval_for_session(%s,%s,%s,%s)
                """).format(sql.Identifier(self.schema)), (
                    identity_core.hash_session_token(self.token), self.tenant_id,
                    uuid.UUID(self.client_post_id), content_hash,
                )).fetchone()
                connection.commit()
                return row
            finally:
                connection.close()

        try:
            with ThreadPoolExecutor(max_workers=1) as executor:
                future = executor.submit(retry_approval)
                self.assertTrue(started.wait(timeout=3))
                deadline = time.monotonic() + 10
                observed_lock_wait = False
                while time.monotonic() < deadline:
                    activity = self.conn.execute("""
                        SELECT state,wait_event_type,wait_event,query,
                               pg_catalog.pg_blocking_pids(pid)
                          FROM pg_stat_activity
                         WHERE application_name='kappa_linkedin_approval_retry_test'
                         ORDER BY backend_start DESC
                         LIMIT 3
                    """).fetchall()
                    if any(row[0] == 'active' and row[1] == 'Lock' and row[4] for row in activity):
                        observed_lock_wait = True
                        break
                    time.sleep(0.05)
                self.assertTrue(
                    observed_lock_wait,
                    f"retry must wait on the in-flight ticket consumption; activity={activity}; future_done={future.done()}",
                )
                queue_connection.commit()
                retried = future.result(timeout=10)
            self.assertTrue(retried[0])
            self.assertEqual(str(retried[1]), approval_id)
            self.assertEqual(
                self.conn.execute(
                    "SELECT count(*) FROM linkedin_publication_approvals WHERE client_post_id=%s AND content_hash=%s",
                    (uuid.UUID(self.client_post_id), content_hash),
                ).fetchone()[0],
                1,
            )
            self.assertEqual(
                self.conn.execute("SELECT count(*) FROM linkedin_publish_queue").fetchone()[0],
                1,
            )
        finally:
            queue_connection.rollback()
            queue_connection.close()

    def test_concurrent_duplicate_requests_create_exactly_one_queue_row(self):
        barrier = Barrier(2)

        def submit():
            with self.test_app.test_client() as client:
                barrier.wait(timeout=5)
                return self._post_publication(client,
                    json=self.payload,
                    headers=self.headers,
                )

        with ThreadPoolExecutor(max_workers=2) as pool:
            first_future = pool.submit(submit)
            second_future = pool.submit(submit)
            responses = [first_future.result(timeout=15), second_future.result(timeout=15)]

        self.assertEqual(sorted(response.status_code for response in responses), [200, 201])
        queue_ids = {response.get_json()["queue_id"] for response in responses}
        self.assertEqual(len(queue_ids), 1)
        row_count = self.conn.execute(
            "SELECT count(*) FROM linkedin_publish_queue WHERE tenant_id=%s AND client_post_id=%s",
            (self.tenant_id, self.client_post_id),
        ).fetchone()[0]
        self.assertEqual(row_count, 1)

    def test_changed_payload_and_cross_member_replay_return_conflict(self):
        first = self._post_publication(self.client, json=self.payload, headers=self.headers)
        changed = dict(self.payload, content="Texto alterado para o mesmo identificador.")
        second = self._post_publication(self.client, json=changed, headers=self.headers)
        self.assertEqual(first.status_code, 201)
        self.assertEqual(second.status_code, 409)

        other_user = uuid.uuid4()
        other_token = "other-session-token-" + uuid.uuid4().hex + uuid.uuid4().hex
        self.conn.execute("INSERT INTO app_users(id,status,deleted_at) VALUES (%s,'active',NULL)", (other_user,))
        self.conn.execute(
            "INSERT INTO auth_sessions(token_hash,user_id,revoked_at,expires_at) VALUES (%s,%s,NULL,NOW()+INTERVAL '1 day')",
            (identity_core.hash_session_token(other_token), other_user),
        )
        self.conn.execute(
            "INSERT INTO tenant_memberships(user_id,tenant_id,status) VALUES (%s,%s,'active')",
            (other_user, self.tenant_id),
        )
        self.conn.commit()
        other_headers = {
            "Authorization": "Bearer " + other_token,
            "X-Tenant-ID": str(self.tenant_id),
        }
        replay = self._post_publication(self.client, json=self.payload, headers=other_headers)
        self.assertEqual(replay.status_code, 409)

    def test_create_rejects_body_tenant_different_from_authenticated_header(self):
        payload = dict(self.payload, tenant_id=str(self.other_tenant_id))
        response = self._post_publication(self.client, json=payload, headers=self.headers
        )
        self.assertEqual(response.status_code, 403)
        count = self.conn.execute(
            "SELECT count(*) FROM linkedin_publish_queue"
        ).fetchone()[0]
        self.assertEqual(count, 0)

    def test_list_rejects_query_tenant_different_from_authenticated_header(self):
        response = self.client.get(
            "/api/v1/linkedin/publications?tenant_id=" + str(self.other_tenant_id),
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 403)

    def test_other_tenant_cannot_use_the_same_bearer_session(self):
        payload = dict(self.payload, tenant_id=str(self.other_tenant_id))
        headers = dict(self.headers, **{"X-Tenant-ID": str(self.other_tenant_id)})
        response = self._post_publication(self.client, json=payload, headers=headers)
        self.assertEqual(response.status_code, 401)

    def test_list_returns_only_the_authenticated_users_queue_within_tenant(self):
        created = self._post_publication(self.client, json=self.payload, headers=self.headers)
        self.assertEqual(created.status_code, 201)
        other_user = uuid.uuid4()
        other_token = "other-list-session-" + uuid.uuid4().hex + uuid.uuid4().hex
        other_client_post_id = uuid.uuid4()
        self.conn.execute("INSERT INTO app_users(id,status,deleted_at) VALUES (%s,'active',NULL)", (other_user,))
        self.conn.execute(
            "INSERT INTO auth_sessions(token_hash,user_id,revoked_at,expires_at) VALUES (%s,%s,NULL,NOW()+INTERVAL '1 day')",
            (identity_core.hash_session_token(other_token), other_user),
        )
        self.conn.execute(
            "INSERT INTO tenant_memberships(user_id,tenant_id,status) VALUES (%s,%s,'active')",
            (other_user, self.tenant_id),
        )
        self.conn.execute(
            """INSERT INTO linkedin_publish_queue
               (tenant_id,requested_by_user_id,client_post_id,content_hash,content,scheduled_for,status)
               VALUES (%s,%s,%s,%s,'Other member post',NOW()+INTERVAL '1 day','aguardando_conexao')""",
            (self.tenant_id, other_user, other_client_post_id, "1" * 64),
        )
        self.conn.execute(
            """INSERT INTO linkedin_publish_queue
               (tenant_id,requested_by_user_id,client_post_id,content_hash,content,scheduled_for,status)
               VALUES (%s,%s,%s,%s,'Other tenant post',NOW()+INTERVAL '1 day','aguardando_conexao')""",
            (self.other_tenant_id, self.user_id, uuid.uuid4(), "0" * 64),
        )
        self.conn.commit()
        response = self.client.get(
            "/api/v1/linkedin/publications?tenant_id=" + str(self.tenant_id),
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 200)
        items = response.get_json()["itens"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["client_post_id"], self.client_post_id)
        self.assertEqual(items[0]["queue_id"], created.get_json()["queue_id"])

        other_headers = {
            "Authorization": "Bearer " + other_token,
            "X-Tenant-ID": str(self.tenant_id),
        }
        other_response = self.client.get("/api/v1/linkedin/publications", headers=other_headers)
        self.assertEqual(other_response.status_code, 200)
        other_items = other_response.get_json()["itens"]
        self.assertEqual(len(other_items), 1)
        self.assertEqual(other_items[0]["client_post_id"], str(other_client_post_id))

    def test_post_number_uniqueness_is_tenant_scoped(self):
        first_payload = dict(self.payload, post_number=73)
        first = self._post_publication(self.client, json=first_payload, headers=self.headers
        )
        self.assertEqual(first.status_code, 201)

        same_tenant_different_post = dict(
            first_payload, client_post_id=str(uuid.uuid4())
        )
        conflict = self._post_publication(self.client,
            json=same_tenant_different_post,
            headers=self.headers,
        )
        self.assertEqual(conflict.status_code, 409)

        self.conn.execute(
            "INSERT INTO tenant_memberships(user_id,tenant_id,status) VALUES (%s,%s,'active')",
            (self.user_id, self.other_tenant_id),
        )
        self.conn.commit()
        other_tenant_payload = dict(
            first_payload,
            tenant_id=str(self.other_tenant_id),
            client_post_id=str(uuid.uuid4()),
        )
        other_tenant_headers = dict(
            self.headers, **{"X-Tenant-ID": str(self.other_tenant_id)}
        )
        other_tenant = self._post_publication(self.client,
            json=other_tenant_payload,
            headers=other_tenant_headers,
        )
        self.assertEqual(other_tenant.status_code, 201)
        self.assertNotEqual(
            first.get_json()["queue_id"], other_tenant.get_json()["queue_id"]
        )

    def test_concurrent_duplicate_post_number_has_one_winner_per_tenant(self):
        barrier = Barrier(2)

        def submit(client_post_id):
            payload = dict(self.payload, client_post_id=client_post_id, post_number=91)
            with self.test_app.test_client() as client:
                barrier.wait(timeout=5)
                return self._post_publication(client,
                    json=payload,
                    headers=self.headers,
                )

        with ThreadPoolExecutor(max_workers=2) as pool:
            first_future = pool.submit(submit, str(uuid.uuid4()))
            second_future = pool.submit(submit, str(uuid.uuid4()))
            responses = [first_future.result(timeout=15), second_future.result(timeout=15)]

        self.assertEqual(sorted(response.status_code for response in responses), [201, 409])
        count = self.conn.execute(
            "SELECT count(*) FROM linkedin_publish_queue WHERE tenant_id=%s AND post_number=91",
            (self.tenant_id,),
        ).fetchone()[0]
        self.assertEqual(count, 1)

    def test_same_client_post_id_is_independent_across_tenants(self):
        first = self._post_publication(self.client, json=self.payload, headers=self.headers
        )
        self.assertEqual(first.status_code, 201)
        self.conn.execute(
            "INSERT INTO tenant_memberships(user_id,tenant_id,status) VALUES (%s,%s,'active')",
            (self.user_id, self.other_tenant_id),
        )
        self.conn.commit()
        second_payload = dict(self.payload, tenant_id=str(self.other_tenant_id))
        second_headers = dict(
            self.headers, **{"X-Tenant-ID": str(self.other_tenant_id)}
        )
        second = self._post_publication(self.client,
            json=second_payload,
            headers=second_headers,
        )
        self.assertEqual(second.status_code, 201)
        self.assertNotEqual(
            first.get_json()["queue_id"], second.get_json()["queue_id"]
        )

    def test_create_rejects_post_number_outside_postgresql_integer_range(self):
        for invalid_number in (0, -1, 2147483648, True, "7"):
            with self.subTest(post_number=invalid_number):
                payload = dict(self.payload, post_number=invalid_number)
                response = self._post_publication(self.client, json=payload, headers=self.headers
                )
                self.assertEqual(response.status_code, 400)
        valid = dict(self.payload, post_number=2147483647)
        response = self._post_publication(self.client, json=valid, headers=self.headers
        )
        self.assertEqual(response.status_code, 201)

    def test_queue_and_reconciliation_responses_are_never_cacheable(self):
        responses = (
            self._post_publication(self.client, json={}, headers=None),
            self.client.get("/api/v1/linkedin/publications"),
            self.client.post("/api/v1/linkedin/publications/1/reconciliation", json={}),
        )
        for response in responses:
            with self.subTest(path=response.request.path):
                self.assertEqual(response.headers.get("Cache-Control"), "no-store")
                self.assertEqual(response.headers.get("Pragma"), "no-cache")
                self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")

    def test_create_rejects_scheduled_for_without_explicit_timezone(self):
        payload = dict(
            self.payload,
            scheduled_for=(datetime.now(timezone.utc) + timedelta(days=1))
                .replace(tzinfo=None).isoformat(),
        )
        response = self._post_publication(self.client, json=payload, headers=self.headers
        )
        self.assertEqual(response.status_code, 400)

    def test_create_rejects_scheduled_for_in_the_past(self):
        payload = dict(
            self.payload,
            scheduled_for=(datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),
        )
        response = self._post_publication(self.client, json=payload, headers=self.headers
        )
        self.assertEqual(response.status_code, 400)

    def test_missing_bearer_is_rejected(self):
        response = self.client.get(
            "/api/v1/linkedin/publications",
            headers={"X-Tenant-ID": str(self.tenant_id)},
        )
        self.assertEqual(response.status_code, 401)


    def _insert_uncertain_publication(self):
        return self.conn.execute("""
            INSERT INTO linkedin_publish_queue
                (tenant_id,requested_by_user_id,content,scheduled_for,status,
                 attempts,reconciliation_required_at,last_error_code,error_message)
            VALUES (%s,%s,'Ambiguous approved post',NOW()-INTERVAL '1 minute',
                    'incerto',1,NOW(),'linkedin_network_outcome_unknown',
                    'linkedin_network_outcome_unknown')
            RETURNING id
        """,(self.tenant_id,self.user_id)).fetchone()[0]

    def test_reconciliation_endpoint_confirms_published_and_rejects_replay(self):
        queue_id=self._insert_uncertain_publication()
        self.conn.commit()
        payload={
            "decision":"confirm_published",
            "linkedin_post_id":"urn:li:share:route-test",
            "linkedin_post_url":"https://www.linkedin.com/feed/update/urn:li:share:route-test",
            "evidence_note":"Post verificado no perfil do titular da conta",
        }
        response=self.client.post(
            f"/api/v1/linkedin/publications/{queue_id}/reconciliation",
            json=payload,headers=self.headers,
        )
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.get_json()["queue_status"],"publicado")
        replay=self.client.post(
            f"/api/v1/linkedin/publications/{queue_id}/reconciliation",
            json=payload,headers=self.headers,
        )
        self.assertEqual(replay.status_code,409)

    def test_concurrent_reconciliation_resolves_once_and_writes_one_audit_row(self):
        queue_id = self._insert_uncertain_publication()
        self.conn.commit()
        barrier = Barrier(2)
        payload = {
            "decision": "confirm_published",
            "linkedin_post_id": "urn:li:share:concurrent-reconciliation",
            "linkedin_post_url": "https://www.linkedin.com/feed/update/urn:li:share:concurrent-reconciliation",
            "evidence_note": "Publicação confirmada em verificação concorrente",
        }

        def resolve():
            with self.test_app.test_client() as client:
                barrier.wait(timeout=5)
                return client.post(
                    f"/api/v1/linkedin/publications/{queue_id}/reconciliation",
                    json=payload,
                    headers=self.headers,
                )

        with ThreadPoolExecutor(max_workers=2) as pool:
            first_future = pool.submit(resolve)
            second_future = pool.submit(resolve)
            responses = [first_future.result(timeout=15), second_future.result(timeout=15)]

        self.assertEqual(sorted(response.status_code for response in responses), [200, 409])
        audit_count = self.conn.execute(
            "SELECT count(*) FROM linkedin_publication_reconciliation_audit WHERE queue_id=%s",
            (queue_id,),
        ).fetchone()[0]
        self.assertEqual(audit_count, 1)
        status = self.conn.execute(
            "SELECT status FROM linkedin_publish_queue WHERE id=%s",
            (queue_id,),
        ).fetchone()[0]
        self.assertEqual(status, "publicado")

    def test_reconciliation_endpoint_closes_without_requeue(self):
        queue_id=self._insert_uncertain_publication()
        self.conn.commit()
        response=self.client.post(
            f"/api/v1/linkedin/publications/{queue_id}/reconciliation",
            json={
                "decision":"close_not_published",
                "evidence_note":"Perfil conferido; nenhuma publicação encontrada",
            },headers=self.headers,
        )
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.get_json()["queue_status"],"falhou")
        state=self.conn.execute(
            "SELECT status,reconciliation_required_at FROM linkedin_publish_queue WHERE id=%s",
            (queue_id,),
        ).fetchone()
        self.assertEqual(state[0],"falhou")
        self.assertIsNone(state[1])

    def test_reconciliation_endpoint_rejects_linkedin_url_without_post_path_identifier(self):
        queue_id=self._insert_uncertain_publication()
        self.conn.commit()
        for url in (
            "https://linkedin.com/feed/update/",
            "https://linkedin.com/posts/",
            "https://linkedin.com/feed/update//urn:li:share:123",
            "https://linkedin.com/feed/update/../other",
            "https://linkedin.com/posts/./other",
        ):
            response=self.client.post(
                f"/api/v1/linkedin/publications/{queue_id}/reconciliation",
                json={
                    "decision":"confirm_published",
                    "linkedin_post_id":"urn:li:share:route-test",
                    "linkedin_post_url":url,
                    "evidence_note":"URL sem identificador de post não é válida",
                },headers=self.headers,
            )
            self.assertEqual(response.status_code,400,url)

    def test_reconciliation_endpoint_requires_post_id_to_match_canonical_url(self):
        queue_id=self._insert_uncertain_publication()
        self.conn.commit()
        for post_id, post_url in (
            ("urn:li:share:other", "https://www.linkedin.com/feed/update/urn:li:share:route-test"),
            ("urn:li:share:route-test", "https://www.linkedin.com/feed/update/urn%3Ali%3Ashare%3Aother"),
            ("urn:li:share:route-test", "https://www.linkedin.com/feed/update/urn:li:share:route-test?redirect=elsewhere"),
            ("urn:li:share:route-test", "https://www.linkedin.com/feed/update/urn:li:share:route-test#fragment"),
        ):
            with self.subTest(post_id=post_id, post_url=post_url):
                response=self.client.post(
                    f"/api/v1/linkedin/publications/{queue_id}/reconciliation",
                    json={
                        "decision":"confirm_published",
                        "linkedin_post_id":post_id,
                        "linkedin_post_url":post_url,
                        "evidence_note":"Post e identificador devem corresponder exatamente",
                    },
                    headers=self.headers,
                )
                self.assertEqual(response.status_code,400)

    def test_reconciliation_endpoint_rejects_insecure_or_credentialed_linkedin_urls(self):
        queue_id = self._insert_uncertain_publication()
        self.conn.commit()
        for url in (
            "http://linkedin.com/feed/update/urn:li:share:123",
            "https://user@linkedin.com/feed/update/urn:li:share:123",
            "https://user:password@linkedin.com/feed/update/urn:li:share:123",
            "https://linkedin.com:444/feed/update/urn:li:share:123",
        ):
            with self.subTest(url=url):
                response = self.client.post(
                    f"/api/v1/linkedin/publications/{queue_id}/reconciliation",
                    json={
                        "decision": "confirm_published",
                        "linkedin_post_id": "urn:li:share:123",
                        "linkedin_post_url": url,
                        "evidence_note": "URL deve usar origem segura e oficial",
                    },
                    headers=self.headers,
                )
                self.assertEqual(response.status_code, 400)

    def test_reconciliation_endpoint_rejects_non_linkedin_url(self):
        queue_id=self._insert_uncertain_publication()
        self.conn.commit()
        response=self.client.post(
            f"/api/v1/linkedin/publications/{queue_id}/reconciliation",
            json={
                "decision":"confirm_published",
                "linkedin_post_id":"urn:li:share:route-test",
                "linkedin_post_url":"https://linkedin.com.attacker.example/post",
                "evidence_note":"URL suspeita não deve ser aceita",
            },headers=self.headers,
        )
        self.assertEqual(response.status_code,400)



    def test_editorial_generation_budget_tables_are_capability_only(self):
        for table in (
            "linkedin_editorial_generation_monthly_budget",
            "linkedin_editorial_generation_reservations",
        ):
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                allowed = self.conn.execute(
                    "SELECT has_table_privilege(%s,%s,%s)",
                    (self.executor, f"{self.schema}.{table}", privilege),
                ).fetchone()[0]
                self.assertFalse(allowed, f"API executor unexpectedly has {privilege} on {table}")

        for name, signature in (
            ("kappa_reserve_linkedin_editorial_generation_for_session", "text,uuid,uuid,integer,integer,text"),
            ("kappa_finalize_linkedin_editorial_generation_for_session", "text,uuid,uuid,text,text,integer,integer,integer"),
        ):
            function_name = f"{self.schema}.{name}({signature})"
            self.assertTrue(self.conn.execute(
                "SELECT has_function_privilege(%s,%s,'EXECUTE')",
                (self.executor,function_name),
            ).fetchone()[0])
            self.assertFalse(self.conn.execute(
                "SELECT has_function_privilege(%s,%s,'EXECUTE')",
                (self.worker,function_name),
            ).fetchone()[0])
            security = self.conn.execute("""
                SELECT pg_catalog.pg_get_userbyid(p.proowner),p.prosecdef,
                       COALESCE(p.proconfig,ARRAY[]::text[])
                  FROM pg_catalog.pg_proc p
                 WHERE p.oid=%s::regprocedure
            """,(function_name,)).fetchone()
            self.assertEqual(security[0],self.owner)
            self.assertTrue(security[1])
            self.assertIn("search_path=pg_catalog",security[2])

    def _editorial_payload(self, request_id=None):
        return {
            "client_request_id": request_id or str(uuid.uuid4()),
            "prompt": "Crie conteúdo educativo com base no contexto profissional selecionado.",
            "posts_per_week": 2,
            "evidence_ids": ["certificate-excel-001"],
            "ai_processing_consent": True,
            "ai_processing_consent_version": "linkedin-editorial-openai-2026-12-16",
        }

    def test_editorial_generation_requires_feature_flag_and_explicit_consent(self):
        payload = self._editorial_payload()
        with patch.dict(os.environ, {
            "OPENAI_EDITORIAL_ENABLED": "false",
            "OPENAI_API_KEY": "test-key",
        }, clear=False):
            disabled = self.client.post(
                "/api/v1/linkedin/editorial/drafts", json=payload, headers=self.headers
            )
        self.assertEqual(disabled.status_code, 503)

        payload["ai_processing_consent"] = False
        with patch.dict(os.environ, {
            "OPENAI_EDITORIAL_ENABLED": "true",
            "OPENAI_API_KEY": "test-key",
        }, clear=False):
            no_consent = self.client.post(
                "/api/v1/linkedin/editorial/drafts", json=payload, headers=self.headers
            )
        self.assertEqual(no_consent.status_code, 400)
        self.assertEqual(
            self.conn.execute("SELECT count(*) FROM linkedin_editorial_generation_reservations").fetchone()[0],
            0,
        )

    def test_editorial_generation_is_budgeted_idempotent_and_returns_review_only_drafts(self):
        payload = self._editorial_payload()
        generated = {
            "model": "gpt-6-luna",
            "drafts": [
                {
                    "sequence": 1,
                    "topic": "Gestão de estoques",
                    "hook": "O estoque também revela decisões de gestão.",
                    "body": "Conteúdo educativo sobre acuracidade de estoque.",
                    "image_prompt": "Armazém organizado, sem texto legível.",
                    "personal_claims": [],
                    "editorial_status": "Rascunho",
                },
                {
                    "sequence": 2,
                    "topic": "Indicadores logísticos",
                    "hook": "Um indicador só é útil quando orienta uma decisão.",
                    "body": "Conteúdo educativo sobre indicadores de distribuição.",
                    "image_prompt": "Painel logístico conceitual, sem texto legível.",
                    "personal_claims": [],
                    "editorial_status": "Rascunho",
                },
            ],
            "usage": {"input_tokens": 1000, "output_tokens": 800, "total_tokens": 1800},
            "provider_response_id": "must-not-be-returned",
            "stored_by_provider": False,
        }
        with patch.dict(os.environ, {
            "OPENAI_EDITORIAL_ENABLED": "true",
            "OPENAI_API_KEY": "test-key",
            "OPENAI_EDITORIAL_MODEL": "gpt-6-luna",
            "OPENAI_EDITORIAL_MONTHLY_REQUEST_LIMIT": "1",
        }, clear=False), patch.object(
            publications_api.linkedin_editorial_ai, "generate_weekly_drafts", return_value=generated
        ) as generate:
            first = self.client.post(
                "/api/v1/linkedin/editorial/drafts", json=payload, headers=self.headers
            )
            duplicate = self.client.post(
                "/api/v1/linkedin/editorial/drafts", json=payload, headers=self.headers
            )
            second_payload = self._editorial_payload()
            second = self.client.post(
                "/api/v1/linkedin/editorial/drafts", json=second_payload, headers=self.headers
            )

        self.assertEqual(first.status_code, 200)
        response_body = first.get_json()
        self.assertTrue(response_body["requires_human_review"])
        self.assertFalse(response_body["automatically_approved"])
        self.assertFalse(response_body["automatically_scheduled"])
        self.assertFalse(response_body["automatically_published"])
        self.assertFalse(response_body["provider_application_state_storage"])
        self.assertTrue(response_body["provider_abuse_monitoring_retention_may_apply"])
        self.assertEqual(response_body["editorial_status"], "Rascunho")
        self.assertNotIn("provider_response_id", response_body)
        self.assertEqual(len(response_body["drafts"]), 2)
        self.assertEqual(duplicate.status_code, 409)
        self.assertEqual(second.status_code, 429)
        self.assertEqual(generate.call_count, 1)
        self.assertEqual(generate.call_args.args[0], payload["prompt"])
        self.assertEqual(generate.call_args.args[1], 2)
        self.assertEqual(generate.call_args.args[2], ["certificate-excel-001"])

        self.conn.commit()
        reservation = self.conn.execute(
            "SELECT status,consent_version,model,input_tokens,output_tokens,total_tokens "
            "FROM linkedin_editorial_generation_reservations WHERE client_request_id=%s",
            (payload["client_request_id"],),
        ).fetchone()
        self.assertEqual(
            reservation,
            ("completed","linkedin-editorial-openai-2026-12-16","gpt-6-luna",1000,800,1800),
        )
        self.assertEqual(
            self.conn.execute("SELECT request_count FROM linkedin_editorial_generation_monthly_budget").fetchone()[0],
            1,
        )
        columns = {
            row[0] for row in self.conn.execute(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema=current_schema() AND table_name='linkedin_editorial_generation_reservations'"
            ).fetchall()
        }
        self.assertNotIn("prompt", columns)
        self.assertNotIn("drafts", columns)
        self.assertNotIn("content", columns)

    def test_editorial_provider_error_marks_reservation_indeterminate(self):
        payload = self._editorial_payload()
        with patch.dict(os.environ, {
            "OPENAI_EDITORIAL_ENABLED": "true",
            "OPENAI_API_KEY": "test-key",
            "OPENAI_EDITORIAL_MONTHLY_REQUEST_LIMIT": "1",
        }, clear=False), patch.object(
            publications_api.linkedin_editorial_ai,
            "generate_weekly_drafts",
            side_effect=publications_api.linkedin_editorial_ai.EditorialGenerationError(
                "O provedor de geração está temporariamente indisponível."
            ),
        ):
            response = self.client.post(
                "/api/v1/linkedin/editorial/drafts", json=payload, headers=self.headers
            )
        self.assertEqual(response.status_code, 502)
        self.assertTrue(response.get_json()["quota_consumed"])
        self.conn.commit()
        state = self.conn.execute(
            "SELECT status,input_tokens,output_tokens,total_tokens "
            "FROM linkedin_editorial_generation_reservations WHERE client_request_id=%s",
            (payload["client_request_id"],),
        ).fetchone()
        self.assertEqual(state,("indeterminate",None,None,None))
        self.assertEqual(
            self.conn.execute("SELECT request_count FROM linkedin_editorial_generation_monthly_budget").fetchone()[0],
            1,
        )

    def test_editorial_generation_is_bound_to_authenticated_tenant(self):
        payload = self._editorial_payload()
        wrong_tenant_headers = dict(self.headers, **{"X-Tenant-ID": str(self.other_tenant_id)})
        with patch.dict(os.environ, {
            "OPENAI_EDITORIAL_ENABLED": "true",
            "OPENAI_API_KEY": "test-key",
        }, clear=False), patch.object(
            publications_api.linkedin_editorial_ai, "generate_weekly_drafts"
        ) as generate:
            response = self.client.post(
                "/api/v1/linkedin/editorial/drafts", json=payload, headers=wrong_tenant_headers
            )
        self.assertEqual(response.status_code, 401)
        generate.assert_not_called()
        self.assertEqual(
            self.conn.execute("SELECT count(*) FROM linkedin_editorial_generation_reservations").fetchone()[0],
            0,
        )

if __name__ == "__main__":
    unittest.main()
