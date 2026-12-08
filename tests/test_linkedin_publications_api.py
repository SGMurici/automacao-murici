"""PostgreSQL integration tests for the tenant-scoped LinkedIn text queue API."""
import os
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import psycopg
from psycopg import sql
from flask import Flask

import app as application
import identity_core
from linkedin_publications_api import create_linkedin_publications_blueprint


DATABASE_URL = os.environ.get("TEST_DATABASE_URL")


@unittest.skipUnless(DATABASE_URL, "TEST_DATABASE_URL não configurado")
class LinkedInPublicationsApiIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = "linkedin_api_" + uuid.uuid4().hex
        cls.admin = psycopg.connect(DATABASE_URL, autocommit=True)
        cls.admin.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(cls.schema)))
        with cls.admin.cursor() as cur:
            cur.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(cls.schema)))
            cur.execute("""CREATE TABLE app_users (
                id UUID PRIMARY KEY,
                status VARCHAR(30) NOT NULL,
                deleted_at TIMESTAMPTZ
            )""")
            cur.execute("""CREATE TABLE auth_sessions (
                token_hash CHAR(64) PRIMARY KEY,
                user_id UUID NOT NULL REFERENCES app_users(id),
                revoked_at TIMESTAMPTZ,
                expires_at TIMESTAMPTZ NOT NULL
            )""")
            cur.execute("""CREATE TABLE tenant_memberships (
                user_id UUID NOT NULL REFERENCES app_users(id),
                tenant_id UUID NOT NULL,
                status VARCHAR(30) NOT NULL,
                PRIMARY KEY (user_id, tenant_id)
            )""")
            cur.execute("""CREATE TABLE linkedin_publish_queue (
                id BIGSERIAL PRIMARY KEY,
                tenant_id UUID,
                requested_by_user_id UUID REFERENCES app_users(id),
                client_post_id UUID,
                content_hash CHAR(64),
                post_number INTEGER,
                title TEXT,
                content TEXT NOT NULL,
                scheduled_for TIMESTAMPTZ NOT NULL,
                status VARCHAR(30) NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                linkedin_post_url TEXT
            )""")
            cur.execute("""CREATE UNIQUE INDEX uq_test_linkedin_tenant_client_post
                ON linkedin_publish_queue (tenant_id, client_post_id)
                WHERE tenant_id IS NOT NULL AND client_post_id IS NOT NULL""")
        cls.admin.commit()

    @classmethod
    def tearDownClass(cls):
        cls.admin.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(cls.schema)))
        cls.admin.close()

    def setUp(self):
        self.conn = psycopg.connect(DATABASE_URL)
        self.conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(self.schema)))
        self.conn.execute("TRUNCATE linkedin_publish_queue, auth_sessions, tenant_memberships, app_users RESTART IDENTITY CASCADE")
        self.user_id = uuid.uuid4()
        self.tenant_id = uuid.uuid4()
        self.other_tenant_id = uuid.uuid4()
        self.token = "test-session-token-" + uuid.uuid4().hex + uuid.uuid4().hex
        self.conn.execute(
            "INSERT INTO app_users (id, status, deleted_at) VALUES (%s, 'active', NULL)",
            (self.user_id,),
        )
        self.conn.execute(
            "INSERT INTO auth_sessions (token_hash, user_id, revoked_at, expires_at) VALUES (%s, %s, NULL, NOW() + INTERVAL '1 day')",
            (identity_core.hash_session_token(self.token), self.user_id),
        )
        self.conn.execute(
            "INSERT INTO tenant_memberships (user_id, tenant_id, status) VALUES (%s, %s, 'active')",
            (self.user_id, self.tenant_id),
        )
        self.conn.commit()

        def test_connection():
            connection = psycopg.connect(DATABASE_URL)
            connection.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(self.schema)))
            return connection

        self.test_app = Flask("linkedin-publications-api-test")
        self.test_app.register_blueprint(
            create_linkedin_publications_blueprint(
                test_connection,
                application.parse_scheduled_for,
                application.safe_error_response,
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
            "scheduled_for": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
        }
        self.headers = {
            "Authorization": "Bearer " + self.token,
            "X-Tenant-ID": str(self.tenant_id),
        }

    def tearDown(self):
        self.conn.rollback()
        self.conn.close()

    def test_create_is_idempotent_for_same_tenant_and_payload(self):
        first = self.client.post(
            "/api/v1/linkedin/publications", json=self.payload, headers=self.headers
        )
        second = self.client.post(
            "/api/v1/linkedin/publications", json=self.payload, headers=self.headers
        )
        self.assertEqual(first.status_code, 201)
        self.assertTrue(first.get_json()["created"])
        self.assertEqual(first.get_json()["queue_status"], "aguardando_conexao")
        self.assertEqual(second.status_code, 200)
        self.assertFalse(second.get_json()["created"])
        self.assertEqual(first.get_json()["queue_id"], second.get_json()["queue_id"])

    def test_idempotency_key_cannot_be_replayed_by_another_member_in_same_tenant(self):
        first = self.client.post(
            "/api/v1/linkedin/publications", json=self.payload, headers=self.headers
        )
        other_user = uuid.uuid4()
        other_token = "other-session-token-" + uuid.uuid4().hex + uuid.uuid4().hex
        self.conn.execute(
            "INSERT INTO app_users (id,status,deleted_at) VALUES (%s,'active',NULL)",
            (other_user,),
        )
        self.conn.execute(
            "INSERT INTO auth_sessions (token_hash,user_id,revoked_at,expires_at) "
            "VALUES (%s,%s,NULL,NOW()+INTERVAL '1 day')",
            (identity_core.hash_session_token(other_token),other_user),
        )
        self.conn.execute(
            "INSERT INTO tenant_memberships (user_id,tenant_id,status) VALUES (%s,%s,'active')",
            (other_user,self.tenant_id),
        )
        self.conn.commit()
        other_headers = {
            "Authorization": "Bearer " + other_token,
            "X-Tenant-ID": str(self.tenant_id),
        }
        replay = self.client.post(
            "/api/v1/linkedin/publications", json=self.payload, headers=other_headers
        )
        self.assertEqual(first.status_code,201)
        self.assertEqual(replay.status_code,409)
        owner = self.conn.execute(
            "SELECT requested_by_user_id FROM linkedin_publish_queue WHERE client_post_id=%s",
            (uuid.UUID(self.client_post_id),),
        ).fetchone()[0]
        self.assertEqual(owner,self.user_id)

    def test_reusing_client_post_id_with_changed_text_returns_conflict(self):
        first = self.client.post(
            "/api/v1/linkedin/publications", json=self.payload, headers=self.headers
        )
        changed = dict(self.payload, content="Texto alterado para o mesmo identificador.")
        second = self.client.post(
            "/api/v1/linkedin/publications", json=changed, headers=self.headers
        )
        self.assertEqual(first.status_code, 201)
        self.assertEqual(second.status_code, 409)

    def test_other_tenant_cannot_use_the_same_bearer_session(self):
        payload = dict(self.payload, tenant_id=str(self.other_tenant_id))
        headers = dict(self.headers, **{"X-Tenant-ID": str(self.other_tenant_id)})
        response = self.client.post(
            "/api/v1/linkedin/publications", json=payload, headers=headers
        )
        self.assertEqual(response.status_code, 401)

    def test_list_returns_only_the_authenticated_tenant_queue(self):
        created = self.client.post(
            "/api/v1/linkedin/publications", json=self.payload, headers=self.headers
        )
        self.assertEqual(created.status_code, 201)
        response = self.client.get(
            "/api/v1/linkedin/publications?tenant_id=" + str(self.tenant_id),
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 200)
        items = response.get_json()["itens"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["client_post_id"], self.client_post_id)
        self.assertEqual(items[0]["queue_id"], created.get_json()["queue_id"])

    def test_missing_bearer_is_rejected_before_database_access(self):
        response = self.client.get(
            "/api/v1/linkedin/publications",
            headers={"X-Tenant-ID": str(self.tenant_id)},
        )
        self.assertEqual(response.status_code, 401)


if __name__ == "__main__":
    unittest.main()
