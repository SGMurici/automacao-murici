"""Disposable PostgreSQL integration gate for KAPPA sync migrations 0067-0070.

The harness refuses non-local/non-test databases, requires an explicit opt-in, creates
its own uniquely named disposable database, applies the migrations in order, and drops
that database after the suite. It never connects to a shared or production database.
"""
import hashlib
import os
import unittest
import uuid
from pathlib import Path

import psycopg
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from account_deletion_core import purge_android_sync_data_for_user


ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS = [
    ROOT / "migrations" / "0067_android_encrypted_sync_inbox.sql",
    ROOT / "migrations" / "0068_android_sync_domain_consumer.sql",
    ROOT / "migrations" / "0069_android_sync_key_rotation_retention.sql",
    ROOT / "migrations" / "0070_android_sync_operation_status.sql",
]


def _require_disposable_test_url():
    if os.getenv("KAPPA_SYNC_MIGRATION_TESTS") != "1":
        raise unittest.SkipTest("Set KAPPA_SYNC_MIGRATION_TESTS=1 to run disposable SQL migrations")
    url = os.getenv("TEST_DATABASE_URL") or os.getenv("DATABASE_URL")
    if not url:
        raise unittest.SkipTest("TEST_DATABASE_URL or DATABASE_URL is required")
    params = conninfo_to_dict(url)
    host = params.get("host", "")
    dbname = params.get("dbname", "")
    if host not in ("localhost", "127.0.0.1", "::1") or "test" not in dbname.lower():
        raise RuntimeError("Refusing migration integration test: URL must target a local database with 'test' in its name")
    return params


class KappaSyncSqlMigrationIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.params = _require_disposable_test_url()
        cls.database_name = "kappa_sync_migration_test_" + uuid.uuid4().hex[:12]
        maintenance = dict(cls.params)
        maintenance["dbname"] = "postgres"
        cls.maintenance_url = make_conninfo(**maintenance)
        with psycopg.connect(cls.maintenance_url, autocommit=True) as admin:
            is_superuser = admin.execute(
                "SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname=current_user"
            ).fetchone()[0]
            if not is_superuser:
                raise RuntimeError("Disposable SQL harness requires a superuser test role to create/drop its isolated database")
            admin.execute(f'CREATE DATABASE "{cls.database_name}"')
        isolated = dict(cls.params)
        isolated["dbname"] = cls.database_name
        cls.database_url = make_conninfo(**isolated)
        try:
            cls.conn = psycopg.connect(cls.database_url)
            cls._bootstrap_prerequisites()
            cls._apply_migration(MIGRATIONS[0])
            cls._verify_0068_preflight_is_fail_closed()
            cls._apply_migration(MIGRATIONS[1])
            cls._apply_migration(MIGRATIONS[2])
            cls._apply_migration(MIGRATIONS[3])
            cls.conn.commit()
        except Exception:
            try:
                if hasattr(cls, "conn"):
                    cls.conn.close()
            finally:
                with psycopg.connect(cls.maintenance_url, autocommit=True) as admin:
                    admin.execute(f'DROP DATABASE IF EXISTS "{cls.database_name}" WITH (FORCE)')
            raise

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "conn"):
            cls.conn.close()
        with psycopg.connect(cls.maintenance_url, autocommit=True) as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{cls.database_name}" WITH (FORCE)')

    @classmethod
    def _bootstrap_prerequisites(cls):
        cls.conn.execute("""
            CREATE ROLE kappa_oauth_capability_owner NOLOGIN NOINHERIT;
            CREATE ROLE kappa_api_oauth_executor NOLOGIN NOINHERIT;
            CREATE ROLE kappa_sync_worker_executor NOLOGIN NOINHERIT;
            CREATE ROLE kappa_linkedin_publish_worker_executor NOLOGIN NOINHERIT;
            CREATE TABLE public.tenants (id uuid PRIMARY KEY);
            CREATE TABLE public.app_users (id uuid PRIMARY KEY);
            CREATE TABLE public.kappa_test_sync_sessions (
                session_token_hash text PRIMARY KEY,
                user_id uuid NOT NULL REFERENCES public.app_users(id),
                tenant_id uuid NOT NULL REFERENCES public.tenants(id),
                active boolean NOT NULL DEFAULT true
            );
            CREATE FUNCTION public.kappa_resolve_session_tenant_context(
                p_session_token_hash text,p_tenant_id uuid,p_require_current boolean
            ) RETURNS TABLE(user_id uuid,tenant_id uuid)
            LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog
            AS $fn$
                SELECT s.user_id,s.tenant_id
                  FROM public.kappa_test_sync_sessions AS s
                 WHERE s.session_token_hash=p_session_token_hash
                   AND s.tenant_id=p_tenant_id AND s.active
            $fn$;
        """)
        cls.conn.commit()

    @classmethod
    def _apply_migration(cls, path):
        cls.conn.execute(path.read_text(encoding="utf-8"))
        cls.conn.commit()

    @classmethod
    def _verify_0068_preflight_is_fail_closed(cls):
        tenant_id, user_id = uuid.uuid4(), uuid.uuid4()
        cls.conn.execute("INSERT INTO public.tenants(id) VALUES (%s)", (tenant_id,))
        cls.conn.execute("INSERT INTO public.app_users(id) VALUES (%s)", (user_id,))
        cls.conn.execute("""
            INSERT INTO public.kappa_android_sync_operations(
                tenant_id,user_id,operation_id,idempotency_key,aggregate_type,
                aggregate_id,operation,schema_version,payload_ciphertext,payload_sha256
            ) VALUES (%s,%s,%s,%s,'EDUCATION_PROGRAM','legacy-aggregate','CREATE',1,%s,%s)
        """, (tenant_id,user_id,uuid.uuid4(),"unsupported-aggregate-preflight",b"\x01","0"*64))
        cls.conn.commit()
        sql = MIGRATIONS[1].read_text(encoding="utf-8")
        with cls.conn.transaction():
            try:
                with cls.conn.transaction():
                    cls.conn.execute(sql)
            except psycopg.errors.RaiseException:
                pass
            else:
                raise AssertionError("0068 accepted unsupported aggregate rows")
        attempt_column = cls.conn.execute("""
            SELECT EXISTS (
                SELECT 1 FROM information_schema.columns
                 WHERE table_schema='public' AND table_name='kappa_android_sync_operations'
                   AND column_name='attempt_count'
            )
        """).fetchone()[0]
        if attempt_column:
            raise AssertionError("0068 preflight failed after partially applying DDL")
        cls.conn.execute(
            "DELETE FROM public.kappa_android_sync_operations WHERE idempotency_key=%s",
            ("unsupported-aggregate-preflight",),
        )
        cls.conn.commit()

    def setUp(self):
        self.tenant_a = uuid.uuid4()
        self.tenant_b = uuid.uuid4()
        self.user_a = uuid.uuid4()
        self.user_b = uuid.uuid4()
        self.token_a = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        self.token_b = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        self.token_other_tenant = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        self.conn.execute("INSERT INTO public.tenants(id) VALUES (%s),(%s)", (self.tenant_a,self.tenant_b))
        self.conn.execute("INSERT INTO public.app_users(id) VALUES (%s),(%s)", (self.user_a,self.user_b))
        self.conn.execute("""
            INSERT INTO public.kappa_test_sync_sessions(session_token_hash,user_id,tenant_id)
            VALUES (%s,%s,%s),(%s,%s,%s),(%s,%s,%s)
        """, (self.token_a,self.user_a,self.tenant_a,
              self.token_b,self.user_b,self.tenant_a,
              self.token_other_tenant,self.user_b,self.tenant_b))
        self.conn.commit()

    def tearDown(self):
        self.conn.rollback()
        self.conn.execute("DELETE FROM public.kappa_android_sync_operations WHERE tenant_id IN (%s,%s)", (self.tenant_a,self.tenant_b))
        self.conn.execute("DELETE FROM public.kappa_android_sync_domain_records WHERE tenant_id IN (%s,%s)", (self.tenant_a,self.tenant_b))
        self.conn.execute("DELETE FROM public.kappa_test_sync_sessions WHERE tenant_id IN (%s,%s)", (self.tenant_a,self.tenant_b))
        self.conn.execute("DELETE FROM public.app_users WHERE id IN (%s,%s)", (self.user_a,self.user_b))
        self.conn.execute("DELETE FROM public.tenants WHERE id IN (%s,%s)", (self.tenant_a,self.tenant_b))
        self.conn.commit()

    def _enqueue(self, token, tenant, operation_id=None, idem=None, aggregate_id="profile-1", operation="CREATE"):
        operation_id = operation_id or uuid.uuid4()
        idem = idem or ("sync-" + uuid.uuid4().hex)
        query = """
            SELECT * FROM public.kappa_enqueue_android_sync_operation_for_session(
                %s,%s,%s,%s,'CAREER_PROFILE',%s,%s,1,%s,%s,1::smallint
            )
        """
        return self.conn.execute(query, (
            token,tenant,operation_id,idem,aggregate_id,operation,b"\x01\x02","a"*64
        )).fetchone()

    def test_acl_is_least_privilege_and_idempotency_constraint_exists(self):
        api_can_claim = self.conn.execute("""
            SELECT pg_catalog.has_function_privilege(
                'kappa_api_oauth_executor',
                'public.kappa_claim_android_sync_operation_for_worker()','EXECUTE'
            )
        """).fetchone()[0]
        worker_can_enqueue = self.conn.execute("""
            SELECT pg_catalog.has_function_privilege(
                'kappa_sync_worker_executor',
                'public.kappa_enqueue_android_sync_operation_for_session(text,uuid,uuid,text,text,text,text,integer,bytea,text,smallint)',
                'EXECUTE'
            )
        """).fetchone()[0]
        self.assertFalse(api_can_claim)
        self.assertFalse(worker_can_enqueue)
        # Idempotent DDL guard: applying the same migration set to a populated database
        # is intentionally not supported; instead assert unique keys and replay semantics.
        self.assertTrue(self.conn.execute("""
            SELECT EXISTS (
                SELECT 1 FROM pg_catalog.pg_constraint
                 WHERE conname='kappa_android_sync_idempotency_unique'
            )
        """).fetchone()[0])

    def test_enqueue_replay_conflict_tenant_and_user_isolation(self):
        operation_id = uuid.uuid4()
        idem = "same-idempotency-" + uuid.uuid4().hex[:12]
        self.conn.execute("SET ROLE kappa_api_oauth_executor")
        first = self._enqueue(self.token_a,self.tenant_a,operation_id,idem)
        replay = self._enqueue(self.token_a,self.tenant_a,operation_id,idem)
        conflict = self._enqueue(self.token_a,self.tenant_a,uuid.uuid4(),idem)
        self.conn.execute("RESET ROLE")
        self.assertEqual("CREATED",first[0])
        self.assertEqual("REPLAYED",replay[0])
        self.assertEqual("CONFLICT",conflict[0])
        with self.assertRaises(psycopg.Error):
            with self.conn.transaction():
                self.conn.execute("SET ROLE kappa_api_oauth_executor")
                self._enqueue(self.token_a,self.tenant_b)
        # A second user in the same tenant cannot read the first user's status.
        self.conn.execute("SET ROLE kappa_api_oauth_executor")
        invisible = self.conn.execute("""
            SELECT * FROM public.kappa_get_android_sync_operation_status_for_session(%s,%s,%s)
        """, (self.token_b,self.tenant_a,operation_id)).fetchone()
        self.conn.execute("RESET ROLE")
        self.assertIsNone(invisible)

    def test_v1_to_v2_rotation_and_conflict_retention(self):
        operation_id = uuid.uuid4()
        self.conn.execute("SET ROLE kappa_api_oauth_executor")
        created = self._enqueue(self.token_a,self.tenant_a,operation_id,aggregate_id="rotation-profile")
        self.conn.execute("RESET ROLE")
        self.assertEqual("CREATED",created[0])

        self.conn.execute("SET ROLE kappa_sync_worker_executor")
        claimed = self.conn.execute(
            "SELECT * FROM public.kappa_claim_android_sync_operation_for_worker()"
        ).fetchone()
        self.assertIsNotNone(claimed)
        applied = self.conn.execute("""
            SELECT * FROM public.kappa_apply_android_sync_domain_operation_for_worker(
                %s,0,%s,%s,1::smallint
            )
        """, (claimed[0],b"\x10\x11","b"*64)).fetchone()
        self.assertEqual("APPLIED",applied[0])
        snapshot = self.conn.execute("""
            SELECT * FROM public.kappa_read_android_sync_domain_record_for_rekey(2::smallint)
        """).fetchone()
        self.assertIsNotNone(snapshot)
        self.assertEqual(1,snapshot[7])
        changed = self.conn.execute("""
            SELECT public.kappa_update_android_sync_domain_record_key_for_worker(
                %s,%s,%s,%s,%s,%s,%s,%s,2::smallint
            )
        """, (snapshot[0],snapshot[1],snapshot[2],snapshot[3],snapshot[4],
              snapshot[7],b"\x20\x21","c"*64)).fetchone()[0]
        self.assertTrue(changed)
        self.conn.execute("RESET ROLE")
        version = self.conn.execute("""
            SELECT encryption_key_version FROM public.kappa_android_sync_domain_records
             WHERE tenant_id=%s AND user_id=%s AND aggregate_id='rotation-profile'
        """, (self.tenant_a,self.user_a)).fetchone()[0]
        self.assertEqual(2,version)

        # Revision mismatch is recorded as a conflict; payload remains until its deadline.
        conflict_operation_id = uuid.uuid4()
        self.conn.execute("SET ROLE kappa_api_oauth_executor")
        conflict_created = self._enqueue(self.token_a,self.tenant_a,conflict_operation_id,aggregate_id="rotation-profile",operation="UPDATE")
        self.conn.execute("RESET ROLE")
        self.assertEqual("CREATED",conflict_created[0])
        self.conn.execute("SET ROLE kappa_sync_worker_executor")
        conflict_claim = self.conn.execute("SELECT * FROM public.kappa_claim_android_sync_operation_for_worker()").fetchone()
        conflict_result = self.conn.execute("""
            SELECT * FROM public.kappa_apply_android_sync_domain_operation_for_worker(
                %s,99,%s,%s,2::smallint
            )
        """, (conflict_claim[0],b"\\x30\\x31","d"*64)).fetchone()
        self.conn.execute("RESET ROLE")
        self.assertEqual("CONFLICT",conflict_result[0])
        conflict_payload = self.conn.execute("""
            SELECT payload_ciphertext,payload_purge_at FROM public.kappa_android_sync_operations
             WHERE operation_id=%s
        """, (conflict_operation_id,)).fetchone()
        self.assertIsNotNone(conflict_payload[0])
        self.assertIsNotNone(conflict_payload[1])

        ciphertext = self.conn.execute("""
            SELECT payload_ciphertext,payload_purge_at FROM public.kappa_android_sync_operations
             WHERE operation_id=%s
        """, (operation_id,)).fetchone()
        self.assertIsNotNone(ciphertext[0])
        self.assertIsNotNone(ciphertext[1])

    def test_configured_retention_audit_and_lgpd_erasure(self):
        self.conn.execute("""
            UPDATE public.kappa_android_sync_retention_policy
               SET payload_retention_days=1,metadata_retention_days=2,
                   policy_version=policy_version+1,rationale='short disposable integration window'
             WHERE singleton
        """)
        policy_audit = self.conn.execute("""
            SELECT count(*) FROM public.kappa_android_sync_retention_audit
             WHERE action='POLICY_UPDATED'
        """).fetchone()[0]
        self.assertEqual(1,policy_audit)

        op_id = uuid.uuid4()
        self.conn.execute("SET ROLE kappa_api_oauth_executor")
        created = self._enqueue(self.token_a,self.tenant_a,op_id,aggregate_id="retention-profile")
        self.conn.execute("RESET ROLE")
        self.assertEqual("CREATED",created[0])
        self.conn.execute("""
            UPDATE public.kappa_android_sync_operations
               SET status='applied',processed_at=pg_catalog.now(),
                   payload_purge_at=pg_catalog.now()-interval '1 second',
                   metadata_purge_at=pg_catalog.now()+interval '1 day'
             WHERE operation_id=%s
        """, (op_id,))
        self.conn.execute("SET ROLE kappa_sync_worker_executor")
        purged = self.conn.execute(
            "SELECT * FROM public.kappa_purge_android_sync_retention_for_worker()"
        ).fetchone()
        self.conn.execute("RESET ROLE")
        self.assertEqual(1,purged[0])
        remaining_ciphertext = self.conn.execute("""
            SELECT payload_ciphertext FROM public.kappa_android_sync_operations
             WHERE operation_id=%s
        """, (op_id,)).fetchone()[0]
        self.assertIsNone(remaining_ciphertext)
        self.assertTrue(self.conn.execute("""
            SELECT EXISTS (SELECT 1 FROM public.kappa_android_sync_retention_audit
                            WHERE action='PAYLOAD_PURGE' AND affected_rows=1)
        """).fetchone()[0])
        self.conn.execute("""
            UPDATE public.kappa_android_sync_operations
               SET metadata_purge_at=pg_catalog.now()-interval '1 second'
             WHERE operation_id=%s
        """, (op_id,))
        self.conn.execute("SET ROLE kappa_sync_worker_executor")
        metadata_purged = self.conn.execute("SELECT * FROM public.kappa_purge_android_sync_retention_for_worker()").fetchone()
        self.conn.execute("RESET ROLE")
        self.assertEqual(1,metadata_purged[1])
        self.assertTrue(self.conn.execute("""
            SELECT EXISTS (SELECT 1 FROM public.kappa_android_sync_retention_audit
                            WHERE action='METADATA_PURGE' AND affected_rows=1)
        """).fetchone()[0])

        # Erasure is immediate and account-scoped, independent of the retention clock.
        self.conn.execute("SET ROLE kappa_api_oauth_executor")
        erasure_op = self._enqueue(self.token_b,self.tenant_a,aggregate_id="user-b-erasure")
        self.conn.execute("RESET ROLE")
        self.assertEqual("CREATED",erasure_op[0])
        self.conn.execute("""
            INSERT INTO public.kappa_android_sync_domain_records(
                tenant_id,user_id,aggregate_type,aggregate_id,server_revision,
                payload_ciphertext,payload_sha256,encryption_key_version
            ) VALUES (%s,%s,'CAREER_PROFILE','user-b-erasure-domain',1,%s,%s,1)
        """, (self.tenant_a,self.user_b,b"\\x44","e"*64))
        with self.conn.cursor() as cur:
            purge_android_sync_data_for_user(cur,self.user_b)
        erased = self.conn.execute("""
            SELECT count(*) FROM public.kappa_android_sync_operations WHERE user_id=%s
        """, (self.user_b,)).fetchone()[0]
        self.assertEqual(0,erased)
        self.assertEqual(0,self.conn.execute("""
            SELECT count(*) FROM public.kappa_android_sync_domain_records WHERE user_id=%s
        """, (self.user_b,)).fetchone()[0])


if __name__ == "__main__":
    unittest.main()
