"""Least-privilege identity checks for the LinkedIn publication worker."""
import os
import re
from contextlib import nullcontext
import unittest
from pathlib import Path
from unittest.mock import patch

import linkedin_publish_worker as worker


class _Cursor:
    def __init__(self, row):
        self.row = row
        self.calls = []

    def execute(self, query, params=None):
        self.calls.append((query, params))
        return self

    def fetchone(self):
        return self.row


class LinkedInWorkerDatabaseIdentityTests(unittest.TestCase):
    def _valid_row(self):
        return (
            "kappa_linkedin_worker_login",
            "kappa_linkedin_publish_worker_executor",
            True, False, False, False, False, False, False,
            False, False, False, False, False, False, False,
            False, True, False, False, False, False, False,
        )

    def test_accepts_only_expected_login_set_to_dedicated_executor(self):
        conn = _Cursor(self._valid_row())
        result = worker._verify_worker_connection(conn, "kappa_linkedin_worker_login")
        self.assertIs(result, conn)
        self.assertIn(
            "SET ROLE kappa_linkedin_publish_worker_executor",
            conn.calls[0][0],
        )
        self.assertEqual(conn.calls[1][1], ("kappa_linkedin_worker_login",))

    def test_rejects_unexpected_session_login(self):
        row = list(self._valid_row())
        row[0] = "another_login"
        with self.assertRaisesRegex(RuntimeError, "least-privilege"):
            worker._verify_worker_connection(_Cursor(tuple(row)), "kappa_linkedin_worker_login")

    def test_rejects_privileged_login_even_when_role_switch_succeeds(self):
        row = list(self._valid_row())
        row[4] = True  # LOGIN is superuser
        with self.assertRaisesRegex(RuntimeError, "least-privilege"):
            worker._verify_worker_connection(_Cursor(tuple(row)), "kappa_linkedin_worker_login")

    def test_rejects_executor_that_can_login_or_inherit(self):
        row = list(self._valid_row())
        row[9] = True
        with self.assertRaisesRegex(RuntimeError, "least-privilege"):
            worker._verify_worker_connection(_Cursor(tuple(row)), "kappa_linkedin_worker_login")

        row = list(self._valid_row())
        row[10] = True  # Executor must be NOINHERIT.
        with self.assertRaisesRegex(RuntimeError, "least-privilege"):
            worker._verify_worker_connection(_Cursor(tuple(row)), "kappa_linkedin_worker_login")

    def test_rejects_membership_that_inherits_or_lacks_set_or_has_admin(self):
        row = list(self._valid_row())
        row[16] = True  # Membership must not inherit executor privileges before SET ROLE.
        with self.assertRaisesRegex(RuntimeError, "least-privilege"):
            worker._verify_worker_connection(_Cursor(tuple(row)), "kappa_linkedin_worker_login")

        row = list(self._valid_row())
        row[17] = False
        with self.assertRaisesRegex(RuntimeError, "least-privilege"):
            worker._verify_worker_connection(_Cursor(tuple(row)), "kappa_linkedin_worker_login")

        row = list(self._valid_row())
        row[18] = True
        with self.assertRaisesRegex(RuntimeError, "least-privilege"):
            worker._verify_worker_connection(_Cursor(tuple(row)), "kappa_linkedin_worker_login")

    def test_rejects_login_with_inherit_enabled(self):
        row = list(self._valid_row())
        row[3] = True
        with self.assertRaisesRegex(RuntimeError, "least-privilege"):
            worker._verify_worker_connection(_Cursor(tuple(row)), "kappa_linkedin_worker_login")

    def test_rejects_unexpected_role_memberships(self):
        for index in (19, 20, 21, 22):
            with self.subTest(membership_index=index):
                row = list(self._valid_row())
                row[index] = True
                with self.assertRaisesRegex(RuntimeError, "least-privilege"):
                    worker._verify_worker_connection(_Cursor(tuple(row)), "kappa_linkedin_worker_login")

    def test_activation_scripts_preserve_distinct_worker_and_api_membership_contracts(self):
        root = Path(__file__).resolve().parents[1]
        contracts = (
            (
                "activate_linkedin_worker_executor_membership.sql",
                "KAPPA_LINKEDIN_PUBLISH_WORKER_EXECUTOR",
                "KAPPA_LINKEDIN_PUBLISH_WORKER_RUNTIME_LOGIN",
                "FALSE",
                False,
            ),
            (
                "activate_linkedin_api_oauth_executor_membership.sql",
                "KAPPA_API_OAUTH_EXECUTOR",
                "KAPPA_WEB_RUNTIME_LOGIN",
                "TRUE",
                True,
            ),
        )
        for filename, executor, login, inherit_option, dynamic_grant in contracts:
            with self.subTest(script=filename):
                sql = (root / "ops" / "homologation" / filename).read_text(encoding="utf-8").upper()
                code = "\\n".join(
                    line for line in sql.splitlines()
                    if not line.lstrip().startswith("--")
                )
                if dynamic_grant:
                    self.assertIn("EXECUTE 'GRANT " + executor + " TO " + login + " '", code)
                    self.assertIn("'WITH INHERIT TRUE, SET TRUE, ADMIN FALSE'", code)
                    self.assertIn("INHERIT_OPTION IS DISTINCT FROM TRUE", code)
                    self.assertIn("SET_OPTION IS DISTINCT FROM TRUE", code)
                    self.assertIn("ADMIN_OPTION IS DISTINCT FROM FALSE", code)
                else:
                    self.assertIn("GRANT " + executor, code)
                    self.assertIn("TO " + login, code)
                    self.assertIn("WITH INHERIT FALSE, SET TRUE, ADMIN FALSE", code)
                    self.assertIn("INHERIT_OPTION IS FALSE", code)
                    self.assertIn("SET_OPTION IS TRUE", code)
                    self.assertIn("ADMIN_OPTION IS FALSE", code)
                self.assertIn("PG_AUTH_MEMBERS", code)
                for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "EXECUTE"):
                    self.assertNotIn("GRANT " + privilege + " ", code)
                self.assertNotIn("ALTER ROLE ", code)
                self.assertNotIn("PASSWORD", code)

        api_sql = (
            root / "ops" / "homologation" /
            "activate_linkedin_api_oauth_executor_membership.sql"
        ).read_text(encoding="utf-8").upper()
        api_code = "\\n".join(
            line for line in api_sql.splitlines()
            if not line.lstrip().startswith("--")
        )
        for executor in ("KAPPA_API_OAUTH_EXECUTOR", "KAPPA_API_IDENTITY_EXECUTOR"):
            with self.subTest(api_executor=executor):
                self.assertIn(
                    "EXECUTE 'GRANT " + executor + " TO KAPPA_WEB_RUNTIME_LOGIN '",
                    api_code,
                )
        self.assertIn("KAPPA_IS_GLOBAL_ADMIN_REVOKED_FOR_ACCOUNT_DELETION", api_code)
        self.assertIn("WEB RUNTIME MUST NOT UPDATE GLOBAL_ADMINISTRATORS", api_code)
        self.assertIn("WEB RUNTIME HAS DIRECT TABLE/COLUMN/SEQUENCE ACL ENTRIES", api_code)

    def test_requires_an_explicit_expected_login(self):
        with self.assertRaisesRegex(RuntimeError, "EXPECTED_LOGIN"):
            worker._verify_worker_connection(_Cursor(self._valid_row()), "")

    def test_main_requires_expected_login(self):
        with patch.dict(os.environ, {
            "TOKEN_ENCRYPTION_KEY": "test-key",
            "LINKEDIN_WORKER_DATABASE_URL": "postgresql://worker/db",
        }, clear=True):
            with self.assertRaisesRegex(RuntimeError, "LINKEDIN_WORKER_EXPECTED_LOGIN"):
                worker.main()

    def test_main_requires_explicit_valid_api_version(self):
        for invalid_version in (None, "202600", "202613", "latest"):
            with self.subTest(version=invalid_version):
                env = {
                    "TOKEN_ENCRYPTION_KEY": "test-key",
                    "LINKEDIN_WORKER_DATABASE_URL": "postgresql://worker/db",
                    "LINKEDIN_WORKER_EXPECTED_LOGIN": "kappa_linkedin_worker_login",
                    "LINKEDIN_AUTOMATIC_PUBLISHING_ENABLED": "true",
                }
                if invalid_version is not None:
                    env["LINKEDIN_API_VERSION"] = invalid_version
                with patch.dict(os.environ, env, clear=True):
                    with self.assertRaisesRegex(RuntimeError, "LINKEDIN_API_VERSION"):
                        worker.main()

    def test_check_mode_validates_database_identity_without_publication_secrets(self):
        env = {
            "LINKEDIN_WORKER_DATABASE_URL": "postgresql://worker/db",
            "LINKEDIN_WORKER_EXPECTED_LOGIN": "kappa_linkedin_worker_login",
        }
        with patch.dict(os.environ, env, clear=True), patch.object(
            worker, "_worker_connection_factory", return_value=nullcontext()
        ) as verified, patch.object(worker, "run_once") as run_once, patch.object(
            worker, "run_forever"
        ) as run_forever:
            result = worker.main(["--check"])

        self.assertEqual(result, {"status": "ready"})
        verified.assert_called_once_with(
            "postgresql://worker/db", "kappa_linkedin_worker_login"
        )
        run_once.assert_not_called()
        run_forever.assert_not_called()

    def test_scheduled_dispatch_fails_closed_without_explicit_authorization(self):
        env = {
            "LINKEDIN_WORKER_DATABASE_URL": "postgresql://worker/db",
            "LINKEDIN_WORKER_EXPECTED_LOGIN": "kappa_linkedin_worker_login",
            "TOKEN_ENCRYPTION_KEY": "test-key",
            "LINKEDIN_API_VERSION": "202611",
        }
        for setting in (None, "false", "0", "no"):
            with self.subTest(setting=setting):
                candidate = dict(env)
                if setting is not None:
                    candidate["LINKEDIN_AUTOMATIC_PUBLISHING_ENABLED"] = setting
                with patch.dict(os.environ, candidate, clear=True), patch.object(
                    worker, "run_once"
                ) as run_once, patch.object(worker, "run_forever") as run_forever:
                    with self.assertRaisesRegex(RuntimeError, "disabled until explicitly authorized"):
                        worker.main(["--once"])
                    run_once.assert_not_called()
                    run_forever.assert_not_called()

    def test_main_routes_connections_through_identity_verifier(self):
        captured = {}
        sentinel = object()
        with patch.dict(os.environ, {
            "TOKEN_ENCRYPTION_KEY": "test-key",
            "LINKEDIN_WORKER_DATABASE_URL": "postgresql://worker/db",
            "LINKEDIN_WORKER_EXPECTED_LOGIN": "kappa_linkedin_worker_login",
            "LINKEDIN_API_VERSION": "202612",
            "LINKEDIN_AUTOMATIC_PUBLISHING_ENABLED": "true",
        }, clear=True), patch.object(worker, "run_forever",
            side_effect=lambda factory, **kwargs: captured.update(factory=factory, **kwargs)
        ), patch.object(worker, "_worker_connection_factory", return_value=sentinel) as verified:
            worker.main()
            self.assertIs(captured["factory"](), sentinel)
            verified.assert_called_once_with(
                "postgresql://worker/db", "kappa_linkedin_worker_login"
            )


if __name__ == "__main__":
    unittest.main()
