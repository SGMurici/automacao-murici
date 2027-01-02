"""HTTP route and readiness isolation tests for deployment profiles."""
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def run_profile(profile, redirect_uri=None):
    env = os.environ.copy()
    env.pop("GOOGLE_CLIENT_ID", None)
    env.pop("GOOGLE_CLIENT_SECRET", None)
    env.pop("PUBLISH_SECRET", None)
    env.pop("GMAIL_MONITOR_SECRET", None)
    env.pop("ADMOB_SSV_ENABLED", None)
    env.pop("ADMOB_REWARDED_AD_UNIT_ID", None)
    env.pop("ADMOB_REWARD_INTENT_HMAC_KEY", None)
    if profile is None:
        env.pop("KAPPA_DEPLOYMENT_PROFILE", None)
    else:
        env["KAPPA_DEPLOYMENT_PROFILE"] = profile
    if redirect_uri is None:
        env.pop("LINKEDIN_CUSTOMER_REDIRECT_URI", None)
    else:
        env["LINKEDIN_CUSTOMER_REDIRECT_URI"] = redirect_uri

    script = r'''
import json
import app as application

client = application.app.test_client()
rules = sorted(rule.rule for rule in application.app.url_map.iter_rules())
disabled = {
    "google_login": client.post("/google/login").status_code,
    "google_callback": client.get("/google/callback").status_code,
    "google_drive": client.get("/google-drive/accounts").status_code,
    "gmail_triage": client.post("/internal/gmail/triage/run").status_code,
    "legacy_linkedin_login": client.get("/linkedin/login").status_code,
    "legacy_linkedin_callback": client.get("/linkedin/callback").status_code,
    "legacy_linkedin_publish": client.post("/linkedin/publish").status_code,
    "legacy_scheduler_run": client.post("/scheduler/run").status_code,
    "legacy_scheduler_queue": client.post("/scheduler/queue").status_code,
    "legacy_scheduler_recover": client.post("/scheduler/recover").status_code,
    "legacy_scheduler_reconciliation": client.get("/scheduler/reconciliation").status_code,
    "legacy_scheduler_status": client.get("/scheduler/status").status_code,
    "analytics_prepare": client.get("/analytics/prepare").status_code,
    "analytics_record": client.post("/analytics/record").status_code,
    "analytics_collect": client.post("/analytics/collect").status_code,
    "debug_db": client.get("/db-test").status_code,
    "debug_crypto": client.get("/crypto-test").status_code,
    "debug_storage": client.post("/storage-test").status_code,
    "sync_capabilities": client.get("/api/v1/sync/capabilities").status_code,
    "sync_operations": client.post("/api/v1/sync/operations", json={}).status_code,
}
consent_sync_unauthenticated = client.post("/api/v1/consents/sync", json={"events": []}).status_code
admob_statuses = {
    "reward_intent": client.post("/api/v1/ads/reward-intents", json={"client_request_id": "4f3d0e7e-7c2e-4f7d-9a6d-9b8e7b1d0a22"}).status_code,
    "ssv_callback": client.get("/api/v1/ads/ssv-callback").status_code,
    "ai_credit_balance": client.get("/api/v1/ai/credits").status_code,
}
readiness = client.get("/readiness")
payload = readiness.get_json(silent=True) or {}
print(json.dumps({
    "profile": application.DEPLOYMENT_PROFILE,
    "rules": rules,
    "disabled_statuses": disabled,
    "consent_sync_unauthenticated": consent_sync_unauthenticated,
    "admob_statuses": admob_statuses,
    "readiness_status": readiness.status_code,
    "readiness_payload": payload,
}))
'''
    completed = subprocess.run(
        [sys.executable, "-c", script],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if completed.returncode != 0:
        raise AssertionError(
            "Profile subprocess failed:\n" + completed.stdout + "\n" + completed.stderr
        )
    return json.loads(completed.stdout.strip().splitlines()[-1])


class DeploymentProfileRouteTests(unittest.TestCase):
    def test_linkedin_publisher_keeps_tenant_routes_and_disables_legacy_surfaces(self):
        result = run_profile("linkedin_publisher")
        routes = set(result["rules"])

        self.assertEqual(result["profile"], "linkedin_publisher")
        self.assertIn("/api/v1/auth/signup/request", routes)
        self.assertIn("/api/v1/consents/sync", routes)
        self.assertEqual(result["consent_sync_unauthenticated"], 401)
        self.assertIn("/api/v1/me", routes)
        self.assertIn("/api/v1/linkedin/oauth/start", routes)
        self.assertIn("/api/v1/linkedin/oauth/callback", routes)
        self.assertIn("/api/v1/linkedin/oauth/complete", routes)
        self.assertIn("/api/v1/linkedin/publications/approvals", routes)
        self.assertIn("/api/v1/linkedin/publications", routes)
        self.assertIn("/.well-known/assetlinks.json", routes)
        self.assertNotIn("/api/v1/gmail/oauth/start", routes)
        self.assertNotIn("/api/v1/gmail/connections", routes)
        self.assertNotIn("/api/v1/ads/reward-intents", routes)
        self.assertNotIn("/api/v1/ads/ssv-callback", routes)
        self.assertNotIn("/api/v1/ai/credits", routes)
        self.assertTrue(all(status == 404 for status in result["admob_statuses"].values()))

        self.assertTrue(
            all(status == 404 for status in result["disabled_statuses"].values()),
            result["disabled_statuses"],
        )
        self.assertEqual(result["readiness_status"], 503)
        missing = set(result["readiness_payload"]["missing_settings"])
        self.assertNotIn("GOOGLE_CLIENT_ID", missing)
        self.assertNotIn("GOOGLE_CLIENT_SECRET", missing)
        self.assertNotIn("PUBLISH_SECRET", missing)
        self.assertIn("AUTH_ROUTES_CONFIGURATION", missing)
        self.assertEqual(
            result["readiness_payload"]["features"]["google_oauth_configured"],
            False,
        )
        self.assertEqual(
            result["readiness_payload"]["features"]["scheduled_dispatch_enabled"],
            False,
        )
        self.assertEqual(
            result["readiness_payload"]["features"]["scheduled_dispatch_authorization_required"],
            True,
        )
        self.assertEqual(
            result["readiness_payload"]["features"]["scheduled_dispatch_platform_approval_required"],
            False,
        )

    def test_publisher_readiness_rejects_noncanonical_customer_redirect_override(self):
        result = run_profile(
            "linkedin_publisher",
            redirect_uri="https://example.invalid/linkedin/callback",
        )
        missing = set(result["readiness_payload"]["missing_settings"])
        self.assertIn("LINKEDIN_CUSTOMER_REDIRECT_URI_CANONICAL", missing)

    def test_full_profile_uses_session_bound_gmail_recruitment_routes(self):
        result = run_profile(None)
        routes = set(result["rules"])
        self.assertEqual(result["profile"], "full")
        self.assertNotIn("/api/v1/gmail/oauth/start", routes)
        self.assertIn("/api/v1/gmail/recruitment/oauth/start", routes)
        self.assertIn("/api/v1/gmail/recruitment-messages", routes)
        self.assertIn("/api/v1/gmail/create-reply-draft", routes)
        self.assertIn("/api/v1/linkedin/oauth/start", routes)
        self.assertIn("/api/v1/sync/capabilities", routes)
        self.assertIn("/api/v1/sync/operations", routes)
        self.assertIn("/linkedin/login", routes)
        self.assertIn("/linkedin/callback", routes)
        self.assertIn("/linkedin/publish", routes)
        self.assertIn("/scheduler/run", routes)
        self.assertIn("/analytics/prepare", routes)
        self.assertIn("/api/v1/ads/reward-intents", routes)
        self.assertIn("/api/v1/ads/ssv-callback", routes)
        self.assertIn("/api/v1/ai/credits", routes)
        self.assertTrue(all(status == 503 for status in result["admob_statuses"].values()))


if __name__ == "__main__":
    unittest.main()
