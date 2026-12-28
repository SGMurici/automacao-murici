import unittest
from unittest.mock import patch
from flask import Flask

import kappa_visual_kit_api as visual


class VisualKitValidationTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.register_blueprint(visual.create_visual_kit_blueprint(lambda: None))
        self.client = self.app.test_client()

    def test_requires_bearer_and_tenant(self):
        response = self.client.post("/api/v1/ai/visual-kit/generate", json={"client_request_id": "d5aef4de-0f1f-4b8f-a1f5-8b2b4d0acdd1", "count": 1})
        self.assertEqual(response.status_code, 401)

    @patch.object(visual.identity_core, "hash_session_token", return_value="session-hash")
    def test_rejects_more_than_five_backgrounds_before_charging(self, _hash):
        response = self.client.post("/api/v1/ai/visual-kit/generate",
            headers={"Authorization": "Bearer test-session", "X-Tenant-ID": "fca7f6e5-1f35-4b8d-9c14-0d4e7e40e119"},
            json={"client_request_id": "d5aef4de-0f1f-4b8f-a1f5-8b2b4d0acdd1", "count": 6})
        self.assertEqual(response.status_code, 400)

    def test_exactly_five_scenario_prompts_exist(self):
        self.assertEqual(len(visual.SCENARIOS), 5)
        self.assertTrue(all(isinstance(item, str) and item.strip() for item in visual.SCENARIOS))


if __name__ == "__main__":
    unittest.main()
