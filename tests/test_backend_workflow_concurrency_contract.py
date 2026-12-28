"""Regression contract for single authoritative PR validation runs."""
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "backend-tests.yml"


class BackendWorkflowConcurrencyContractTests(unittest.TestCase):
    def test_feature_branch_validation_runs_once_per_pull_request_update(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        match = re.search(
            r"(?ms)^concurrency:\s*\n(?:\s*#.*\n)*\s*group:\s*(.+?)\n\s*cancel-in-progress:\s*(\w+)",
            source,
        )
        self.assertIsNotNone(match, "workflow must define a concurrency group")
        group, cancel = match.groups()
        self.assertNotIn("github.event_name", group)
        self.assertIn("github.event.pull_request.head.repo.full_name || github.repository", group)
        self.assertIn("github.event.pull_request.head.ref || github.ref_name", group)
        self.assertEqual(cancel, "true")
        self.assertIn("- fix/linkedin-api-oauth-runtime-membership-2026-12-09", source)
        self.assertIn("- integration/linkedin-publisher-pr65-66-68-2026-12-13", source)
        self.assertIn("- feat/linkedin-immediate-publish-pr96", source)
        self.assertIn("- feat/gmail-visual-kit-pr97", source)
        self.assertIn("pull_request:", source)


if __name__ == "__main__":
    unittest.main()
