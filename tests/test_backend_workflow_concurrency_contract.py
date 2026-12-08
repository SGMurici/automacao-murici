"""Regression contract for cross-event GitHub Actions concurrency deduplication."""
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "backend-tests.yml"


class BackendWorkflowConcurrencyContractTests(unittest.TestCase):
    def test_push_and_pull_request_share_the_same_source_branch_group(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        match = re.search(
            r"(?ms)^concurrency:\s*\n\s*group:\s*(.+?)\n\s*cancel-in-progress:\s*(\w+)",
            source,
        )
        self.assertIsNotNone(match, "workflow must define a concurrency group")
        group, cancel = match.groups()
        self.assertNotIn("github.event_name", group)
        self.assertIn("github.event.pull_request.head.repo.full_name || github.repository", group)
        self.assertIn("github.event.pull_request.head.ref || github.ref_name", group)
        self.assertEqual(cancel, "true")


if __name__ == "__main__":
    unittest.main()
