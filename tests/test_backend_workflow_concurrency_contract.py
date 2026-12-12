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
        push_match = re.search(
            r"(?ms)^  push:\\s*\\n    branches:\\s*\\n((?:      - .*\\n)+)",
            source,
        )
        self.assertIsNotNone(push_match, "the nested worker branch needs a scoped push validation trigger")
        push_branches = re.findall(r"(?m)^      - (.+)$", push_match.group(1))
        self.assertEqual(
            push_branches,
            ["fix/linkedin-worker-executor-role-provisioning-2026-12-08"],
        )
        self.assertIn("pull_request:", source)


if __name__ == "__main__":
    unittest.main()
