#!/usr/bin/env python3
"""Unit tests for scripts/ci/hygiene.py (stdlib only; safe synthetic tokens assembled at runtime)."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

import hygiene


class HygieneTests(unittest.TestCase):
    def test_self_scan_is_clean(self) -> None:
        self_path = Path(__file__).resolve()
        hygiene_path = self_path.parent / "hygiene.py"
        self.assertEqual(hygiene.scan_text("hygiene.py", hygiene_path.read_text(), set()), [])
        self.assertEqual(hygiene.scan_text("test_hygiene.py", self_path.read_text(), set()), [])

    def test_local_paths_and_loopback_allowance(self) -> None:
        bad = "/" + "home/alice/project"
        self.assertTrue(hygiene.scan_text("a.txt", bad, set()))
        self.assertEqual(
            hygiene.scan_text("a.txt", f"{bad}  # hygiene: allow local-path", set()),
            [],
        )
        # Loopback RPC URLs are allowed
        self.assertEqual(
            hygiene.scan_text("README.md", "ETH_RPC_URL=http://127.0.0.1:8545", set()),
            [],
        )
        # "task-specific" must not trigger sk- token rule
        self.assertEqual(
            hygiene.scan_text("SWARM.md", "plus task-specific regression tests", set()),
            [],
        )

    def test_secrets_are_not_waivable(self) -> None:
        fake_gh = "ghp_" + "A" * 36
        hits = hygiene.scan_text("x.py", f"{fake_gh}  # hygiene: allow token", set())
        self.assertEqual(len(hits), 1)
        self.assertNotIn(fake_gh, hits[0])

    def test_denylist_compound_token_and_no_echo(self) -> None:
        secret_name = "private-widget"
        deny = {hygiene.salted_sha(secret_name)}
        hits = hygiene.scan_text("doc.md", f"foo_{secret_name}_bar", deny)
        self.assertEqual(len(hits), 1)
        self.assertNotIn(secret_name, hits[0])
        self.assertIn(hygiene.salted_sha(secret_name)[:12], hits[0])

    def test_workflow_safety_rules(self) -> None:
        bad_wf = (
            "on:\n  pull_request:\n  pull_request_target:\n"
            "jobs:\n  j:\n    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "      - run: echo ${{ secrets.FOO }}\n"
        )
        hits = hygiene.scan_workflow(".github/workflows/x.yml", bad_wf)
        joined = "\n".join(hits)
        self.assertIn("workflow-pull-request-target", joined)
        self.assertIn("workflow-secret-on-pr", joined)
        self.assertIn("workflow-unpinned-action", joined)

    def test_commit_email_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
            subprocess.run(
                ["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True
            )
            (root / "a.txt").write_text("hello\n")
            subprocess.run(["git", "-C", str(root), "add", "a.txt"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "init"], check=True)
            hits = hygiene.scan_commits(root, "HEAD", set(), set())
            self.assertTrue(any("commit-email" in h for h in hits))


if __name__ == "__main__":
    unittest.main()
