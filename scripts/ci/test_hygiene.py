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

    def _commit_hits(self, message: str, allowed: set[str] | None = None) -> list[str]:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(root),
                    "config",
                    "user.email",
                    "12345+dev@users.noreply.github.com",
                ],
                check=True,
            )
            (root / "a.txt").write_text("hello\n")
            msg_file = root / "msg.txt"
            msg_file.write_text(message)
            subprocess.run(["git", "-C", str(root), "add", "a.txt"], check=True)
            subprocess.run(
                ["git", "-C", str(root), "commit", "-q", "-F", str(msg_file)], check=True
            )
            return hygiene.scan_commits(root, "HEAD", set(), allowed or set())

    def test_commit_author_email_check(self) -> None:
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

    def test_trailer_email_not_allowlisted_is_flagged(self) -> None:
        msg = "feat: thing\n\nCo-authored-by: Dev <dev@example.com>\n"
        hits = self._commit_hits(msg)
        self.assertEqual(len(hits), 1)
        self.assertIn("hygiene/commit-email", hits[0])
        self.assertIn(":3:", hits[0])

    def test_trailer_email_noreply_passes(self) -> None:
        msg = "feat: thing\n\nCo-authored-by: Dev <12345+dev@users.noreply.github.com>\n"
        self.assertEqual(self._commit_hits(msg), [])

    def test_trailer_email_allowlisted_passes(self) -> None:
        msg = "feat: thing\n\nCo-authored-by: Dev <dev@example.com>\n"
        self.assertEqual(self._commit_hits(msg, allowed={"dev@example.com"}), [])

    def test_identity_trailers_case_insensitive(self) -> None:
        msg = (
            "feat: thing\n\n"
            "signed-off-by: Dev <dev@example.com>\n"
            "Reviewed-By: Dev <dev@example.com>\n"
            "ACKED-BY: Dev <dev@example.com>\n"
        )
        hits = self._commit_hits(msg)
        self.assertEqual(len(hits), 3)
        self.assertTrue(all("commit-email" in h for h in hits))

    def test_commit_thread_trailer_is_flagged(self) -> None:
        msg = "feat: thing\n\nAmp-Thread-ID: thread_abc123\n"
        hits = self._commit_hits(msg)
        self.assertEqual(len(hits), 1)
        self.assertIn("commit-thread-id", hits[0])

    def test_commit_thread_url_is_flagged(self) -> None:
        msg = "feat: thing\n\nSee https://ampcode.com/threads/abc123 for details.\n"
        hits = self._commit_hits(msg)
        self.assertEqual(len(hits), 1)
        self.assertIn("commit-thread-id", hits[0])

    def test_clean_commit_with_issue_and_pr_links_passes(self) -> None:
        msg = (
            "feat: add parser\n\n"
            "Closes #63\n"
            "Refs https://github.com/example/project/issues/12\n"
            "PR https://github.com/example/project/pull/34\n"
        )
        self.assertEqual(self._commit_hits(msg), [])


if __name__ == "__main__":
    unittest.main()
