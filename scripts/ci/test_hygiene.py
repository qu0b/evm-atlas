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

    def _init_repo(self, root: Path, email: str = "12345+dev@users.noreply.github.com") -> None:
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
        subprocess.run(
            ["git", "-C", str(root), "config", "user.email", email],
            check=True,
        )

    def _commit(self, root: Path, message: str | bytes) -> str:
        if not (root / "a.txt").exists():
            (root / "a.txt").write_text("hello\n")
            subprocess.run(["git", "-C", str(root), "add", "a.txt"], check=True)
        msg_file = root / "msg.txt"
        if isinstance(message, bytes):
            msg_file.write_bytes(message)
        else:
            msg_file.write_text(message)
        subprocess.run(
            ["git", "-C", str(root), "commit", "-q", "--allow-empty", "-F", str(msg_file)],
            capture_output=True,
            check=True,
        )
        return subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    def _commit_hits(self, message: str | bytes, allowed: set[str] | None = None) -> list[str]:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._init_repo(root)
            self._commit(root, message)
            return hygiene.scan_commits(root, "HEAD", set(), allowed or set())

    def test_commit_author_email_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._init_repo(root, email="test@example.com")
            self._commit(root, "init\n")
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

    def test_trailer_email_edge_cases_are_flagged(self) -> None:
        trailers = {
            "missing-display-name": "Co-authored-by: <dev@example.com>",
            "spaces-inside-angle": "Co-authored-by: Dev < dev@example.com >",
            "unclosed-angle": "Co-authored-by: Dev <dev@example.com",
            "bare-email": "Co-authored-by: Dev dev@example.com",
            "spaces-around-colon": "  Signed-off-by : Dev <dev@example.com>  ",
            "bulleted": "- Co-authored-by: Dev <dev@example.com>",
        }
        for name, trailer in trailers.items():
            with self.subTest(name=name):
                hits = self._commit_hits(f"feat: thing\n\n{trailer}\n")
                self.assertEqual(len(hits), 1, hits)
                self.assertIn("hygiene/commit-email", hits[0])

    def test_trailer_multiple_emails_are_all_checked(self) -> None:
        one_personal = (
            "feat: thing\n\n"
            "Co-authored-by: A <a@example.com> "
            "B <12345+b@users.noreply.github.com>\n"
        )
        hits = self._commit_hits(one_personal)
        self.assertEqual(len(hits), 1)
        self.assertIn("hygiene/commit-email", hits[0])
        two_personal = "feat: thing\n\nCo-authored-by: A <a@example.com> B <b@example.com>\n"
        self.assertEqual(len(self._commit_hits(two_personal)), 2)

    def test_trailer_uppercase_noreply_and_spoofed_domain(self) -> None:
        good = "feat: thing\n\nCo-authored-by: Dev <12345+User@Users.NoReply.GitHub.com>\n"
        self.assertEqual(self._commit_hits(good), [])
        spoofed = "feat: thing\n\nCo-authored-by: Dev <user@users.noreply.github.com.evil.com>\n"
        hits = self._commit_hits(spoofed)
        self.assertEqual(len(hits), 1)
        self.assertIn("hygiene/commit-email", hits[0])

    def test_commit_thread_trailer_is_flagged(self) -> None:
        msg = "feat: thing\n\nAmp-Thread-ID: thread_abc123\n"
        hits = self._commit_hits(msg)
        self.assertEqual(len(hits), 1)
        self.assertIn("commit-thread-id", hits[0])

    def test_thread_and_session_trailer_variants(self) -> None:
        trailers = [
            "Amp-Thread-ID: abc123",
            "thread-id: abc123",
            "Session-ID: abc123",
            "AMP-SESSION-ID: abc123",
            "Amp_Thread_ID: abc123",
            "Thread ID: abc123",
            "X-Amp-Thread-Id: abc123",
        ]
        for trailer in trailers:
            with self.subTest(trailer=trailer):
                hits = self._commit_hits(f"feat: thing\n\n{trailer}\n")
                self.assertEqual(len(hits), 1, hits)
                self.assertIn("commit-thread-id", hits[0])

    def test_commit_thread_url_is_flagged(self) -> None:
        msg = "feat: thing\n\nSee https://ampcode.com/threads/abc123 for details.\n"
        hits = self._commit_hits(msg)
        self.assertEqual(len(hits), 1)
        self.assertIn("commit-thread-id", hits[0])

    def test_thread_and_session_url_variants(self) -> None:
        urls = [
            "http://ampcode.com/threads/abc123",
            "HTTPS://AMPCODE.COM/threads/abc123?foo=bar#frag",
            "https://ampcode.com/threads/abc123/extra",
            "https://ampcode.com/sessions/abc123?x=1",
        ]
        for url in urls:
            with self.subTest(url=url):
                hits = self._commit_hits(f"feat: thing\n\nSee {url} for details.\n")
                self.assertEqual(len(hits), 1, hits)
                self.assertIn("commit-thread-id", hits[0])

    def test_clean_commit_with_issue_and_pr_links_passes(self) -> None:
        msg = (
            "feat: add parser\n\n"
            "Closes #63\n"
            "Refs https://github.com/example/project/issues/12\n"
            "PR https://github.com/example/project/pull/34\n"
        )
        self.assertEqual(self._commit_hits(msg), [])

    def test_empty_range_and_multi_commit_ranges(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._init_repo(root)
            first = self._commit(root, "feat: clean first\n")
            self.assertEqual(hygiene.scan_commits(root, "HEAD..HEAD", set(), set()), [])
            self._commit(
                root,
                "feat: bad second\n\nCo-authored-by: Dev <dev@example.com>\n",
            )
            hits = hygiene.scan_commits(root, f"{first}..HEAD", set(), set())
            self.assertEqual(len(hits), 1)
            self.assertIn("commit-email", hits[0])
            hits_all = hygiene.scan_commits(root, "HEAD", set(), set())
            self.assertEqual(len(hits_all), 1)

    def test_merge_and_binary_commit_messages_are_scanned(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._init_repo(root)
            first = self._commit(root, "base\n")
            branch = subprocess.run(
                ["git", "-C", str(root), "rev-parse", "--abbrev-ref", "HEAD"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            subprocess.run(
                ["git", "-C", str(root), "checkout", "-q", "-b", "side"],
                check=True,
            )
            self._commit(root, "side\n")
            subprocess.run(
                ["git", "-C", str(root), "checkout", "-q", branch],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(root), "merge", "--no-ff", "-q", "-m", "Merge side", "side"],
                check=True,
            )
            self.assertEqual(
                hygiene.scan_commits(root, f"{first}..HEAD", set(), set()),
                [],
            )
            self._commit(
                root,
                b"feat: binary \xff\xfe\n\ncontrol \x1e\n\nCo-authored-by: Dev <dev@example.com>\n",
            )
            hits = hygiene.scan_commits(root, "HEAD~1..HEAD", set(), set())
            self.assertEqual(len(hits), 1)
            self.assertIn("commit-email", hits[0])

    def test_nul_byte_commit_message_is_scanned(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._init_repo(root)
            self._commit(root, "base\n")
            tree = subprocess.run(
                ["git", "-C", str(root), "rev-parse", "HEAD^{tree}"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            parent = subprocess.run(
                ["git", "-C", str(root), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            raw = (
                f"tree {tree}\nparent {parent}\n"
                "author Test <12345+dev@users.noreply.github.com> 1 +0000\n"
                "committer Test <12345+dev@users.noreply.github.com> 1 +0000\n\n"
            ).encode() + b"feat: binary\x00\n\nCo-authored-by: Dev <dev@example.com>\n"
            sha = (
                subprocess.run(
                    [
                        "git",
                        "-C",
                        str(root),
                        "hash-object",
                        "-t",
                        "commit",
                        "-w",
                        "--stdin",
                        "--literally",
                    ],
                    input=raw,
                    capture_output=True,
                    check=True,
                )
                .stdout.decode()
                .strip()
            )
            hits = hygiene.scan_commits(root, sha, set(), set())
            self.assertEqual(len(hits), 1, hits)
            self.assertIn("commit-email", hits[0])


if __name__ == "__main__":
    unittest.main()
