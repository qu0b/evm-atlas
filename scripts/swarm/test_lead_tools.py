"""Offline unit tests for the stdlib swarm lead helper scripts."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts.swarm import join_triage, route_review, scope_check

HEAD_A = "a" * 40
HEAD_B = "b" * 40
HEAD_C = "c" * 40


class ScopeCheckTests(unittest.TestCase):
    def test_parse_scope_sections(self) -> None:
        body = "\n".join(
            [
                "## Goal",
                "Do the thing.",
                "## Scope owned",
                "- `scripts/swarm/a.py`",
                "- `crates/evm-re/src/ir/`",
                "- `crates/evm-re/src/*.rs`",
                "## Out of scope",
                "- `scripts/swarm/b.py`",
            ]
        )
        self.assertEqual(
            scope_check.parse_scope_patterns(body),
            [
                "scripts/swarm/a.py",
                "crates/evm-re/src/ir/",
                "crates/evm-re/src/*.rs",
            ],
        )

    def test_parse_allowed_files_heading(self) -> None:
        body = "\n".join(
            [
                "Allowed files to create:",
                "- `scripts/swarm/scope_check.py`",
                "- `scripts/swarm/route_review.py`",
                "",
                "## Requirements",
                "- something else",
            ]
        )
        self.assertEqual(
            scope_check.parse_scope_patterns(body),
            ["scripts/swarm/scope_check.py", "scripts/swarm/route_review.py"],
        )

    def test_exact_overlaps(self) -> None:
        self.assertTrue(scope_check.patterns_overlap("crates/a.rs", "crates/a.rs"))
        self.assertFalse(scope_check.patterns_overlap("crates/a.rs", "crates/b.rs"))

    def test_directory_prefix_overlaps_respect_boundary(self) -> None:
        self.assertTrue(
            scope_check.patterns_overlap("crates/evm-re/src/ir/", "crates/evm-re/src/ir/expr.rs")
        )
        self.assertTrue(
            scope_check.patterns_overlap("crates/evm-re/src/", "crates/evm-re/src/ir.rs")
        )
        self.assertTrue(
            scope_check.patterns_overlap("crates/evm-re/src/ir/", "crates/evm-re/src/ir.rs")
        )
        self.assertTrue(
            scope_check.pattern_matches_path("crates/evm-re/src/ir/", "crates/evm-re/src/ir.rs")
        )
        self.assertFalse(
            scope_check.patterns_overlap("crates/evm-re/src/ir", "crates/evm-re/src/ir_extra.rs")
        )
        self.assertFalse(
            scope_check.pattern_matches_path(
                "crates/evm-re/src/ir", "crates/evm-re/src/ir_extra.rs"
            )
        )

    def test_rust_module_split_overlap(self) -> None:
        self.assertTrue(
            scope_check.patterns_overlap("crates/evm-re/src/foo.rs", "crates/evm-re/src/foo/mod.rs")
        )
        self.assertTrue(
            scope_check.patterns_overlap("crates/evm-re/src/foo.rs", "crates/evm-re/src/foo/**")
        )
        self.assertFalse(
            scope_check.patterns_overlap(
                "crates/evm-re/src/foo.rs", "crates/evm-re/src/foo_extra.rs"
            )
        )
        self.assertTrue(
            scope_check.pattern_matches_path(
                "crates/evm-re/src/foo.rs", "crates/evm-re/src/foo/mod.rs"
            )
        )
        self.assertTrue(
            scope_check.pattern_matches_path("crates/evm-re/src/foo/", "crates/evm-re/src/foo.rs")
        )

    def test_glob_overlaps(self) -> None:
        self.assertTrue(
            scope_check.patterns_overlap("crates/evm-re/src/*.rs", "crates/evm-re/src/ir.rs")
        )
        self.assertTrue(
            scope_check.patterns_overlap("crates/evm-re/src/**", "crates/evm-re/src/ir/expr.rs")
        )
        self.assertTrue(
            scope_check.patterns_overlap("crates/evm-re/src/ir/*.rs", "crates/evm-re/src/*.rs")
        )
        self.assertTrue(
            scope_check.patterns_overlap("crates/evm-re/src/[a-z]*.rs", "crates/evm-re/src/ir.rs")
        )
        self.assertFalse(
            scope_check.patterns_overlap(
                "crates/evm-re/src/selector/**", "crates/evm-re/src/cfa/*.rs"
            )
        )

    def test_brace_expansion_overlap(self) -> None:
        self.assertTrue(
            scope_check.patterns_overlap(
                "crates/evm-re/src/{ir.rs,ir/**}", "crates/evm-re/src/ir/expr.rs"
            )
        )
        self.assertFalse(
            scope_check.patterns_overlap(
                "crates/evm-re/src/{ir.rs,ir/**}",
                "crates/evm-re/src/cfa.rs",
            )
        )

    def test_double_star_glob_overlap(self) -> None:
        self.assertTrue(scope_check.patterns_overlap("a/**/*.rs", "a/b/c.rs"))
        self.assertTrue(scope_check.patterns_overlap("a/**/*.rs", "a/c.rs"))
        self.assertTrue(scope_check.patterns_overlap("a/*.rs", "a/b/c.rs"))
        self.assertTrue(scope_check.pattern_matches_path("a/**/*.rs", "a/b/c.rs"))

    def test_path_normalization_and_markdown_bullets(self) -> None:
        body = "\n".join(
            [
                "## Scope owned",
                "- `./scripts//swarm/./a.py` (new file)",
                "- **`scripts/swarm/b.py`** (new file)",
                "- **scripts/swarm/c.py** (new file)",
                "- ./scripts//swarm/./d.py (new file)",
                "- `./scripts/swarm/e/`",
                "## Out of scope",
                "- `scripts/swarm/bad.py`",
            ]
        )
        self.assertEqual(
            scope_check.parse_scope_patterns(body),
            [
                "scripts/swarm/a.py",
                "scripts/swarm/b.py",
                "scripts/swarm/c.py",
                "scripts/swarm/d.py",
                "scripts/swarm/e/",
            ],
        )
        self.assertTrue(scope_check.patterns_overlap("scripts//swarm/./a.py", "scripts/swarm/a.py"))
        self.assertTrue(
            scope_check.pattern_matches_path("scripts/swarm/e/", "./scripts/swarm/e/x.py")
        )

    def test_find_conflicts_task_task_pr_and_candidate(self) -> None:
        data = {
            "issues": [
                {
                    "number": 1,
                    "title": "One",
                    "labels": ["swarm:ready"],
                    "body": "## Scope owned\n- `crates/a.rs`\n- `scripts/shared/`",
                },
                {
                    "number": 2,
                    "title": "Two",
                    "labels": ["swarm:claimed"],
                    "body": "## Scope owned\n- `crates/a.rs`",
                },
                {
                    "number": 3,
                    "title": "Closed",
                    "labels": ["swarm:ready"],
                    "state": "CLOSED",
                    "body": "## Scope owned\n- `crates/a.rs`",
                },
            ],
            "prs": [
                {
                    "number": 20,
                    "title": "PR",
                    "files": [{"path": "scripts/shared/tool.py"}],
                }
            ],
        }
        result = scope_check.find_conflicts(data, ["crates/*.rs"])
        kinds = [item["kind"] for item in result["conflicts"]]
        self.assertEqual(result["tasks"][0]["number"], 1)
        self.assertEqual(len(result["tasks"]), 2)
        self.assertIn("task-vs-task", kinds)
        self.assertIn("task-vs-pr", kinds)
        self.assertIn("candidate-vs-existing", kinds)
        self.assertGreaterEqual(result["conflict_count"], 3)

    def test_clean_disjoint_scopes_and_cli_exit_codes(self) -> None:
        fixture = {
            "issues": [
                {
                    "number": 1,
                    "title": "One",
                    "labels": ["swarm:ready"],
                    "body": "## Scope owned\n- `scripts/a.py`",
                },
                {
                    "number": 2,
                    "title": "Two",
                    "labels": ["swarm:ready"],
                    "body": "## Scope owned\n- `scripts/b.py`",
                },
            ],
            "prs": [{"number": 3, "files": ["scripts/c.py"]}],
        }
        result = scope_check.find_conflicts(fixture)
        self.assertEqual(result["conflict_count"], 0)

        with tempfile.TemporaryDirectory() as tmp:
            fixture_path = Path(tmp) / "fixture.json"
            fixture_path.write_text(json.dumps(fixture), encoding="utf-8")
            self.assertEqual(scope_check.main(["--input", str(fixture_path)]), 0)
            self.assertEqual(
                scope_check.main(
                    ["--input", str(fixture_path), "--candidate-path", "scripts/a.py"]
                ),
                1,
            )


class RouteReviewTests(unittest.TestCase):
    def _pr(self, **overrides: object) -> dict[str, object]:
        pr: dict[str, object] = {
            "number": 10,
            "title": "Add helper",
            "url": "https://github.com/example/repo/pull/10",
            "body": "Task: #5\nAuthor model family: Anthropic\n",
            "headRefOid": HEAD_A,
            "isDraft": False,
            "author": {"login": "alice"},
            "statusCheckRollup": [
                {"name": "checks", "status": "COMPLETED", "conclusion": "SUCCESS"}
            ],
        }
        pr.update(overrides)
        return pr

    def test_parse_family_variants(self) -> None:
        self.assertEqual(route_review.parse_family("Model family: Anthropic"), "Anthropic")
        self.assertEqual(route_review.parse_family("Family: OpenAI"), "OpenAI")
        self.assertEqual(route_review.parse_family("Author model family: Google"), "Google")
        self.assertEqual(
            route_review.parse_family("**Model family:** Open-weight / local"),
            "Open-weight / local",
        )
        self.assertIsNone(route_review.parse_family("No family here"))

    def test_review_payload_generation(self) -> None:
        data = {"prs": [self._pr()]}
        result = route_review.analyze_prs(data, repo="example/repo")
        self.assertEqual(result["payload_count"], 1)
        record = result["prs"][0]
        self.assertTrue(record["missing_review"])
        self.assertTrue(record["needs_review"])
        self.assertEqual(record["ci"], "green")
        payload = result["payloads"][0]
        self.assertIn("review:not-anthropic", payload["labels"])
        self.assertIn("swarm:ready", payload["labels"])
        self.assertIn("stream:review", payload["labels"])
        self.assertEqual(payload["head_sha"], HEAD_A)
        self.assertIn("https://github.com/example/repo/pull/10", payload["body"])
        self.assertIn(HEAD_A, payload["body"])
        self.assertIn("## Done when", payload["body"])
        self.assertIn("- [ ]", payload["body"])
        self.assertEqual(payload["task"], "#5")

    def test_existing_review_and_failing_ci_are_not_routed(self) -> None:
        data = {
            "issues": [
                {
                    "number": 30,
                    "title": "[review] PR #10",
                    "labels": ["stream:review"],
                    "body": f"Review {HEAD_A}",
                },
                {
                    "number": 31,
                    "title": "[review] stale",
                    "labels": ["stream:review"],
                    "body": f"Review {HEAD_B}",
                },
            ],
            "prs": [
                self._pr(number=10),
                self._pr(
                    number=11,
                    url="https://github.com/example/repo/pull/11",
                    body="Model family: OpenAI",
                    headRefOid=HEAD_C,
                    statusCheckRollup=[
                        {"name": "checks", "status": "COMPLETED", "conclusion": "FAILURE"}
                    ],
                ),
                self._pr(
                    number=12,
                    isDraft=True,
                    url="https://github.com/example/repo/pull/12",
                    body="Model family: Google",
                ),
            ],
        }
        result = route_review.analyze_prs(data)
        numbers = [item["number"] for item in result["prs"]]
        self.assertEqual(numbers, [10, 11])
        self.assertTrue(result["prs"][0]["has_open_review"])
        self.assertFalse(result["prs"][0]["needs_review"])
        self.assertEqual(result["prs"][1]["ci"], "failing")
        self.assertTrue(result["prs"][1]["missing_review"])
        self.assertFalse(result["prs"][1]["needs_review"])
        self.assertEqual(result["payload_count"], 0)

        with_drafts = route_review.analyze_prs(data, include_drafts=True)
        self.assertEqual([item["number"] for item in with_drafts["prs"]], [10, 11, 12])

    def test_stale_review_issue_does_not_match_new_head(self) -> None:
        data = {
            "issues": [
                {
                    "number": 32,
                    "title": "[review] old",
                    "labels": ["stream:review"],
                    "body": f"Reviewed old head {HEAD_B}",
                }
            ],
            "prs": [self._pr()],
        }
        result = route_review.analyze_prs(data)
        self.assertTrue(result["prs"][0]["missing_review"])
        self.assertEqual(result["payload_count"], 1)

    def test_verdict_validation(self) -> None:
        pr = self._pr()
        valid_comment = f"verdict: pass\nfamily: OpenAI\nsha: {HEAD_A}\nagent: bob:session-1"
        valid = route_review.validate_verdict(pr, valid_comment)
        self.assertTrue(valid["valid"])
        self.assertTrue(valid["passed"])

        changes = route_review.validate_verdict(
            pr, f"verdict: changes\nfamily: Google\nsha: {HEAD_A}\nagent: bob:s1"
        )
        self.assertTrue(changes["valid"])
        self.assertFalse(changes["passed"])

    def test_same_family_verdict_rejected(self) -> None:
        result = route_review.validate_verdict(
            self._pr(),
            f"verdict: pass\nfamily: Anthropic\nsha: {HEAD_A}\nagent: bob:s1",
        )
        self.assertFalse(result["valid"])
        self.assertIn("same-family", result["reasons"])

    def test_stale_sha_verdict_rejected(self) -> None:
        result = route_review.validate_verdict(
            self._pr(),
            f"verdict: pass\nfamily: OpenAI\nsha: {HEAD_B}\nagent: bob:s1",
        )
        self.assertFalse(result["valid"])
        self.assertIn("stale-sha", result["reasons"])

    def test_no_verdict_and_invalid_sha_rejected(self) -> None:
        result = route_review.validate_verdict(
            self._pr(),
            "verdict: no-verdict\nfamily: OpenAI\nsha: abc123\nagent: bob:s1",
        )
        self.assertFalse(result["valid"])
        self.assertIn("no-verdict", result["reasons"])
        self.assertIn("invalid-sha", result["reasons"])

    def test_verify_verdicts_fixture_and_cli(self) -> None:
        fixture = {
            "prs": [
                self._pr(
                    comments=[
                        {"body": (f"verdict: pass\nfamily: OpenAI\nsha: {HEAD_A}\nagent: bob:s1")}
                    ]
                )
            ]
        }
        result = route_review.verify_verdicts(fixture)
        self.assertEqual(result["valid_count"], 1)
        self.assertEqual(result["invalid_count"], 0)
        with tempfile.TemporaryDirectory() as tmp:
            fixture_path = Path(tmp) / "fixture.json"
            fixture_path.write_text(json.dumps(fixture), encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = route_review.main(
                    ["--verify-verdict", "--input", str(fixture_path), "--json"]
                )
            self.assertEqual(code, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["valid_count"], 1)

    def test_verdict_ignores_fenced_code_and_quoted_lines(self) -> None:
        fenced = (
            "Example format:\n"
            "```text\n"
            "verdict: pass\n"
            "family: OpenAI\n"
            f"sha: {HEAD_A}\n"
            "```\n"
            "verdict: changes\n"
            "family: OpenAI\n"
            f"sha: {HEAD_A}\n"
            "agent: bob:s1\n"
        )
        parsed = route_review.parse_verdict_comment(fenced)
        self.assertEqual(parsed["verdict"], "changes")
        quoted = (
            f"> verdict: pass\n> family: OpenAI\n> sha: {HEAD_A}\n"
            "verdict: pass\n"
            "family: Google\n"
            f"sha: {HEAD_A}\n"
            "agent: bob:s1\n"
        )
        parsed = route_review.parse_verdict_comment(quoted)
        self.assertEqual(parsed["family"], "Google")
        self.assertIsNone(
            route_review.parse_verdict_comment("> verdict: pass\n> family: OpenAI\n")["verdict"]
        )

    def test_markdown_bold_verdict_is_detected_and_validated(self) -> None:
        comment = f"**verdict:** pass\n**family:** OpenAI\n**sha:** {HEAD_A}\n**agent:** bob:s1\n"
        self.assertTrue(route_review._looks_like_verdict(comment))
        result = route_review.validate_verdict(self._pr(), comment)
        self.assertTrue(result["valid"])
        self.assertTrue(result["passed"])

    def test_same_family_case_insensitive_and_holder_checks(self) -> None:
        lower = route_review.validate_verdict(
            self._pr(),
            f"verdict: pass\nfamily: anthropic\nsha: {HEAD_A}\nagent: bob:s1",
        )
        self.assertIn("same-family", lower["reasons"])
        holder_ok = route_review.validate_verdict(
            self._pr(),
            f"verdict: pass\nfamily: OpenAI\nsha: {HEAD_A}\nagent: bob:s1",
            holder="bob",
        )
        self.assertTrue(holder_ok["valid"])
        non_holder = route_review.validate_verdict(
            self._pr(),
            f"verdict: pass\nfamily: OpenAI\nsha: {HEAD_A}\nagent: mallory:s1",
            holder="bob",
        )
        self.assertIn("non-holder", non_holder["reasons"])
        by_author = route_review.validate_verdict(
            self._pr(),
            f"verdict: pass\nfamily: OpenAI\nsha: {HEAD_A}\nagent: bob:s1",
            holder="bob",
            comment_author="mallory",
        )
        self.assertIn("non-holder", by_author["reasons"])
        missing = route_review.validate_verdict(
            self._pr(),
            f"verdict: pass\nfamily: OpenAI\nsha: {HEAD_A}",
            holder="bob",
        )
        self.assertIn("missing-agent", missing["reasons"])

    def test_other_human_payload_avoids_unprovisioned_label(self) -> None:
        payload = route_review.build_review_payload(
            self._pr(), "Other / human", "example/repo", agent="qu0b:lead-1"
        )
        self.assertNotIn("review:not-other", payload["labels"])
        self.assertIsNone(payload["review_not_label"])
        self.assertIn("stream:review", payload["labels"])
        self.assertTrue(payload["body"].rstrip().endswith("agent: qu0b:lead-1"))

    def test_apply_requires_valid_agent(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(
                route_review.main(["--repo", "example/repo", "--apply"]),
                2,
            )
            self.assertEqual(
                route_review.main(["--repo", "example/repo", "--apply", "--agent", "bad--agent"]),
                2,
            )

    def test_multiple_review_issues_and_missing_review_issues(self) -> None:
        data = {
            "issues": [
                {
                    "number": 40,
                    "title": "[review] PR #10 old",
                    "labels": ["stream:review"],
                    "body": f"sha {HEAD_B}",
                },
                {
                    "number": 41,
                    "title": "[review] PR #10 current",
                    "labels": ["stream:review"],
                    "body": f"sha {HEAD_A}",
                },
            ],
            "prs": [self._pr()],
        }
        result = route_review.analyze_prs(data)
        self.assertTrue(result["prs"][0]["has_open_review"])
        self.assertEqual(result["payload_count"], 0)
        empty = route_review.analyze_prs({"prs": [self._pr()]})
        self.assertTrue(empty["prs"][0]["missing_review"])
        self.assertEqual(empty["payload_count"], 1)

    def test_stale_verdict_on_review_issue_with_multiple_prs(self) -> None:
        other_pr = self._pr(
            number=11,
            url="https://github.com/example/repo/pull/11",
            body="Model family: OpenAI",
            headRefOid=HEAD_C,
        )
        fixture = {
            "prs": [self._pr(), other_pr],
            "issues": [
                {
                    "number": 50,
                    "title": "[review] PR #10",
                    "labels": ["stream:review"],
                    "body": f"https://github.com/example/repo/pull/10 reviewed {HEAD_A}",
                    "comments": [{"body": "<!-- swarm:claim login=bob agent=bob:s1 -->"}],
                }
            ],
            "comments": [
                {
                    "body": f"verdict: pass\nfamily: OpenAI\nsha: {HEAD_B}\nagent: bob:s1",
                    "issue_url": "https://api.github.com/repos/example/repo/issues/50",
                }
            ],
        }
        result = route_review.verify_verdicts(fixture)
        self.assertEqual(result["invalid_count"], 1)
        self.assertEqual(result["verdicts"][0]["pr"], 10)
        self.assertIn("stale-sha", result["verdicts"][0]["reasons"])

    def test_review_issue_marker_holder_rejects_non_holder(self) -> None:
        fixture = {
            "prs": [self._pr()],
            "issues": [
                {
                    "number": 51,
                    "title": "[review] PR #10",
                    "labels": ["stream:review"],
                    "body": f"https://github.com/example/repo/pull/10 {HEAD_A}",
                    "comments": [{"body": "<!-- swarm:claim login=bob agent=bob:s1 -->"}],
                }
            ],
            "comments": [
                {
                    "body": f"verdict: pass\nfamily: OpenAI\nsha: {HEAD_A}\nagent: mallory:s1",
                    "issue_url": "https://api.github.com/repos/example/repo/issues/51",
                }
            ],
        }
        result = route_review.verify_verdicts(fixture)
        self.assertEqual(result["invalid_count"], 1)
        self.assertIn("non-holder", result["verdicts"][0]["reasons"])

    def test_gh_api_list_parses_paginated_and_ndjson(self) -> None:
        with mock.patch.object(
            route_review,
            "_run_gh",
            return_value='[{"body": "a"}][{"body": "b"}]',
        ):
            self.assertEqual(
                [item["body"] for item in route_review._gh_api_list("endpoint")],
                ["a", "b"],
            )
        with mock.patch.object(
            route_review,
            "_run_gh",
            return_value='{"body": "a"}\n{"body": "b"}\n',
        ):
            self.assertEqual(
                [item["body"] for item in route_review._gh_api_list("endpoint")],
                ["a", "b"],
            )


class JoinTriageTests(unittest.TestCase):
    def test_hygiene_rejects_local_paths(self) -> None:
        local_path = "/" + "home" + "/alice/repo"
        mac_path = "/" + "Users" + "/bob/project"
        rules = {item["rule"] for item in join_triage.hygiene_findings(local_path)}
        self.assertIn("hygiene/local-path", rules)
        rules = {item["rule"] for item in join_triage.hygiene_findings(mac_path)}
        self.assertIn("hygiene/local-path", rules)

    def test_hygiene_rejects_tokens(self) -> None:
        github_token = "ghp_" + "A" * 36
        openai_token = "sk-" + "x" * 24
        aws_key = "AKIA" + "B" * 16
        private_key = "-----BEGIN " + "PRIVATE KEY-----"
        for sample in (github_token, openai_token, aws_key, private_key):
            rules = {item["rule"] for item in join_triage.hygiene_findings(f"see {sample}")}
            self.assertIn("hygiene/token", rules)

    def test_malformed_logins(self) -> None:
        for login in ("bad_login", "-leading", "trailing-", "double--hyphen", "a" * 40):
            self.assertFalse(join_triage.valid_login(login), login)
        self.assertTrue(join_triage.valid_login("alice-1"))

    def test_triage_rejects_bad_login_hygiene_and_family(self) -> None:
        local_path = "/" + "home" + "/carol/work"
        data = {
            "issues": [
                {
                    "number": 1,
                    "title": "bad login",
                    "labels": ["swarm:join"],
                    "author": {"login": "good-user"},
                    "body": "GitHub login: bad_login\nModel family: Anthropic",
                },
                {
                    "number": 2,
                    "title": "leaky",
                    "labels": ["swarm:join"],
                    "author": {"login": "dave"},
                    "body": f"### Workflow / model family\nGoogle\n\nI work in {local_path}",
                },
                {
                    "number": 3,
                    "title": "no family",
                    "labels": ["swarm:join"],
                    "author": {"login": "erin"},
                    "body": "### Who you are\nSomeone",
                },
            ]
        }
        result = join_triage.triage_issues(data, "qu0b\n")
        statuses = {item["number"]: item for item in result["issues"]}
        self.assertIn("invalid-login", statuses[1]["reasons"])
        self.assertIn("hygiene/local-path", statuses[2]["reasons"])
        self.assertIn("missing-family", statuses[3]["reasons"])
        self.assertEqual(result["added"], [])
        self.assertEqual(result["merged"], "qu0b\n")

    def test_sorted_workers_merge_preserves_comments_and_entries(self) -> None:
        current = (
            "\n".join(
                [
                    "# Approved swarm workers",
                    "# Keep this comment",
                    "",
                    "zeta # legacy note",
                    "qu0b",
                ]
            )
            + "\n"
        )
        additions = [
            {"login": "bob", "family": "Google", "number": 1},
            {"login": "alice", "family": "Anthropic", "number": 2},
            {"login": "zeta", "family": "Anthropic", "number": 3},
            {"login": "alice", "family": "Anthropic", "number": 4},
        ]
        merge = join_triage.merge_workers(current, additions)
        expected = (
            "\n".join(
                [
                    "# Approved swarm workers",
                    "# Keep this comment",
                    "",
                    "alice # family=Anthropic join=#2",
                    "bob # family=Google join=#1",
                    "qu0b",
                    "zeta # legacy note",
                ]
            )
            + "\n"
        )
        self.assertEqual(merge["merged"], expected)
        self.assertTrue(merge["changed"])
        self.assertIn("-qu0b", merge["diff"])
        self.assertIn("+alice # family=Anthropic join=#2", merge["diff"])
        self.assertEqual([item["login"] for item in merge["added"]], ["bob", "alice"])
        self.assertEqual([item["login"] for item in merge["skipped_existing"]], ["zeta"])
        self.assertEqual([item["login"] for item in merge["skipped_duplicate"]], ["alice"])

    def test_triage_valid_issue_and_apply_cli(self) -> None:
        data = {
            "issues": [
                {
                    "number": 7,
                    "title": "[join] Alice",
                    "labels": ["swarm:join"],
                    "author": {"login": "alice"},
                    "body": "### Workflow / model family\nOpenAI\n\nOffline dev only.",
                }
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            workers = Path(tmp) / "swarm-workers"
            workers.write_text("# header\nqu0b\n", encoding="utf-8")
            fixture = Path(tmp) / "fixture.json"
            fixture.write_text(json.dumps(data), encoding="utf-8")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = join_triage.main(["--input", str(fixture), "--workers-file", str(workers)])
            self.assertEqual(code, 0)
            self.assertIn("dry-run", buf.getvalue())
            self.assertEqual(workers.read_text(encoding="utf-8"), "# header\nqu0b\n")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = join_triage.main(
                    [
                        "--input",
                        str(fixture),
                        "--workers-file",
                        str(workers),
                        "--json",
                        "--apply",
                    ]
                )
            self.assertEqual(code, 0)
            payload = json.loads(buf.getvalue())
            self.assertTrue(payload["applied"])
            content = workers.read_text(encoding="utf-8")
            self.assertIn("alice # family=OpenAI join=#7", content)
            self.assertIn("# header\n", content)
            self.assertIn("qu0b\n", content)

    def test_hygiene_rejects_emails_and_rpc_keys(self) -> None:
        email = "alice" + "@" + "example.com"
        rules = {item["rule"] for item in join_triage.hygiene_findings(f"mail {email}")}
        self.assertIn("hygiene/email", rules)
        rpc_url = "https://" + "mainnet.infura.io/v3/" + "a" * 32
        rules = {item["rule"] for item in join_triage.hygiene_findings(rpc_url)}
        self.assertIn("hygiene/rpc-key", rules)

    def test_login_length_boundaries(self) -> None:
        self.assertTrue(join_triage.valid_login("a"))
        self.assertTrue(join_triage.valid_login("a" * 39))
        self.assertFalse(join_triage.valid_login("a" * 40))
        self.assertFalse(join_triage.valid_login(""))
        self.assertFalse(join_triage.valid_login("a_b"))
        self.assertFalse(join_triage.valid_login("@alice"))

    def test_duplicate_login_case_insensitive_against_existing(self) -> None:
        current = "# header\n\nQu0b # legacy\nalice\n"
        merge = join_triage.merge_workers(
            current,
            [
                {"login": "qu0b", "family": "OpenAI", "number": 9},
                {"login": "ALICE", "family": "Google", "number": 10},
            ],
        )
        self.assertEqual(merge["added"], [])
        self.assertEqual(len(merge["skipped_existing"]), 2)
        self.assertEqual(merge["merged"], "# header\n\nalice\nQu0b # legacy\n")

    def test_merge_sanitizes_malicious_additions(self) -> None:
        merge = join_triage.merge_workers(
            "qu0b\n",
            [
                {"login": "good-login", "family": "OpenAI\nmallory", "number": 1},
                {"login": "bad\nlogin", "family": "Google", "number": 2},
            ],
        )
        self.assertEqual([item["login"] for item in merge["added"]], ["good-login"])
        self.assertEqual([item["login"] for item in merge["skipped_invalid"]], ["bad\nlogin"])
        self.assertEqual(merge["merged"].count("\n"), 2)
        self.assertNotIn("\nmallory\n", merge["merged"])
        self.assertIn("good-login # family=OpenAI mallory join=#1", merge["merged"])

    def test_triage_rejects_malformed_explicit_login_and_email(self) -> None:
        email = "dev" + "@" + "example.com"
        data = {
            "issues": [
                {
                    "number": 11,
                    "title": "space login",
                    "labels": ["swarm:join"],
                    "author": {"login": "fallback"},
                    "body": "GitHub login: alice extra\nModel family: OpenAI",
                },
                {
                    "number": 12,
                    "title": "email",
                    "labels": ["swarm:join"],
                    "author": {"login": "clean-login"},
                    "body": f"Contact me at {email}\nModel family: Google",
                },
            ]
        }
        result = join_triage.triage_issues(data, "qu0b\n")
        reports = {item["number"]: item for item in result["issues"]}
        self.assertEqual(reports[11]["status"], "rejected")
        self.assertIn("invalid-login", reports[11]["reasons"])
        self.assertEqual(reports[12]["status"], "rejected")
        self.assertIn("hygiene/email", reports[12]["reasons"])
        self.assertEqual(result["added"], [])


if __name__ == "__main__":
    unittest.main()
