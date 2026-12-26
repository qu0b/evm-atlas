#!/usr/bin/env python3
"""Offline unit tests for scripts/dev/merge_readiness.py (stdlib only)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest import mock


def _load_module() -> ModuleType:
    path = Path(__file__).with_name("merge_readiness.py")
    spec = importlib.util.spec_from_file_location("merge_readiness", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


MR = _load_module()

CODEOWNERS_TEXT = """
# Owner-only paths
*.md               @docs-team
/.github/          @qu0b
/scripts/ci/       @qu0b
/SWARM.md          @qu0b
/crates/evm-re/src/analysis/ @qu0b
/docs/*.md         @docs-lead
"""


def _make_pr(number: int, **overrides: Any) -> dict[str, Any]:
    pr: dict[str, Any] = {
        "number": number,
        "title": f"PR {number}",
        "body": "",
        "author": {"login": "worker"},
        "head_ref": f"work/pr-{number}",
        "head_sha": f"{number:040x}",
        "url": f"https://example.invalid/pull/{number}",
        "is_draft": False,
        "labels": [],
        "files": [],
        "statusCheckRollup": [{"name": "ci", "status": "COMPLETED", "conclusion": "SUCCESS"}],
    }
    pr.update(overrides)
    return pr


class CodeownersTests(unittest.TestCase):
    def test_parse_and_prefix_matching(self) -> None:
        rules = MR.parse_codeowners(CODEOWNERS_TEXT)
        self.assertGreaterEqual(len(rules), 6)
        paths, rule_patterns, owners = MR.match_codeowners(
            [
                "scripts/ci/hygiene.py",
                "SWARM.md",
                "crates/evm-re/src/analysis/lib.rs",
                "crates/evm-re/src/lib.rs",
            ],
            rules,
        )
        self.assertEqual(
            paths,
            [
                "SWARM.md",
                "crates/evm-re/src/analysis/lib.rs",
                "scripts/ci/hygiene.py",
            ],
        )
        self.assertIn("/scripts/ci/", rule_patterns)
        self.assertIn("/SWARM.md", rule_patterns)
        self.assertIn("/crates/evm-re/src/analysis/", rule_patterns)
        self.assertEqual(owners, ["@qu0b"])

    def test_glob_and_last_rule_wins(self) -> None:
        rules = MR.parse_codeowners(CODEOWNERS_TEXT)
        paths, rule_patterns, owners = MR.match_codeowners(["docs/guide.md", "README.md"], rules)
        self.assertEqual(paths, ["README.md", "docs/guide.md"])
        self.assertEqual(owners, ["@docs-lead", "@docs-team"])
        self.assertIn("/docs/*.md", rule_patterns)
        self.assertTrue(any(rule.matches("docs/guide.md") for rule in rules))
        self.assertFalse(
            any(rule.matches("docs/guide.md") for rule in rules if rule.pattern == "/scripts/ci/")
        )

    def test_pr_owner_required_flag(self) -> None:
        rules = MR.parse_codeowners(CODEOWNERS_TEXT)
        prs = MR.normalize_prs(
            [_make_pr(1, files=["scripts/ci/hygiene.py", "crates/evm-re/src/lib.rs"])],
            [],
            rules,
        )
        self.assertTrue(prs[0].owner_required)
        self.assertEqual(prs[0].codeowners_paths, ["scripts/ci/hygiene.py"])
        self.assertEqual(prs[0].codeowners_rules, ["/scripts/ci/"])

        clean = MR.normalize_prs([_make_pr(2, files=["crates/evm-re/src/lib.rs"])], [], rules)
        self.assertFalse(clean[0].owner_required)
        self.assertEqual(clean[0].codeowners_paths, [])

    def test_anchored_directory_and_wildcard_matching(self) -> None:
        rules = MR.parse_codeowners(
            """
# root-only anchor
/SWARM.md @qu0b  # inline comment
/docs/*.md @docs-team
/crates/evm-re/src/analysis/ @qu0b
*.toml @config
**/*.json @json
[optional section]
"""
        )
        self.assertFalse(rules[0].matches("docs/SWARM.md"))
        self.assertTrue(rules[0].matches("SWARM.md"))
        self.assertTrue(rules[1].matches("docs/guide.md"))
        self.assertFalse(rules[1].matches("docs/nested/guide.md"))
        self.assertTrue(rules[2].matches("crates/evm-re/src/analysis/mod.rs"))
        self.assertFalse(rules[2].matches("x/crates/evm-re/src/analysis/mod.rs"))
        self.assertTrue(rules[3].matches("nested/Cargo.toml"))
        self.assertTrue(rules[4].matches("Cargo.json"))
        self.assertTrue(rules[4].matches("a/b/Cargo.json"))

    def test_negation_and_comments(self) -> None:
        rules = MR.parse_codeowners(
            """
*.md @docs-team
!docs/private.md
!secret.txt
"""
        )
        paths, rule_patterns, owners = MR.match_codeowners(
            ["README.md", "docs/guide.md", "docs/private.md", "secret.txt"], rules
        )
        self.assertEqual(paths, ["README.md", "docs/guide.md"])
        self.assertEqual(rule_patterns, ["*.md"])
        self.assertEqual(owners, ["@docs-team"])

    def test_unanchored_directory_rule(self) -> None:
        rules = MR.parse_codeowners("vendor/ @ops\n")
        self.assertTrue(rules[0].matches("vendor/lib.rs"))
        self.assertTrue(rules[0].matches("crates/vendor/lib.rs"))
        self.assertFalse(rules[0].matches("vendorish/lib.rs"))


class OverlapTests(unittest.TestCase):
    def test_exact_overlap(self) -> None:
        self.assertEqual(MR.path_overlap_kind("src/lib.rs", "src/lib.rs"), "exact")
        left = _make_pr(1, files=["src/lib.rs"])
        right = _make_pr(2, files=["src/lib.rs"])
        edges = MR.compute_conflict_edges(MR.normalize_prs([left, right], [], []))
        self.assertEqual(len(edges), 1)
        self.assertEqual(edges[0]["overlaps"][0]["kind"], "exact")
        self.assertEqual(edges[0]["overlaps"][0]["path_a"], "src/lib.rs")

    def test_rust_module_split_overlap(self) -> None:
        self.assertEqual(MR.path_overlap_kind("src/foo.rs", "src/foo/mod.rs"), "module-split")
        self.assertEqual(MR.path_overlap_kind("src/foo.rs", "src/foo/bar.rs"), "module-split")
        self.assertEqual(MR.path_overlap_kind("src/foo/bar.rs", "src/foo.rs"), "module-split")
        self.assertEqual(
            MR.path_overlap_kind("src/selector.rs", "src/selector/mod.rs"), "module-split"
        )
        self.assertEqual(
            MR.path_overlap_kind("src/selector.rs", "src/selector/idioms/x.rs"),
            "module-split",
        )
        self.assertIsNone(MR.path_overlap_kind("src/foo.rs", "src/foo_bar.rs"))
        self.assertIsNone(MR.path_overlap_kind("src/foo.rs", "src/bar/mod.rs"))
        self.assertIsNone(MR.path_overlap_kind("src/foo.rs", "src/foo/README.md"))

        left = _make_pr(1, files=["src/foo.rs"])
        right = _make_pr(2, files=["src/foo/bar.rs"])
        edges = MR.compute_conflict_edges(MR.normalize_prs([left, right], [], []))
        self.assertEqual(edges[0]["overlaps"][0]["kind"], "module-split")

    def test_ci_status_checkrun_and_statuscontext_parsing(self) -> None:
        def status(rollup: list[dict[str, Any]]) -> str:
            return MR.derive_ci_status({"statusCheckRollup": rollup})

        self.assertEqual(status([{"__typename": "StatusContext", "state": "SUCCESS"}]), "green")
        self.assertEqual(status([{"__typename": "StatusContext", "state": "FAILURE"}]), "failing")
        self.assertEqual(status([{"__typename": "StatusContext", "state": "ERROR"}]), "failing")
        self.assertEqual(status([{"__typename": "StatusContext", "state": "PENDING"}]), "pending")
        self.assertEqual(status([{"__typename": "StatusContext", "state": "EXPECTED"}]), "pending")
        self.assertEqual(
            status(
                [
                    {"__typename": "CheckRun", "status": "COMPLETED", "conclusion": None},
                ]
            ),
            "unknown",
        )
        self.assertEqual(status([{"__typename": "CheckRun", "status": "IN_PROGRESS"}]), "pending")
        self.assertEqual(status([{"__typename": "CheckRun", "status": "REQUESTED"}]), "pending")
        self.assertEqual(
            status(
                [
                    {"__typename": "StatusContext", "state": "SUCCESS"},
                    {"__typename": "StatusContext", "state": "FAILURE"},
                ]
            ),
            "failing",
        )
        self.assertEqual(
            status(
                [
                    {"__typename": "StatusContext", "state": "SUCCESS"},
                    {"__typename": "CheckRun", "status": "QUEUED"},
                ]
            ),
            "pending",
        )
        self.assertEqual(
            status([{"name": "ci", "status": "COMPLETED", "conclusion": "SKIPPED"}]),
            "green",
        )
        self.assertEqual(
            MR.derive_ci_status(
                {
                    "ci_status": "",
                    "statusCheckRollup": [{"__typename": "StatusContext", "state": "SUCCESS"}],
                }
            ),
            "green",
        )
        self.assertEqual(MR.derive_ci_status({"ci": "pending"}), "pending")

    def test_merge_state_status_dirty_flags_attention(self) -> None:
        prs = [
            _make_pr(
                1,
                files=["a.rs"],
                mergeable="UNKNOWN",
                mergeStateStatus="DIRTY",
            )
        ]
        report = MR.build_report(prs, [], [])
        self.assertEqual(report["merge_order"], [])
        self.assertIn("merge-conflict", report["needs_attention"][0]["attention_reasons"])

    def test_no_conflict_for_disjoint_files(self) -> None:
        left = _make_pr(1, files=["a.rs"])
        right = _make_pr(2, files=["b/c.rs"])
        edges = MR.compute_conflict_edges(MR.normalize_prs([left, right], [], []))
        self.assertEqual(edges, [])


class ReportTests(unittest.TestCase):
    def test_connected_component_grouping_and_disjoint_wave(self) -> None:
        prs = [
            _make_pr(7, files=["src/a.rs"]),
            _make_pr(3, files=["src/b.rs"]),
            _make_pr(4, files=["src/a.rs", "src/c.rs"]),
            _make_pr(5, files=["src/c/mod.rs"]),
            _make_pr(6, files=["src/d.rs"], linked_issues=[99]),
            _make_pr(8, files=["src/e.rs"], linked_issues=[99]),
        ]
        report = MR.build_report(prs, [], [], repo="qu0b/evm-atlas")
        self.assertEqual(report["merge_order"], [3])
        self.assertEqual([pr["number"] for pr in report["disjoint_wave"]], [3])
        groups = report["conflict_groups"]
        self.assertEqual(len(groups), 2)
        self.assertEqual(groups[0]["numbers"], [4, 5, 7])
        self.assertIn("src/a.rs", groups[0]["overlapping_paths"])
        self.assertIn("src/c/mod.rs", groups[0]["overlapping_paths"])
        self.assertEqual(groups[1]["numbers"], [6, 8])
        self.assertEqual(groups[1]["shared_issues"], [99])
        self.assertEqual(report["summary"]["conflict_prs"], 5)
        self.assertEqual(report["summary"]["needs_attention"], 0)

    def test_disjoint_wave_order_is_deterministic(self) -> None:
        prs = [_make_pr(9, files=["z.rs"]), _make_pr(2, files=["a.rs"]), _make_pr(5)]
        report_one = MR.build_report(prs, [], [])
        report_two = MR.build_report(list(reversed(prs)), [], [])
        self.assertEqual(report_one["merge_order"], [2, 5, 9])
        self.assertEqual(report_two["merge_order"], [2, 5, 9])
        self.assertEqual(MR.render_json(report_one), MR.render_json(report_two))

    def test_draft_and_ci_filtering(self) -> None:
        prs = [
            _make_pr(1, files=["a.rs"], is_draft=True),
            _make_pr(
                2,
                files=["b.rs"],
                statusCheckRollup=[{"name": "ci", "status": "COMPLETED", "conclusion": "FAILURE"}],
            ),
            _make_pr(
                3,
                files=["c.rs"],
                statusCheckRollup=[{"name": "ci", "status": "IN_PROGRESS"}],
            ),
            _make_pr(4, files=["d.rs"], labels=["no-merge"]),
            _make_pr(5, files=["e.rs"]),
        ]
        report = MR.build_report(prs, [], [])
        self.assertEqual(report["merge_order"], [5])
        self.assertEqual([pr["number"] for pr in report["disjoint_wave"]], [5])
        attention = {pr["number"]: pr for pr in report["needs_attention"]}
        self.assertEqual(sorted(attention), [1, 2, 3, 4])
        self.assertIn("draft", attention[1]["attention_reasons"])
        self.assertIn("ci-failing", attention[2]["attention_reasons"])
        self.assertIn("ci-pending", attention[3]["attention_reasons"])
        self.assertIn("no-merge-label", attention[4]["attention_reasons"])

    def test_conflict_group_keeps_draft_members(self) -> None:
        prs = [
            _make_pr(1, files=["a.rs"]),
            _make_pr(2, files=["a.rs"], is_draft=True),
        ]
        report = MR.build_report(prs, [], [])
        self.assertEqual(report["merge_order"], [])
        self.assertEqual(len(report["conflict_groups"]), 1)
        self.assertEqual(report["conflict_groups"][0]["numbers"], [1, 2])
        self.assertEqual(report["needs_attention"], [])

    def test_review_status_cross_family(self) -> None:
        sha = f"{12:040x}"
        prs = [
            _make_pr(
                12,
                head_sha=sha,
                author_family="Anthropic",
                reviews=[{"verdict": "pass", "family": "OpenAI", "sha": sha}],
            ),
            _make_pr(
                13,
                head_sha=f"{13:040x}",
                author_family="Anthropic",
                reviews=[{"verdict": "pass", "family": "Anthropic", "sha": f"{13:040x}"}],
            ),
            _make_pr(
                14,
                head_sha=f"{14:040x}",
                author_family="Anthropic",
                reviews=[{"verdict": "pass", "family": "OpenAI", "sha": f"{99:040x}"}],
            ),
        ]
        report = MR.build_report(prs, [], [])
        statuses = {pr["number"]: pr["review_status"] for pr in report["disjoint_wave"]}
        self.assertEqual(statuses[12], "pass")
        self.assertEqual(statuses[13], "same-family")
        self.assertEqual(statuses[14], "stale")

    def test_review_status_from_review_issue_comment(self) -> None:
        sha = f"{7:040x}"
        issues = [
            {
                "number": 70,
                "title": "Review PR #7",
                "body": f"Review head SHA: {sha}\nAuthor model family: Anthropic",
                "labels": ["stream:review"],
                "comments": [
                    {"body": (f"verdict: pass\nfamily: OpenAI\nsha: {sha}\nagent: reviewer:test")}
                ],
            }
        ]
        report = MR.build_report([_make_pr(7, head_sha=sha, author_family="Anthropic")], issues, [])
        self.assertEqual(report["disjoint_wave"][0]["review_status"], "pass")

    def test_review_status_stale_review_issue_and_unknown_family(self) -> None:
        old_sha = f"{7:040x}"
        new_sha = f"{8:040x}"
        issues = [
            {
                "number": 71,
                "title": "[review] PR #7",
                "body": (
                    f"https://github.com/qu0b/evm-atlas/pull/7 "
                    f"(head SHA `{old_sha}`)\nAuthor model family: Anthropic"
                ),
                "labels": ["stream:review"],
                "comments": [
                    {
                        "body": (
                            f"verdict: pass\nfamily: OpenAI\nsha: {old_sha}\nagent: reviewer:test"
                        )
                    }
                ],
            },
            {
                "number": 72,
                "title": "Task comment without stream label",
                "body": "",
                "labels": ["swarm:ready"],
                "comments": [
                    {
                        "body": (
                            f"verdict: pass\nfamily: OpenAI\nsha: {new_sha}\nagent: reviewer:test"
                        )
                    }
                ],
            },
        ]
        prs = [
            _make_pr(7, head_sha=new_sha, author_family="Anthropic"),
            _make_pr(8, head_sha=f"{9:040x}", author_family="Anthropic"),
            _make_pr(
                9,
                head_sha=f"{10:040x}",
                author_family="Anthropic",
                reviews=[
                    {
                        "verdict": "pass",
                        "sha": f"{10:040x}",
                    }
                ],
            ),
        ]
        report = MR.build_report(prs, issues, [])
        statuses = {pr["number"]: pr["review_status"] for pr in report["disjoint_wave"]}
        self.assertEqual(statuses[7], "stale")
        self.assertEqual(statuses[8], "missing")
        self.assertEqual(statuses[9], "unknown-family")

    def test_author_family_from_pr_body_and_issue_prose_ignored(self) -> None:
        sha = f"{15:040x}"
        pr = _make_pr(
            15,
            head_sha=sha,
            body="## What changed\n\nAuthor model family: Anthropic\n",
            reviews=[{"verdict": "pass", "family": "OpenAI", "sha": sha}],
        )
        issues = [
            {
                "number": 91,
                "title": "Task",
                "body": "Mentions `Author model family:` in prose only.\nAuthor model family: OpenAI\n",
                "labels": [],
                "comments": [],
            },
            {
                "number": 92,
                "title": "[review] PR #15",
                "body": f"PR #15 head {sha}",
                "labels": ["stream:review"],
                "comments": [
                    {
                        "body": f"verdict: pass\nfamily: OpenAI\nsha: {sha}\nagent: r:t",
                    }
                ],
            },
        ]
        report = MR.build_report([pr], issues, [])
        entry = report["disjoint_wave"][0]
        self.assertEqual(entry["author_family"], "Anthropic")
        self.assertEqual(entry["review_status"], "pass")

        no_body_family = _make_pr(
            16,
            head_sha=f"{16:040x}",
            body="",
            linked_issues=[91],
            reviews=[{"verdict": "pass", "family": "OpenAI", "sha": f"{16:040x}"}],
        )
        report = MR.build_report([no_body_family], issues, [])
        entry = report["disjoint_wave"][0]
        self.assertEqual(entry["author_family"], "OpenAI")
        self.assertEqual(entry["review_status"], "same-family")

    def test_github_latest_review_commit_object_is_parsed_safely(self) -> None:
        head_sha = f"{11:040x}"
        old_sha = f"{12:040x}"
        records = MR._review_records_from_pr(
            {
                "latestReviews": [
                    {
                        "state": "APPROVED",
                        "commit": {"oid": ""},
                    },
                    {
                        "state": "APPROVED",
                        "commit": {"oid": old_sha},
                    },
                ]
            }
        )
        self.assertIsNone(records[0]["sha"])
        self.assertEqual(records[1]["sha"], old_sha)
        report = MR.build_report(
            [
                _make_pr(
                    11,
                    head_sha=head_sha,
                    author_family="Anthropic",
                    latestReviews=[{"state": "APPROVED", "commit": {"oid": old_sha}}],
                )
            ],
            [],
            [],
        )
        self.assertEqual(report["disjoint_wave"][0]["review_status"], "stale")

    def test_linked_issue_colon_syntax(self) -> None:
        prs = [
            _make_pr(1, files=["a.rs"], body="Closes: #42"),
            _make_pr(2, files=["b.rs"], body="Fixes #42"),
        ]
        report = MR.build_report(prs, [], [])
        self.assertEqual(report["conflict_groups"][0]["numbers"], [1, 2])
        self.assertEqual(report["conflict_groups"][0]["shared_issues"], [42])


class CliRenderingTests(unittest.TestCase):
    def _write_fixture(self, directory: str) -> tuple[Path, Path]:
        fixture = Path(directory) / "fixture.json"
        codeowners = Path(directory) / "CODEOWNERS"
        codeowners.write_text(CODEOWNERS_TEXT, encoding="utf-8")
        fixture.write_text(
            json.dumps(
                {
                    "pull_requests": [
                        _make_pr(
                            3,
                            title="Touch owned path",
                            files=["scripts/ci/hygiene.py"],
                        ),
                        _make_pr(1, title="Disjoint work", files=["a.rs"]),
                        _make_pr(
                            2,
                            title="Broken CI",
                            files=["b.rs"],
                            statusCheckRollup=[
                                {
                                    "name": "ci",
                                    "status": "COMPLETED",
                                    "conclusion": "FAILURE",
                                }
                            ],
                        ),
                    ],
                    "issues": [],
                }
            ),
            encoding="utf-8",
        )
        return fixture, codeowners

    def test_cli_markdown_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture, codeowners = self._write_fixture(tmp)
            out = StringIO()
            with redirect_stdout(out), redirect_stderr(StringIO()):
                code = MR.main(
                    [
                        "--input",
                        str(fixture),
                        "--codeowners",
                        str(codeowners),
                        "--repo",
                        "qu0b/evm-atlas",
                    ]
                )
            self.assertEqual(code, 0)
            markdown = out.getvalue()
            self.assertIn("# Merge readiness report: qu0b/evm-atlas", markdown)
            self.assertIn("## Ready / Disjoint Wave", markdown)
            self.assertIn("## Conflict Groups", markdown)
            self.assertIn("## Needs Attention", markdown)
            self.assertIn("owner-required", markdown)
            self.assertIn("#1", markdown)
            self.assertIn("#2", markdown)
            self.assertLess(markdown.index("**#1**"), markdown.index("**#3**"))

            json_out = StringIO()
            with redirect_stdout(json_out), redirect_stderr(StringIO()):
                code = MR.main(
                    [
                        "--input",
                        str(fixture),
                        "--codeowners",
                        str(codeowners),
                        "--json",
                    ]
                )
            self.assertEqual(code, 0)
            payload = json.loads(json_out.getvalue())
            self.assertEqual(payload["merge_order"], [1, 3])
            self.assertEqual(payload["summary"]["needs_attention"], 1)
            owned = payload["disjoint_wave"][1]
            self.assertTrue(owned["owner_required"])
            self.assertEqual(owned["codeowners_paths"], ["scripts/ci/hygiene.py"])
            self.assertEqual(payload["needs_attention"][0]["number"], 2)

    def test_cli_json_list_fixture_and_bad_input(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "list.json"
            fixture.write_text(json.dumps([_make_pr(4, files=["only.rs"])]), encoding="utf-8")
            out = StringIO()
            with redirect_stdout(out), redirect_stderr(StringIO()):
                code = MR.main(["--input", str(fixture), "--json"])
            self.assertEqual(code, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["merge_order"], [4])

            err = StringIO()
            with redirect_stdout(StringIO()), redirect_stderr(err):
                code = MR.main(["--input", str(Path(tmp) / "missing.json")])
            self.assertEqual(code, 2)
            self.assertIn("merge_readiness:", err.getvalue())

            scalar = Path(tmp) / "scalar.json"
            scalar.write_text('"not an object"', encoding="utf-8")
            err = StringIO()
            with redirect_stdout(StringIO()), redirect_stderr(err):
                code = MR.main(["--input", str(scalar)])
            self.assertEqual(code, 2)
            self.assertIn("merge_readiness:", err.getvalue())

    def test_live_fetch_uses_high_limit_and_read_only_commands(self) -> None:
        prs = [_make_pr(1, files=["a.rs"])]
        issues = [{"number": 2, "title": "x", "body": "", "labels": [], "comments": []}]
        calls: list[list[str]] = []

        def fake_run_gh(args: list[str]) -> Any:
            calls.append(args)
            if args[0] == "pr":
                return prs
            return issues

        with mock.patch.object(MR, "_run_gh", side_effect=fake_run_gh):
            data = MR.fetch_live("qu0b/evm-atlas")
        self.assertEqual(data["pull_requests"], prs)
        self.assertEqual(data["issues"], issues)
        self.assertEqual([call[:2] for call in calls], [["pr", "list"], ["issue", "list"]])
        pr_call = calls[0]
        issue_call = calls[1]
        self.assertGreaterEqual(int(pr_call[pr_call.index("--limit") + 1]), 100)
        self.assertGreaterEqual(int(issue_call[issue_call.index("--limit") + 1]), 100)
        for call in calls:
            self.assertNotIn("merge", call)
            self.assertNotIn("edit", call)
            self.assertNotIn("close", call)

    def test_live_fetch_falls_back_to_min_fields_with_high_limit(self) -> None:
        calls: list[list[str]] = []

        def fake_run_gh(args: list[str]) -> Any:
            calls.append(args)
            if args[0] == "pr" and len(calls) == 1:
                raise RuntimeError("unsupported field" + 1000 * ".")
            if args[0] == "pr":
                return []
            return []

        err = StringIO()
        with mock.patch.object(MR, "_run_gh", side_effect=fake_run_gh), redirect_stderr(err):
            data = MR.fetch_live("qu0b/evm-atlas")
        # The report looks the same without this data, so its absence must be said.
        self.assertIn("reviews on GitHub and conflicts with the base are missing", err.getvalue())
        self.assertLess(len(err.getvalue()), 400)
        self.assertEqual(data, {"pull_requests": [], "issues": []})
        self.assertEqual(len(calls), 3)
        self.assertNotIn("latestReviews", calls[1][calls[1].index("--json") + 1])
        self.assertGreaterEqual(int(calls[1][calls[1].index("--limit") + 1]), 100)

    def test_deterministic_output_with_review_issues(self) -> None:
        sha = f"{13:040x}"
        prs = [
            _make_pr(13, head_sha=sha, author_family="Anthropic", files=["a.rs"]),
            _make_pr(14, head_sha=f"{14:040x}", author_family="OpenAI", files=["b.rs"]),
        ]
        issues = [
            {
                "number": 90,
                "title": "[review] PR #13",
                "body": f"PR #13 head {sha}",
                "labels": ["stream:review"],
                "comments": [
                    {"body": f"verdict: pass\nfamily: OpenAI\nsha: {sha}"},
                ],
            }
        ]
        one = MR.build_report(prs, issues, [])
        two = MR.build_report(list(reversed(prs)), list(reversed(issues)), [])
        self.assertEqual(MR.render_json(one), MR.render_json(two))
        self.assertEqual(MR.render_markdown(one), MR.render_markdown(two))


class Repository:
    """A real repository, whose `main` has one file with nine lines."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.git("init", "--quiet", "--initial-branch=main")
        self.write("a.txt", [str(n) for n in range(1, 10)])
        self.base = self.commit()

    def git(self, *args: str) -> str:
        identity = ("-c", "user.name=x", "-c", "user.email=x", "-c", "commit.gpgsign=false")
        command = ["git", "-C", str(self.path), *identity, *args]
        return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()

    def write(self, name: str, lines: list[str]) -> None:
        (self.path / name).write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")

    def commit(self) -> str:
        self.git("add", "--all")
        self.git("commit", "--quiet", "--message", "x")
        return self.git("rev-parse", "HEAD")

    def branch(self, start: str, line: int, text: str, name: str = "a.txt") -> str:
        """Commit on top of `start` with one line of a file changed, and return the commit."""
        self.git("checkout", "--quiet", "--detach", start)
        lines = (self.path / "a.txt").read_text(encoding="utf-8").splitlines()
        lines[line - 1] = text
        self.write(name, lines)
        return self.commit()

    def simulate(self, prs: list[dict[str, Any]]) -> dict[str, Any]:
        base = {"name": "main", "sha": self.base}
        return MR.simulate_merges(self.path, base, MR.normalize_prs(prs, [], []))


class SimulationTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.repo = Repository(self.tmp)

    def test_the_same_file_is_no_conflict_but_the_same_line_is(self) -> None:
        heads = [
            self.repo.branch(self.repo.base, 1, "one"),
            self.repo.branch(self.repo.base, 9, "nine"),
            self.repo.branch(self.repo.base, 1, "uno"),
        ]
        prs = [_make_pr(n, head_sha=sha, files=["a.txt"]) for n, sha in enumerate(heads, 1)]
        self.assertEqual(MR.build_report(prs, [], [])["merge_order"], [])
        simulation = self.repo.simulate(prs)
        for method in ("merge", "squash"):
            self.assertEqual(simulation[method]["merged"], [1, 2])
            self.assertEqual(simulation[method]["conflicts"], [{"number": 3, "paths": ["a.txt"]}])

    def test_a_stack_needs_merge_commits_and_comes_in_its_own_order(self) -> None:
        lower = self.repo.branch(self.repo.base, 5, "lower")
        middle = self.repo.branch(lower, 5, "middle")
        upper = self.repo.branch(middle, 5, "upper")
        # The numbers are the reverse of the stack.
        prs = [
            _make_pr(1, head_sha=upper, baseRefName="work/pr-2"),
            _make_pr(2, head_sha=middle, baseRefName="work/pr-3"),
            _make_pr(3, head_sha=lower, baseRefName="main"),
        ]
        simulation = self.repo.simulate(prs)
        self.assertEqual(
            simulation["order"],
            [
                {"number": 3, "base_ref": "main", "contains": []},
                {"number": 2, "base_ref": "work/pr-3", "contains": [3]},
                {"number": 1, "base_ref": "work/pr-2", "contains": [2, 3]},
            ],
        )
        self.assertEqual(simulation["merge"], {"merged": [3, 2, 1], "conflicts": []})
        self.assertEqual(simulation["squash"]["merged"], [3])
        self.assertEqual([c["number"] for c in simulation["squash"]["conflicts"]], [2, 1])

        text = MR.render_simulation(simulation)
        self.assertIn("**Merge commits:** 3 merge, 0 conflict", text)
        self.assertIn("**Squashed:** 1 merge, 2 conflict", text)
        self.assertIn("1. #3\n", text)
        self.assertIn("3. #1, contains #2, #3, goes into `work/pr-2` until", text)

    def test_only_ready_prs_are_merged(self) -> None:
        head = self.repo.branch(self.repo.base, 1, "one")
        other = self.repo.branch(self.repo.base, 1, "other")
        prs = [
            _make_pr(1, head_sha=other, is_draft=True),
            _make_pr(2, head_sha=other, labels=["no-merge"]),
            _make_pr(3, head_sha=other, statusCheckRollup=[]),
            _make_pr(4, head_sha=head),
            _make_pr(5, head_sha=head),
        ]
        simulation = self.repo.simulate(prs)
        # Two PRs with one head: the second adds nothing, and neither waits for the other.
        self.assertEqual(simulation["merge"], {"merged": [4, 5], "conflicts": []})
        self.assertEqual([step["contains"] for step in simulation["order"]], [[], [4]])

    def test_paths_are_reported_as_they_are(self) -> None:
        name = "with space \u00e9.txt"
        heads = [self.repo.branch(self.repo.base, 1, text, name) for text in ("one", "two")]
        prs = [_make_pr(n, head_sha=sha) for n, sha in enumerate(heads, 1)]
        self.assertEqual(
            self.repo.simulate(prs)["merge"]["conflicts"], [{"number": 2, "paths": [name]}]
        )

    def test_heads_are_downloaded_and_nothing_else_changes(self) -> None:
        head = self.repo.branch(self.repo.base, 1, "one")
        self.repo.git("update-ref", "refs/pull/1/head", head)
        self.repo.git("checkout", "--quiet", "main")
        clone = Path(self.enterContext(tempfile.TemporaryDirectory()))
        subprocess.run(["git", "init", "--quiet", str(clone)], check=True)
        before = sorted(p for p in clone.rglob("*") if "objects" not in p.parts)

        base = MR.fetch_heads(clone, str(self.repo.path), [head])
        self.assertEqual(base, {"name": "main", "sha": self.repo.base})
        prs = MR.normalize_prs([_make_pr(1, head_sha=head)], [], [])
        self.assertEqual(MR.simulate_merges(clone, base, prs)["merge"]["merged"], [1])
        self.assertEqual(sorted(p for p in clone.rglob("*") if "objects" not in p.parts), before)

    def test_missing_commits_and_repositories_are_errors(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "git merge-base failed"):
            missing = [_make_pr(n) for n in (1, 2)]
            self.repo.simulate(missing)
        with self.assertRaisesRegex(RuntimeError, "git ls-remote failed"):
            MR.fetch_heads(self.repo.path, str(self.tmp / "missing"), [])

    def test_the_command_line_adds_the_simulation(self) -> None:
        head = self.repo.branch(self.repo.base, 1, "one")
        data = {"pull_requests": [_make_pr(7, head_sha=head)], "issues": []}
        base = {"name": "main", "sha": self.repo.base}
        arguments = ["--simulate", str(self.repo.path)]
        with (
            mock.patch.object(MR, "fetch_live", return_value=data),
            mock.patch.object(MR, "fetch_heads", return_value=base) as fetch,
        ):
            for extra in ([], ["--json"]):
                out = StringIO()
                with redirect_stdout(out):
                    self.assertEqual(MR.main([*arguments, *extra]), 0)
                if extra:
                    simulation = json.loads(out.getvalue())["merge_simulation"]
                    self.assertEqual(simulation["squash"]["merged"], [7])
                else:
                    self.assertIn("## Merge Simulation", out.getvalue())
                    self.assertIn("1. #7\n", out.getvalue())
        url = "https://github.com/qu0b/evm-atlas.git"
        fetch.assert_called_with(self.repo.path, url, [head])
        with self.assertRaises(SystemExit), redirect_stderr(StringIO()):
            MR.main([*arguments, "--input", "fixture.json"])


if __name__ == "__main__":
    unittest.main()
