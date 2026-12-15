#!/usr/bin/env python3
"""Offline unit tests for scripts/dev/merge_readiness.py (stdlib only)."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from types import ModuleType
from typing import Any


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
        self.assertIsNone(MR.path_overlap_kind("src/foo.rs", "src/foo_bar.rs"))
        self.assertIsNone(MR.path_overlap_kind("src/foo.rs", "src/bar/mod.rs"))

        left = _make_pr(1, files=["src/foo.rs"])
        right = _make_pr(2, files=["src/foo/bar.rs"])
        edges = MR.compute_conflict_edges(MR.normalize_prs([left, right], [], []))
        self.assertEqual(edges[0]["overlaps"][0]["kind"], "module-split")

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
        report = MR.build_report([_make_pr(7, head_sha=sha)], issues, [])
        self.assertEqual(report["disjoint_wave"][0]["review_status"], "pass")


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


if __name__ == "__main__":
    unittest.main()
