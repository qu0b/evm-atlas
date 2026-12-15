#!/usr/bin/env python3
"""Read-only PR conflict-matrix and merge-readiness planner for evm-atlas.

The tool analyzes open pull requests, builds a pairwise file-overlap conflict graph
(including Rust module-split collisions such as ``foo.rs`` vs ``foo/mod.rs``),
flags CODEOWNERS paths, CI status and cross-family review status, and renders a
deterministic conflict-free merge order as Markdown (default) or JSON.

It is pure read-only: live mode only calls ``gh pr list`` and ``gh issue list``.
Offline fixture mode (``--input fixture.json``) never touches the network.

Fixture shape (all keys except ``pull_requests`` are optional)::

    {
      "pull_requests": [
        {
          "number": 12,
          "title": "Add feature",
          "body": "Closes #5",
          "author": {"login": "alice"},
          "author_family": "Anthropic",
          "head_ref": "work/feature",
          "head_sha": "0123456789abcdef0123456789abcdef01234567",
          "url": "https://example.invalid/pr/12",
          "is_draft": false,
          "labels": ["stream:docs-infra"],
          "files": ["scripts/dev/tool.py"],
          "statusCheckRollup": [
            {"name": "ci", "status": "COMPLETED", "conclusion": "SUCCESS"}
          ],
          "reviews": [
            {"verdict": "pass", "family": "OpenAI", "sha": "0123...4567"}
          ]
        }
      ],
      "issues": [
        {"number": 5, "title": "Task", "body": "Author model family: Anthropic"}
      ]
    }
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SHA_RE = re.compile(r"\b([0-9a-f]{40})\b", re.IGNORECASE)
LINKED_ISSUE_RE = re.compile(
    r"\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s+#(\d+)\b", re.IGNORECASE
)
VERDICT_RE = re.compile(r"^\s*verdict:\s*(pass|changes|no-verdict)\s*$", re.IGNORECASE | re.M)
FAMILY_RE = re.compile(r"^\s*family:\s*(.+?)\s*$", re.IGNORECASE | re.M)
REVIEW_SHA_RE = re.compile(r"^\s*sha:\s*([0-9a-f]{40})\b", re.IGNORECASE | re.M)
AUTHOR_FAMILY_RE = re.compile(
    r"(?:author\s+model\s+family|author\s+family)\s*[:=]\s*([^\n]+)", re.IGNORECASE
)

CI_GREEN_VALUES = {"green", "pass", "passing", "success", "successful", "ok"}
CI_FAIL_VALUES = {"red", "fail", "failing", "failure", "failed", "error", "errored"}
CI_PENDING_VALUES = {"pending", "running", "in_progress", "queued", "expected", "waiting"}
FAILED_CHECK_VALUES = {
    "FAILURE",
    "ERROR",
    "TIMED_OUT",
    "CANCELLED",
    "ACTION_REQUIRED",
    "STARTUP_FAILURE",
    "FAILED",
    "FAIL",
}
OK_CHECK_VALUES = {"SUCCESS", "NEUTRAL", "SKIPPED", "PASS", "PASSED", "OK"}
PENDING_CHECK_VALUES = {"PENDING", "IN_PROGRESS", "QUEUED", "EXPECTED", "WAITING", "RUNNING"}
CONFLICTING_MERGEABLE_VALUES = {"CONFLICTING", "DIRTY"}

FULL_PR_FIELDS = (
    "number,title,body,author,headRefName,headRefOid,isDraft,labels,files,"
    "statusCheckRollup,url,mergeable,mergeStateStatus,reviewDecision,latestReviews"
)
MIN_PR_FIELDS = (
    "number,title,body,author,headRefName,headRefOid,isDraft,labels,files,statusCheckRollup,url"
)
ISSUE_FIELDS = "number,title,body,state,labels,comments"


def normalize_repo_path(path: str) -> str:
    """Normalize a repository-relative path to POSIX form."""
    text = str(path).strip().replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text.lstrip("/")


@dataclass(frozen=True)
class CodeownersRule:
    """One parsed CODEOWNERS line."""

    pattern: str
    owners: tuple[str, ...]

    def matches(self, path: str) -> bool:
        """Return True when the repository-relative POSIX *path* matches this rule."""
        pattern = self.pattern.strip()
        if pattern.startswith("/"):
            pattern = pattern[1:]
        if not pattern:
            return False
        if pattern.endswith("/"):
            prefix = pattern.rstrip("/")
            return path == prefix or path.startswith(prefix + "/")
        has_glob = any(ch in pattern for ch in "*?[")
        if has_glob:
            return fnmatch.fnmatchcase(path, pattern)
        if "/" in pattern:
            return path == pattern or path.startswith(pattern + "/")
        return path == pattern or path.rsplit("/", 1)[-1] == pattern


def parse_codeowners(text: str) -> list[CodeownersRule]:
    """Parse CODEOWNERS text into ordered rules (last matching rule wins)."""
    rules: list[CodeownersRule] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("["):
            continue
        line = line.split(" #", 1)[0].strip()
        parts = line.split()
        if len(parts) < 2:
            continue
        pattern = parts[0]
        owners = tuple(tok for tok in parts[1:] if tok.startswith("@") or "@" in tok)
        if not owners:
            continue
        rules.append(CodeownersRule(pattern=pattern, owners=owners))
    return rules


def load_codeowners(path: Path) -> list[CodeownersRule]:
    """Load CODEOWNERS rules from *path*, returning no rules when the file is absent."""
    if not path.is_file():
        return []
    return parse_codeowners(path.read_text(encoding="utf-8"))


def match_codeowners(
    files: list[str], rules: list[CodeownersRule]
) -> tuple[list[str], list[str], list[str]]:
    """Return (matched PR paths, winning rule patterns, owners) for *files*."""
    matched_paths: set[str] = set()
    matched_rules: set[str] = set()
    owners: set[str] = set()
    for file_path in files:
        winner: CodeownersRule | None = None
        for rule in rules:
            if rule.matches(file_path):
                winner = rule
        if winner is not None:
            matched_paths.add(file_path)
            matched_rules.add(winner.pattern)
            owners.update(winner.owners)
    return sorted(matched_paths), sorted(matched_rules), sorted(owners)


def _file_paths(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: set[str] = set()
    for item in raw:
        if isinstance(item, str):
            candidate = item
        elif isinstance(item, dict):
            candidate = str(item.get("path") or item.get("filename") or item.get("name") or "")
        else:
            continue
        normalized = normalize_repo_path(candidate)
        if normalized:
            out.add(normalized)
    return sorted(out)


def _labels(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: set[str] = set()
    for item in raw:
        if isinstance(item, str):
            out.add(item)
        elif isinstance(item, dict):
            name = item.get("name") or item.get("label")
            if name:
                out.add(str(name))
    return sorted(out)


def _login(raw: Any) -> str:
    if isinstance(raw, str):
        return raw.lstrip("@")
    if isinstance(raw, dict):
        return str(raw.get("login") or raw.get("name") or "")
    return ""


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _linked_issues(raw_pr: dict[str, Any]) -> list[int]:
    issues: set[int] = set()
    raw_links = raw_pr.get("linked_issues")
    if isinstance(raw_links, list):
        for item in raw_links:
            parsed = _as_int(item, -1)
            if parsed > 0:
                issues.add(parsed)
    body = str(raw_pr.get("body") or "")
    for match in LINKED_ISSUE_RE.finditer(body):
        issues.add(int(match.group(1)))
    return sorted(issues)


def normalize_ci_explicit(value: Any) -> str | None:
    """Map a human/API CI status string to green|failing|pending|unknown."""
    if value is None:
        return None
    text = str(value).strip().lower().replace("-", "_")
    if text in CI_GREEN_VALUES:
        return "green"
    if text in CI_FAIL_VALUES:
        return "failing"
    if text in CI_PENDING_VALUES:
        return "pending"
    return "unknown"


def _check_entries(raw_pr: dict[str, Any]) -> Any:
    if raw_pr.get("statusCheckRollup") is not None:
        return raw_pr.get("statusCheckRollup")
    return raw_pr.get("checks")


def derive_ci_status(raw_pr: dict[str, Any]) -> str:
    """Derive green|failing|pending|unknown CI status from explicit status or rollup."""
    explicit = raw_pr.get("ci_status", raw_pr.get("ci"))
    normalized = normalize_ci_explicit(explicit)
    if normalized is not None:
        return normalized
    checks = _check_entries(raw_pr)
    if not isinstance(checks, list) or not checks:
        return "unknown"
    statuses: list[str] = []
    for check in checks:
        if isinstance(check, str):
            mapped = normalize_ci_explicit(check)
            if mapped:
                statuses.append(mapped)
            continue
        if not isinstance(check, dict):
            continue
        conclusion = str(check.get("conclusion") or check.get("state") or "").strip().upper()
        status = str(check.get("status") or "").strip().upper()
        if status in PENDING_CHECK_VALUES:
            statuses.append("pending")
        elif conclusion in FAILED_CHECK_VALUES:
            statuses.append("failing")
        elif conclusion in OK_CHECK_VALUES:
            statuses.append("green")
        elif conclusion in PENDING_CHECK_VALUES:
            statuses.append("pending")
        elif conclusion:
            statuses.append("unknown")
        else:
            statuses.append("pending" if status else "unknown")
    if not statuses:
        return "unknown"
    if "failing" in statuses:
        return "failing"
    if "pending" in statuses:
        return "pending"
    if all(status == "green" for status in statuses):
        return "green"
    return "unknown"


def _normalize_verdict(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip().lower().replace("_", "-")
    if text in {"pass", "passed", "approve", "approved"}:
        return "pass"
    if text in {"changes", "change-requested", "requested-changes", "changes-requested"}:
        return "changes"
    if text in {"no-verdict", "no verdict", "novdict"}:
        return "no-verdict"
    if "change" in text:
        return "changes"
    return text


def normalize_review_status(value: Any) -> str:
    """Map explicit review status strings to the canonical vocabulary."""
    if value is None:
        return "missing"
    text = str(value).strip().lower().replace("_", "-")
    if text in {"pass", "passed", "approved", "green"}:
        return "pass"
    if text in {"changes", "change-requested", "requested-changes"}:
        return "changes"
    if text in {"no-verdict", "no verdict"}:
        return "no-verdict"
    if text in {"same-family", "same family"}:
        return "same-family"
    if text in {"stale", "outdated"}:
        return "stale"
    if text in {"", "none", "missing", "unknown"}:
        return "missing"
    return text


def _norm_family(value: Any) -> str:
    if value is None:
        return ""
    return " ".join(str(value).strip().lower().split())


def _review_records_from_pr(raw_pr: dict[str, Any]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    candidates: list[Any] = []
    for key in ("reviews", "latestReviews"):
        value = raw_pr.get(key)
        if isinstance(value, list):
            candidates.extend(value)
    if isinstance(raw_pr.get("review"), dict):
        candidates.append(raw_pr["review"])
    for item in candidates:
        if not isinstance(item, dict):
            continue
        verdict = item.get("verdict")
        if verdict is None:
            state = item.get("state") or item.get("conclusion")
            if state is not None:
                verdict = state
        family = item.get("family") or item.get("review_family")
        sha = item.get("sha") or item.get("commit") or item.get("head_sha") or item.get("commit_id")
        records.append({"verdict": verdict, "family": family, "sha": sha})
    if raw_pr.get("review_verdict") is not None or raw_pr.get("review_family") is not None:
        records.append(
            {
                "verdict": raw_pr.get("review_verdict"),
                "family": raw_pr.get("review_family"),
                "sha": raw_pr.get("review_sha") or raw_pr.get("reviewed_sha"),
            }
        )
    return records


def _extract_issue_reviews(
    issues: list[dict[str, Any]], prs_by_sha: dict[str, int]
) -> dict[int, list[dict[str, Any]]]:
    """Extract review verdicts from linked review-issue comments keyed by PR number."""
    records: dict[int, list[dict[str, Any]]] = {}
    if not prs_by_sha:
        return records
    for issue in issues:
        body = str(issue.get("body") or "")
        issue_targets = {sha.lower() for sha in SHA_RE.findall(body) if sha.lower() in prs_by_sha}
        comments = issue.get("comments") or []
        if not isinstance(comments, list):
            continue
        for comment in comments:
            if isinstance(comment, dict):
                text = str(comment.get("body") or "")
            elif isinstance(comment, str):
                text = comment
            else:
                continue
            verdict_match = VERDICT_RE.search(text)
            if not verdict_match:
                continue
            family_match = FAMILY_RE.search(text)
            sha_match = REVIEW_SHA_RE.search(text)
            if sha_match:
                shas = {sha_match.group(1).lower()}
            else:
                shas = issue_targets
            for sha in shas:
                pr_number = prs_by_sha.get(sha)
                if pr_number is None:
                    continue
                records.setdefault(pr_number, []).append(
                    {
                        "verdict": verdict_match.group(1),
                        "family": family_match.group(1) if family_match else None,
                        "sha": sha,
                    }
                )
    return records


def compute_review_status(
    raw_pr: dict[str, Any], records: list[dict[str, Any]], author_family: str
) -> str:
    """Compute cross-family review status for a PR head SHA."""
    explicit = raw_pr.get("review_status", raw_pr.get("reviewStatus"))
    if explicit is not None:
        return normalize_review_status(explicit)
    head_sha = _head_sha(raw_pr)
    if not records:
        return "missing"
    author = _norm_family(author_family)
    stale = False
    same_family = False
    changes = False
    no_verdict = False
    unknown_family_pass = False
    for record in records:
        verdict = _normalize_verdict(record.get("verdict"))
        family = _norm_family(record.get("family"))
        sha = str(record.get("sha") or "").strip().lower()
        if verdict == "pass":
            if sha and head_sha and sha != head_sha:
                stale = True
                continue
            if family and author and family == author:
                same_family = True
                continue
            if family and author:
                return "pass"
            unknown_family_pass = True
            continue
        if verdict == "changes":
            changes = True
        elif verdict == "no-verdict":
            no_verdict = True
    if unknown_family_pass:
        return "pass"
    if stale:
        return "stale"
    if same_family:
        return "same-family"
    if changes:
        return "changes"
    if no_verdict:
        return "no-verdict"
    return "missing"


def rust_module_root(path: str) -> str | None:
    """Return the Rust module root path for a .rs file, or None for non-Rust paths."""
    if not path.endswith(".rs"):
        return None
    if path == "mod.rs":
        return "."
    if path.endswith("/mod.rs"):
        return path[: -len("/mod.rs")]
    return path[: -len(".rs")]


def path_overlap_kind(path_a: str, path_b: str) -> str | None:
    """Return 'exact' or 'module-split' when two repo paths collide, else None."""
    if path_a == path_b:
        return "exact"
    if not (path_a.endswith(".rs") and path_b.endswith(".rs")):
        return None
    root_a = rust_module_root(path_a)
    root_b = rust_module_root(path_b)
    if root_a is None or root_b is None:
        return None
    if root_a == root_b:
        return "module-split"
    dir_a = root_a.rstrip("/") + "/"
    dir_b = root_b.rstrip("/") + "/"
    if path_b.startswith(dir_a) or path_a.startswith(dir_b):
        return "module-split"
    return None


def _head_sha(raw_pr: dict[str, Any]) -> str:
    head = raw_pr.get("head")
    nested = head.get("sha") if isinstance(head, dict) else None
    value = raw_pr.get("head_sha") or raw_pr.get("headRefOid") or raw_pr.get("headSha") or nested
    return str(value or "").strip().lower()


def _head_ref(raw_pr: dict[str, Any]) -> str:
    head = raw_pr.get("head")
    if isinstance(head, dict) and head.get("ref"):
        return str(head["ref"])
    return str(raw_pr.get("head_ref") or raw_pr.get("headRefName") or "")


def _author_family(
    raw_pr: dict[str, Any],
    labels: list[str],
    linked_issues: list[int],
    issues_by_number: dict[int, dict[str, Any]],
) -> str:
    direct = raw_pr.get("author_family") or raw_pr.get("authorFamily")
    if direct:
        return str(direct)
    for label in labels:
        lowered = label.lower()
        for prefix in ("family:", "author-family:", "model-family:"):
            if lowered.startswith(prefix):
                return label[len(prefix) :].strip()
    for number in linked_issues:
        issue = issues_by_number.get(number)
        if not issue:
            continue
        match = AUTHOR_FAMILY_RE.search(str(issue.get("body") or ""))
        if match:
            return match.group(1).strip()
        for label in issue.get("labels", []):
            lowered = label.lower()
            for prefix in ("family:", "author-family:", "model-family:"):
                if lowered.startswith(prefix):
                    return label[len(prefix) :].strip()
    return ""


@dataclass
class PullRequest:
    number: int
    title: str
    url: str
    body: str
    author: str
    author_family: str
    head_ref: str
    head_sha: str
    draft: bool
    files: list[str]
    labels: list[str]
    ci_status: str
    review_status: str
    owner_required: bool
    codeowners_paths: list[str]
    codeowners_rules: list[str]
    codeowners_owners: list[str]
    linked_issues: list[int]
    no_merge: bool
    mergeable: str
    attention_reasons: list[str] = field(default_factory=list)

    def to_entry(self) -> dict[str, Any]:
        """Serialize the PR into a deterministic report entry."""
        return {
            "number": self.number,
            "title": self.title,
            "url": self.url,
            "author": self.author,
            "author_family": self.author_family,
            "head_ref": self.head_ref,
            "head_sha": self.head_sha,
            "draft": self.draft,
            "files": self.files,
            "labels": self.labels,
            "linked_issues": self.linked_issues,
            "ci_status": self.ci_status,
            "review_status": self.review_status,
            "owner_required": self.owner_required,
            "codeowners_paths": self.codeowners_paths,
            "codeowners_rules": self.codeowners_rules,
            "codeowners_owners": self.codeowners_owners,
            "no_merge": self.no_merge,
            "mergeable": self.mergeable,
            "attention_reasons": self.attention_reasons,
        }


def _normalize_issues(raw_issues: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_issues, list):
        return []
    issues: list[dict[str, Any]] = []
    for raw in raw_issues:
        if not isinstance(raw, dict):
            continue
        number = _as_int(raw.get("number", raw.get("id")), 0)
        if number <= 0:
            continue
        comments = raw.get("comments")
        issues.append(
            {
                "number": number,
                "title": str(raw.get("title") or ""),
                "body": str(raw.get("body") or ""),
                "state": str(raw.get("state") or "OPEN"),
                "labels": _labels(raw.get("labels")),
                "comments": comments if isinstance(comments, list) else [],
            }
        )
    return issues


def _extract_raw_prs(root: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if isinstance(root, list):
        raw_prs = [item for item in root if isinstance(item, dict)]
        return raw_prs, []
    if not isinstance(root, dict):
        raise ValueError("fixture input must be a JSON object or array of pull requests")
    candidates = None
    for key in ("pull_requests", "prs", "pullRequests", "pull_requests_list"):
        value = root.get(key)
        if isinstance(value, list):
            candidates = value
            break
    raw_prs = [item for item in (candidates or []) if isinstance(item, dict)]
    raw_issues = None
    for key in ("issues", "review_issues", "reviewIssues"):
        value = root.get(key)
        if isinstance(value, list):
            raw_issues = value
            break
    return raw_prs, _normalize_issues(raw_issues or [])


def normalize_prs(
    raw_prs: list[dict[str, Any]],
    raw_issues: list[dict[str, Any]],
    rules: list[CodeownersRule],
) -> list[PullRequest]:
    """Normalize raw fixture/gh PR objects into PullRequest records."""
    issues_by_number = {issue["number"]: issue for issue in raw_issues}
    prs_by_sha: dict[str, int] = {}
    prelim: list[tuple[dict[str, Any], int, str]] = []
    for raw in raw_prs:
        number = _as_int(raw.get("number", raw.get("id")), 0)
        if number <= 0:
            continue
        head_sha = _head_sha(raw)
        if head_sha:
            prs_by_sha[head_sha] = number
        prelim.append((raw, number, head_sha))
    issue_reviews = _extract_issue_reviews(raw_issues, prs_by_sha)

    prs: list[PullRequest] = []
    for raw, number, head_sha in prelim:
        labels = _labels(raw.get("labels"))
        linked_issues = _linked_issues(raw)
        author_family = _author_family(raw, labels, linked_issues, issues_by_number)
        records = _review_records_from_pr(raw)
        records.extend(issue_reviews.get(number, []))
        review_status = compute_review_status(raw, records, author_family)
        files = _file_paths(raw.get("files"))
        owner_paths, owner_rules, owner_owners = match_codeowners(files, rules)
        mergeable = str(raw.get("mergeable") or "").strip().upper()
        pr = PullRequest(
            number=number,
            title=str(raw.get("title") or ""),
            url=str(raw.get("url") or raw.get("html_url") or ""),
            body=str(raw.get("body") or ""),
            author=_login(raw.get("author")),
            author_family=author_family,
            head_ref=_head_ref(raw),
            head_sha=head_sha,
            draft=bool(raw.get("is_draft", raw.get("isDraft", raw.get("draft", False)))),
            files=files,
            labels=labels,
            ci_status=derive_ci_status(raw),
            review_status=review_status,
            owner_required=bool(owner_paths),
            codeowners_paths=owner_paths,
            codeowners_rules=owner_rules,
            codeowners_owners=owner_owners,
            linked_issues=linked_issues,
            no_merge="no-merge" in labels,
            mergeable=mergeable,
        )
        pr.attention_reasons = attention_reasons(pr)
        prs.append(pr)
    prs.sort(key=lambda pr: pr.number)
    return prs


def attention_reasons(pr: PullRequest) -> list[str]:
    """Return blocking reasons that keep a PR out of the ready/disjoint wave."""
    reasons: list[str] = []
    if pr.draft:
        reasons.append("draft")
    if pr.ci_status != "green":
        reasons.append(f"ci-{pr.ci_status}")
    if pr.no_merge:
        reasons.append("no-merge-label")
    if pr.mergeable in CONFLICTING_MERGEABLE_VALUES:
        reasons.append("merge-conflict")
    return reasons


def is_eligible(pr: PullRequest) -> bool:
    """Return True when the PR is not a draft and has green CI with no hold label."""
    return (
        not pr.draft
        and pr.ci_status == "green"
        and not pr.no_merge
        and (pr.mergeable not in CONFLICTING_MERGEABLE_VALUES)
    )


def compute_conflict_edges(prs: list[PullRequest]) -> list[dict[str, Any]]:
    """Compute pairwise conflict edges (file overlap or competing linked issue)."""
    edges: list[dict[str, Any]] = []
    ordered = sorted(prs, key=lambda pr: pr.number)
    for index, left in enumerate(ordered):
        for right in ordered[index + 1 :]:
            overlaps: list[dict[str, str]] = []
            for path_left in left.files:
                for path_right in right.files:
                    kind = path_overlap_kind(path_left, path_right)
                    if kind is not None:
                        overlaps.append(
                            {
                                "path_a": path_left,
                                "path_b": path_right,
                                "kind": kind,
                            }
                        )
            shared_issues = sorted(set(left.linked_issues) & set(right.linked_issues))
            if overlaps or shared_issues:
                edges.append(
                    {
                        "a": left.number,
                        "b": right.number,
                        "overlaps": overlaps,
                        "shared_issues": shared_issues,
                    }
                )
    edges.sort(key=lambda edge: (edge["a"], edge["b"]))
    return edges


def build_conflict_groups(
    prs: list[PullRequest],
    entries: dict[int, dict[str, Any]],
    edges: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], set[int]]:
    """Build connected components of the conflict graph."""
    adjacency: dict[int, set[int]] = {pr.number: set() for pr in prs}
    for edge in edges:
        adjacency.setdefault(edge["a"], set()).add(edge["b"])
        adjacency.setdefault(edge["b"], set()).add(edge["a"])
    components: list[list[int]] = []
    visited: set[int] = set()
    for number in sorted(adjacency):
        if number in visited or not adjacency[number]:
            continue
        stack = [number]
        component: set[int] = set()
        while stack:
            current = stack.pop()
            if current in component:
                continue
            component.add(current)
            for neighbor in adjacency.get(current, ()):
                if neighbor not in component:
                    stack.append(neighbor)
        visited |= component
        components.append(sorted(component))
    components.sort(key=lambda comp: (comp[0], len(comp)))

    groups: list[dict[str, Any]] = []
    conflict_numbers: set[int] = set()
    for group_id, component in enumerate(components, 1):
        conflict_numbers.update(component)
        comp_set = set(component)
        group_edges = [edge for edge in edges if edge["a"] in comp_set and edge["b"] in comp_set]
        overlapping_paths = sorted(
            {
                path
                for edge in group_edges
                for overlap in edge["overlaps"]
                for path in (overlap["path_a"], overlap["path_b"])
            }
        )
        shared_issues = sorted({issue for edge in group_edges for issue in edge["shared_issues"]})
        groups.append(
            {
                "id": group_id,
                "numbers": component,
                "prs": [entries[number] for number in component],
                "overlapping_paths": overlapping_paths,
                "overlaps": group_edges,
                "shared_issues": shared_issues,
                "status": "conflicting",
            }
        )
    return groups, conflict_numbers


def build_report(
    raw_prs: list[dict[str, Any]],
    raw_issues: list[dict[str, Any]],
    rules: list[CodeownersRule],
    repo: str = "",
) -> dict[str, Any]:
    """Build the complete deterministic report structure."""
    prs = normalize_prs(raw_prs, raw_issues, rules)
    entries = {pr.number: pr.to_entry() for pr in prs}
    edges = compute_conflict_edges(prs)
    groups, conflict_numbers = build_conflict_groups(prs, entries, edges)

    disjoint_prs = [pr for pr in prs if pr.number not in conflict_numbers and is_eligible(pr)]
    disjoint_prs.sort(key=lambda pr: pr.number)
    disjoint_wave = [entries[pr.number] for pr in disjoint_prs]

    needs_attention = [
        entries[pr.number]
        for pr in sorted(prs, key=lambda pr: pr.number)
        if pr.number not in conflict_numbers and not is_eligible(pr)
    ]

    report: dict[str, Any] = {
        "repo": repo,
        "summary": {
            "open_prs": len(prs),
            "ready_disjoint": len(disjoint_wave),
            "conflict_groups": len(groups),
            "conflict_prs": len(conflict_numbers),
            "needs_attention": len(needs_attention),
        },
        "merge_order": [entry["number"] for entry in disjoint_wave],
        "disjoint_wave": disjoint_wave,
        "conflict_groups": groups,
        "needs_attention": needs_attention,
        "conflicts": edges,
    }
    return report


def _owner_suffix(pr: dict[str, Any]) -> str:
    if not pr.get("owner_required"):
        return ""
    paths = ", ".join(f"`{path}`" for path in pr.get("codeowners_paths", []))
    return f" [owner-required: {paths}]"


def _pr_badges(pr: dict[str, Any]) -> str:
    badges: list[str] = []
    if pr.get("draft"):
        badges.append("draft")
    badges.append(f"ci:{pr.get('ci_status', 'unknown')}")
    if pr.get("review_status"):
        badges.append(f"review:{pr['review_status']}")
    if pr.get("no_merge"):
        badges.append("no-merge")
    return ", ".join(badges)


def _overlap_label(overlap: dict[str, str]) -> str:
    return f"`{overlap['path_a']}` vs `{overlap['path_b']}` ({overlap['kind']})"


def render_markdown(report: dict[str, Any]) -> str:
    """Render a human-readable Markdown digest."""
    lines: list[str] = []
    repo = report.get("repo") or "(offline fixture)"
    lines.append(f"# Merge readiness report: {repo}")
    lines.append("")
    summary = report["summary"]
    lines.append("## Summary")
    lines.append("")
    lines.append(f"- Open PRs: {summary['open_prs']}")
    lines.append(f"- Ready / Disjoint Wave: {summary['ready_disjoint']}")
    lines.append(f"- Conflict groups: {summary['conflict_groups']} ({summary['conflict_prs']} PRs)")
    lines.append(f"- Needs attention: {summary['needs_attention']}")
    lines.append("")

    lines.append("## Ready / Disjoint Wave (conflict-free merge order)")
    lines.append("")
    disjoint = report.get("disjoint_wave", [])
    if not disjoint:
        lines.append("_None._")
    else:
        for index, pr in enumerate(disjoint, 1):
            url = pr.get("url") or ""
            suffix = f" <{url}>" if url else ""
            lines.append(
                f"{index}. **#{pr['number']}** {pr['title']} "
                f"({_pr_badges(pr)}){_owner_suffix(pr)}{suffix}"
            )
    lines.append("")

    lines.append("## Conflict Groups")
    lines.append("")
    groups = report.get("conflict_groups", [])
    if not groups:
        lines.append("_None._")
    for group in groups:
        numbers = ", ".join(f"#{number}" for number in group["numbers"])
        lines.append(f"### Conflict group {group['id']}: {numbers}")
        if group.get("shared_issues"):
            issues = ", ".join(f"#{issue}" for issue in group["shared_issues"])
            lines.append(f"- Competing linked issues: {issues}")
        if group.get("overlapping_paths"):
            paths = ", ".join(f"`{path}`" for path in group["overlapping_paths"])
            lines.append(f"- Overlapping paths: {paths}")
        for edge in group.get("overlaps", []):
            parts: list[str] = []
            if edge.get("overlaps"):
                parts.append("; ".join(_overlap_label(overlap) for overlap in edge["overlaps"]))
            if edge.get("shared_issues"):
                issues = ", ".join(f"#{issue}" for issue in edge["shared_issues"])
                parts.append(f"shared linked issues {issues}")
            if parts:
                lines.append(f"- #{edge['a']} <-> #{edge['b']}: {'; '.join(parts)}")
        for pr in group.get("prs", []):
            reasons = pr.get("attention_reasons") or []
            reason_text = f" — needs attention: {', '.join(reasons)}" if reasons else ""
            lines.append(
                f"- **#{pr['number']}** {pr['title']} "
                f"({_pr_badges(pr)}){_owner_suffix(pr)}{reason_text}"
            )
        lines.append("")

    lines.append("## Needs Attention (drafts / failing CI / holds)")
    lines.append("")
    attention = report.get("needs_attention", [])
    if not attention:
        lines.append("_None._")
    else:
        for pr in attention:
            reasons = pr.get("attention_reasons") or []
            reason_text = ", ".join(reasons) if reasons else "not ready"
            lines.append(
                f"- **#{pr['number']}** {pr['title']}: {reason_text} "
                f"({_pr_badges(pr)}){_owner_suffix(pr)}"
            )
    return "\n".join(lines) + "\n"


def render_json(report: dict[str, Any]) -> str:
    """Render the report as deterministic pretty JSON."""
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def _run_gh(args: list[str]) -> Any:
    try:
        result = subprocess.run(
            ["gh", *args],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise RuntimeError(f"failed to run gh: {exc}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise RuntimeError(f"gh {' '.join(args[:2])} failed: {detail}")
    text = result.stdout.strip()
    if not text:
        return []
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"gh returned invalid JSON: {exc}") from exc


def fetch_live(repo: str) -> dict[str, Any]:
    """Fetch open PRs and issues read-only via gh."""
    prs: Any
    try:
        prs = _run_gh(
            [
                "pr",
                "list",
                "--repo",
                repo,
                "--state",
                "open",
                "--limit",
                "200",
                "--json",
                FULL_PR_FIELDS,
            ]
        )
    except RuntimeError:
        prs = _run_gh(
            [
                "pr",
                "list",
                "--repo",
                repo,
                "--state",
                "open",
                "--limit",
                "200",
                "--json",
                MIN_PR_FIELDS,
            ]
        )
    issues: Any
    try:
        issues = _run_gh(
            [
                "issue",
                "list",
                "--repo",
                repo,
                "--state",
                "all",
                "--limit",
                "500",
                "--json",
                ISSUE_FIELDS,
            ]
        )
    except RuntimeError:
        issues = []
    if not isinstance(prs, list):
        raise RuntimeError("gh pr list did not return a JSON list")
    return {
        "pull_requests": prs,
        "issues": issues if isinstance(issues, list) else [],
    }


def load_input(path: Path) -> Any:
    """Load an offline JSON fixture."""
    return json.loads(path.read_text(encoding="utf-8"))


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only PR conflict-matrix and merge-readiness planner "
            "(stdlib only; never mutates GitHub state)."
        )
    )
    parser.add_argument(
        "--repo",
        default="qu0b/evm-atlas",
        help="GitHub repository owner/name for live mode (default: qu0b/evm-atlas)",
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Offline fixture JSON file (disables live gh mode)",
    )
    parser.add_argument(
        "--codeowners",
        type=Path,
        default=Path(".github/CODEOWNERS"),
        help="Path to CODEOWNERS file (default: .github/CODEOWNERS)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON instead of the Markdown report",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    rules = load_codeowners(args.codeowners)
    repo = args.repo
    if args.input is not None:
        try:
            root = load_input(args.input)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"merge_readiness: cannot read {args.input}: {exc}", file=sys.stderr)
            return 2
        raw_prs, raw_issues = _extract_raw_prs(root)
    else:
        try:
            data = fetch_live(repo)
        except RuntimeError as exc:
            print(f"merge_readiness: {exc}", file=sys.stderr)
            return 2
        raw_prs, raw_issues = _extract_raw_prs(data)
    report = build_report(raw_prs, raw_issues, rules, repo=repo)
    output = render_json(report) if args.json else render_markdown(report)
    sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
