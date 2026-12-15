#!/usr/bin/env python3
"""Route cross-family reviews for open pull requests in evm-atlas.

Read-only by default: inspects open PRs (live via ``gh`` or an offline JSON
fixture), checks CI status, detects missing ``stream:review`` tasks, and can
generate review.yml-compatible issue payloads. With ``--apply`` in live mode it
opens those review issues. ``--verify-verdict`` validates returned verdict
comments against the current PR head SHA and author model family.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

FAMILIES = (
    "Anthropic",
    "OpenAI",
    "Google",
    "Open-weight / local",
    "Other / human",
)
# Only labels provisioned by scripts/swarm/labels.sh are mapped here. The
# "Other / human" family has no provisioned label; payloads omit a family label
# and rely on the reviewer-family check in the body instead of failing --apply.
FAMILY_LABELS = {
    "Anthropic": "review:not-anthropic",
    "OpenAI": "review:not-openai",
    "Google": "review:not-google",
    "Open-weight / local": "review:not-open-weight",
}
_FAMILY_LINE_RE = re.compile(
    r"^\s*(?:[-*]\s*)?(?:\*\*|__)?\s*(?:author(?:'s)?\s+)?(?:model\s+)?family"
    r"(?:\*\*|__)?\s*:\s*(?:\*\*|__)?\s*(.+?)\s*$",
    re.IGNORECASE,
)
_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_AGENT_RE = re.compile(r"^[A-Za-z0-9-]{1,39}:[A-Za-z0-9._:-]{1,88}$")
_FENCE_LINE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_CLAIM_MARKER_RE = re.compile(r"^<!--\s*swarm:claim\s+login=([^\s]+)\s+agent=([^\s]+)\s*-->$")
_RELEASE_MARKER_RE = re.compile(r"^<!--\s*swarm:release\b")
_GREEN = {"success", "neutral", "skipped", "pass", "passing", "green"}
_FAIL = {
    "failure",
    "failed",
    "failing",
    "timed_out",
    "cancelled",
    "action_required",
    "stale",
    "startup_failure",
    "error",
    "red",
}
_PENDING = {
    "pending",
    "expected",
    "queued",
    "in_progress",
    "waiting",
    "requested",
    "incomplete",
}


def _run_gh(args: list[str]) -> str:
    try:
        proc = subprocess.run(
            ["gh", *args],
            check=True,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as exc:  # pragma: no cover - depends on environment
        raise RuntimeError("gh CLI is required for live mode") from exc
    except subprocess.CalledProcessError as exc:  # pragma: no cover - network
        detail = (exc.stderr or exc.stdout or "").strip()
        raise RuntimeError(f"gh command failed: {detail}") from exc
    return proc.stdout


def _extract_labels(item: dict[str, Any]) -> list[str]:
    labels = item.get("labels")
    if not isinstance(labels, list):
        return []
    out: list[str] = []
    for label in labels:
        if isinstance(label, str):
            out.append(label)
        elif isinstance(label, dict) and isinstance(label.get("name"), str):
            out.append(label["name"])
    return out


def _is_open(item: dict[str, Any]) -> bool:
    state = item.get("state")
    if state is None:
        return True
    if isinstance(state, str):
        return state.lower() == "open"
    return True


def _get_head_sha(pr: dict[str, Any]) -> str:
    head = pr.get("head")
    head_sha = head.get("sha") if isinstance(head, dict) else None
    value = pr.get("headRefOid") or pr.get("head_sha") or pr.get("sha") or head_sha or ""
    return str(value).strip().lower()


def _get_pr_url(pr: dict[str, Any], repo: str | None) -> str:
    url = pr.get("url") or pr.get("html_url")
    if url:
        return str(url)
    effective_repo = pr.get("repo") or repo
    number = pr.get("number")
    if effective_repo and number is not None:
        return f"https://github.com/{effective_repo}/pull/{number}"
    return f"pull/{number}" if number is not None else ""


def _get_author(pr: dict[str, Any]) -> str:
    author = pr.get("author") or pr.get("user") or ""
    if isinstance(author, dict):
        return str(author.get("login") or author.get("name") or "")
    return str(author or "")


def normalize_family(raw: str | None) -> str | None:
    """Map a free-form family string to one of the canonical swarm families."""

    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    low = text.lower()
    if (
        "open-weight" in low
        or "open weight" in low
        or "open weights" in low
        or "local" in low
        or "llama" in low
        or "qwen" in low
        or "deepseek" in low
        or "mistral" in low
    ):
        return "Open-weight / local"
    if "anthropic" in low or "claude" in low:
        return "Anthropic"
    if "openai" in low or "open ai" in low or "gpt" in low or "codex" in low:
        return "OpenAI"
    if "google" in low or "gemini" in low:
        return "Google"
    if "human" in low or "other" in low or "manual" in low:
        return "Other / human"
    return None


def parse_family(body: str | None) -> str | None:
    """Parse the author's model family from a PR body."""

    if not body:
        return None
    for line in _active_lines(str(body)):
        match = _FAMILY_LINE_RE.match(line)
        if match:
            value = match.group(1).strip().strip("`*_ ").strip()
            family = normalize_family(value)
            if family is not None:
                return family
    return None


def _pr_family(pr: dict[str, Any]) -> str | None:
    parsed = parse_family(pr.get("body"))
    if parsed is not None:
        return parsed
    explicit = pr.get("author_family") or pr.get("family")
    return normalize_family(str(explicit)) if explicit else None


def _check_entries(pr: dict[str, Any]) -> list[dict[str, Any]]:
    raw = (
        pr.get("statusCheckRollup")
        or pr.get("checks")
        or pr.get("statuses")
        or pr.get("check_runs")
    )
    if raw is None:
        return []
    if isinstance(raw, dict):
        for key in ("contexts", "nodes", "check_runs", "statuses"):
            nested = raw.get(key)
            if isinstance(nested, list):
                return [item for item in nested if isinstance(item, dict)]
            if isinstance(nested, dict) and isinstance(nested.get("nodes"), list):
                return [item for item in nested["nodes"] if isinstance(item, dict)]
        if "state" in raw or "conclusion" in raw:
            return [raw]
        return []
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    return []


def ci_status(pr: dict[str, Any]) -> str:
    """Return one of green, failing, pending, or unknown for a PR."""

    explicit = pr.get("ci_status") or pr.get("ci")
    if isinstance(explicit, str):
        low = explicit.strip().lower()
        if low in _GREEN:
            return "green"
        if low in _FAIL:
            return "failing"
        if low in _PENDING:
            return "pending"
    elif isinstance(explicit, bool):
        return "green" if explicit else "failing"
    elif isinstance(explicit, dict):
        state = str(explicit.get("status") or explicit.get("state") or "").lower()
        if state in _GREEN:
            return "green"
        if state in _FAIL:
            return "failing"
        if state in _PENDING:
            return "pending"

    entries = _check_entries(pr)
    if not entries:
        return "unknown"
    failed = False
    pending = False
    passed = 0
    for entry in entries:
        conclusion = str(entry.get("conclusion") or "").strip().lower()
        state = str(entry.get("state") or "").strip().lower()
        status = str(entry.get("status") or "").strip().lower()
        if conclusion in _GREEN or state in _GREEN:
            passed += 1
        elif conclusion in _FAIL or state in _FAIL:
            failed = True
        elif status in _PENDING or state in _PENDING or conclusion in _PENDING:
            pending = True
        elif status == "completed" and not conclusion:
            pending = True
        elif status in {"queued", "in_progress", "waiting", "requested"}:
            pending = True
        else:
            pending = True
    if failed:
        return "failing"
    if pending:
        return "pending"
    return "green" if passed else "unknown"


def _sha_in_text(sha: str, text: str) -> bool:
    if not sha or not _SHA_RE.match(sha):
        return False
    pattern = re.compile(rf"(?<![0-9a-fA-F]){re.escape(sha)}(?![0-9a-fA-F])", re.IGNORECASE)
    return pattern.search(text) is not None


def _review_issues(data: dict[str, Any]) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    for issue in data.get("issues") or data.get("review_issues") or []:
        if not isinstance(issue, dict) or not _is_open(issue):
            continue
        labels = _extract_labels(issue)
        title = str(issue.get("title") or "")
        if labels:
            if "stream:review" not in labels:
                continue
        elif (
            "[review]" not in title.lower()
            and not _get_head_sha(issue)
            and not re.search(r"\b[0-9a-fA-F]{40}\b", str(issue.get("body") or ""))
        ):
            continue
        issues.append(issue)
    return issues


def _issue_matches_pr(issue: dict[str, Any], pr: dict[str, Any], head_sha: str) -> bool:
    issue_pr = issue.get("pr") or issue.get("pr_number") or issue.get("pull_number")
    if issue_pr is not None and pr.get("number") is not None:
        try:
            if int(issue_pr) != int(pr["number"]):
                return False
        except (TypeError, ValueError):
            pass
    explicit_sha = str(issue.get("head_sha") or issue.get("sha") or "").strip().lower()
    if explicit_sha:
        return explicit_sha == head_sha
    text = "\n".join(str(issue.get(key) or "") for key in ("title", "body", "url", "html_url"))
    return _sha_in_text(head_sha, text)


def _extract_task_ref(pr: dict[str, Any]) -> str:
    explicit = pr.get("task") or pr.get("task_issue")
    if isinstance(explicit, int):
        return f"#{explicit}"
    if isinstance(explicit, str) and explicit.strip():
        value = explicit.strip()
        return value if value.startswith("#") else f"#{value.lstrip('#')}"
    body = str(pr.get("body") or "")
    for pattern in (
        r"\btask\s*:?\s*#(\d+)",
        r"\b(?:closes|fixes|resolves|refs?)\s*:?\s*#(\d+)",
    ):
        match = re.search(pattern, body, re.IGNORECASE)
        if match:
            return f"#{match.group(1)}"
    return ""


def build_review_payload(
    pr: dict[str, Any],
    family: str,
    repo: str | None = None,
    agent: str | None = None,
) -> dict[str, Any]:
    """Build a review.yml-compatible payload for a PR."""

    number = pr.get("number")
    head_sha = _get_head_sha(pr)
    pr_url = _get_pr_url(pr, repo)
    pr_title = str(pr.get("title") or f"PR #{number}")
    task_ref = _extract_task_ref(pr)
    label = FAMILY_LABELS.get(family)
    labels = ["swarm:ready", "stream:review"]
    if label is not None:
        labels.append(label)

    focus_lines = [
        "- Confirm the PR implements the linked task and changes only files inside its "
        "`Scope owned` (plus optional new `lessons/` entries).",
        "- Check the acceptance rules and forbidden shortcuts in `SWARM.md`.",
        f"- Confirm CI is green on the exact head SHA `{head_sha}`.",
        f"- The reviewer must use a model family other than `{family}`.",
    ]
    if label is None:
        focus_lines.append(
            "- No `review:not-*` label is provisioned for this family; verify the "
            "reviewer's declared family manually and reject same-family verdicts."
        )
    done_when_lines = [
        "- [ ] Check out the exact PR head SHA and confirm `git rev-parse HEAD` equals "
        f"`{head_sha}`.",
    ]
    if task_ref:
        done_when_lines.append(
            f"- [ ] Rerun the task's `Done when` check(s) from {task_ref} on that SHA."
        )
    else:
        done_when_lines.append("- [ ] Rerun the linked task's `Done when` check(s) on that SHA.")
    done_when_lines.extend(
        [
            "- [ ] Confirm the PR diff touches only the task's `Scope owned` paths.",
            f"- [ ] Post a verdict comment containing `verdict: pass | changes | no-verdict`, "
            f"`family: <your family>`, `sha: {head_sha}`, and `agent: <login>:<session-id>`.",
        ]
    )
    focus = "\n".join(focus_lines)
    done_when = "\n".join(done_when_lines)
    body_lines = [
        "## Work under review",
        "",
        pr_url,
        "",
        "## Task issue",
        "",
        task_ref or "Not linked in the PR body.",
        "",
        "## Author's model family",
        "",
        family,
        "",
        "## What to check",
        "",
        focus,
        "",
        "## Done when",
        "",
        done_when,
    ]
    if agent:
        body_lines.extend(["", f"agent: {agent}"])
    body = "\n".join(body_lines) + "\n"
    return {
        "pr": number,
        "title": f"[review] PR #{number}: {pr_title}",
        "labels": labels,
        "review_not_label": label,
        "body": body,
        "work": pr_url,
        "pr_url": pr_url,
        "task": task_ref,
        "author_family": family,
        "head_sha": head_sha,
        "focus": focus,
        "done_when": done_when,
        "agent": agent,
    }


def analyze_prs(
    data: dict[str, Any],
    *,
    include_drafts: bool = False,
    repo: str | None = None,
    agent: str | None = None,
) -> dict[str, Any]:
    """Inspect open PRs and return routing analysis plus issue payloads."""

    effective_repo = repo or data.get("repo")
    review_issues = _review_issues(data)
    analyzed: list[dict[str, Any]] = []
    payloads: list[dict[str, Any]] = []

    for pr in data.get("prs") or data.get("pull_requests") or []:
        if not isinstance(pr, dict) or not _is_open(pr):
            continue
        draft = bool(pr.get("isDraft") or pr.get("draft"))
        if draft and not include_drafts:
            continue
        head_sha = _get_head_sha(pr)
        family = _pr_family(pr)
        ci = ci_status(pr)
        has_open_review = any(_issue_matches_pr(issue, pr, head_sha) for issue in review_issues)
        notes: list[str] = []
        if family is None:
            notes.append("missing-family")
        if not _SHA_RE.match(head_sha):
            notes.append("invalid-head-sha")
        missing_review = not has_open_review
        needs_review = (
            missing_review
            and ci == "green"
            and family is not None
            and bool(_SHA_RE.match(head_sha))
        )
        record = {
            "number": pr.get("number"),
            "title": pr.get("title", ""),
            "url": _get_pr_url(pr, effective_repo),
            "author": _get_author(pr),
            "head_sha": head_sha,
            "draft": draft,
            "labels": _extract_labels(pr),
            "family": family,
            "ci": ci,
            "has_open_review": has_open_review,
            "missing_review": missing_review,
            "needs_review": needs_review,
            "notes": notes,
        }
        analyzed.append(record)
        if needs_review:
            assert family is not None
            payloads.append(build_review_payload(pr, family, effective_repo, agent))

    analyzed.sort(key=lambda item: (item["number"] is None, item["number"] or 0))
    payloads.sort(key=lambda item: (item["pr"] is None, item["pr"] or 0))
    return {
        "repo": effective_repo,
        "prs": analyzed,
        "payloads": payloads,
        "payload_count": len(payloads),
    }


def _active_lines(text: str) -> list[str]:
    """Return lines outside fenced code blocks and Markdown blockquotes."""

    out: list[str] = []
    in_fence = False
    fence_char = ""
    for line in str(text).splitlines():
        fence = _FENCE_LINE_RE.match(line)
        if fence:
            marker = fence.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
            elif marker[0] == fence_char:
                in_fence = False
                fence_char = ""
            continue
        if in_fence:
            continue
        if line.strip().startswith(">"):
            continue
        out.append(line)
    return out


def parse_verdict_comment(text: str | None) -> dict[str, str | None]:
    """Parse verdict/family/sha/agent fields from a review comment."""

    parsed: dict[str, str | None] = {
        "verdict": None,
        "family": None,
        "sha": None,
        "agent": None,
    }
    if not text:
        return parsed
    for line in _active_lines(str(text)):
        cleaned = line.strip()
        cleaned = re.sub(r"^[-*+]\s+", "", cleaned)
        cleaned = re.sub(r"^\[\s*[xX]?\s*\]\s*", "", cleaned)
        cleaned = cleaned.replace("**", "").replace("__", "")
        match = re.match(r"^(verdict|family|sha|agent)\s*:\s*(.+?)\s*$", cleaned, re.IGNORECASE)
        if not match:
            continue
        key = match.group(1).lower()
        value = match.group(2).strip().strip("`").strip().rstrip(".,;")
        if parsed[key] is None:
            parsed[key] = value
    return parsed


def _login_only(value: Any) -> str | None:
    if isinstance(value, dict):
        for key in ("login", "name", "agent", "user"):
            if key in value:
                result = _login_only(value[key])
                if result:
                    return result
        return None
    if isinstance(value, str):
        text = value.strip().lstrip("@").strip()
        if not text:
            return None
        if ":" in text:
            text = text.split(":", 1)[0].strip()
        return text or None
    return None


def _explicit_holder(item: Any) -> str | None:
    if not isinstance(item, dict):
        return None
    for key in ("claim_holder", "holder", "claimed_by", "claim_login", "review_holder", "claim"):
        if key in item:
            holder = _login_only(item.get(key))
            if holder:
                return holder
    return None


def _assignee_holder(item: Any) -> str | None:
    if not isinstance(item, dict):
        return None
    assignees = item.get("assignees")
    if isinstance(assignees, list):
        for value in assignees:
            holder = _login_only(value)
            if holder:
                return holder
    return _login_only(item.get("assignee")) if item.get("assignee") else None


def _comment_author(item: Any) -> str | None:
    if not isinstance(item, dict):
        return None
    for key in ("author", "user", "commenter", "reviewer", "login"):
        if key in item:
            holder = _login_only(item.get(key))
            if holder:
                return holder
    return None


def validate_verdict(
    pr: dict[str, Any],
    comment_text: str | None,
    holder: str | None = None,
    comment_author: str | None = None,
) -> dict[str, Any]:
    """Validate one returned verdict comment against a PR's current head SHA."""

    head_sha = _get_head_sha(pr)
    author_family = _pr_family(pr)
    parsed = parse_verdict_comment(comment_text)
    reasons: list[str] = []

    raw_verdict = (parsed.get("verdict") or "").strip().lower()
    if raw_verdict in {"pass", "changes"}:
        verdict = raw_verdict
    else:
        verdict = raw_verdict or None
        if raw_verdict in {"", "no-verdict", "no_verdict", "none"}:
            reasons.append("no-verdict")
        else:
            reasons.append("invalid-verdict")

    raw_sha = (parsed.get("sha") or "").strip().lower()
    if not _SHA_RE.match(raw_sha):
        reasons.append("invalid-sha")
    elif not _SHA_RE.match(head_sha):
        reasons.append("invalid-head-sha")
    elif raw_sha != head_sha:
        reasons.append("stale-sha")

    reviewer_raw = parsed.get("family")
    reviewer_family = normalize_family(reviewer_raw)
    if reviewer_family is None:
        reasons.append("invalid-family")
    if author_family is None:
        reasons.append("unknown-author-family")
    elif reviewer_family is not None and reviewer_family == author_family:
        reasons.append("same-family")

    expected_holder = _login_only(holder) or _explicit_holder(pr)
    commenter = _login_only(comment_author)
    raw_agent = (parsed.get("agent") or "").strip().lstrip("@")
    if expected_holder:
        if not raw_agent:
            reasons.append("missing-agent")
        else:
            agent_login = raw_agent.split(":", 1)[0].strip()
            if not _AGENT_RE.match(raw_agent) or "--" in raw_agent:
                reasons.append("invalid-agent")
            if agent_login.lower() != expected_holder.lower():
                reasons.append("non-holder")
        if commenter and commenter.lower() != expected_holder.lower():
            if "non-holder" not in reasons:
                reasons.append("non-holder")

    return {
        "valid": not reasons,
        "reasons": reasons,
        "verdict": verdict,
        "family": reviewer_family,
        "author_family": author_family,
        "sha": raw_sha or None,
        "head_sha": head_sha or None,
        "agent": raw_agent or None,
        "holder": expected_holder,
        "passed": verdict == "pass" and not reasons,
    }


def _fetch_live(repo: str) -> dict[str, Any]:
    fields = "number,title,body,url,headRefOid,isDraft,author,labels,statusCheckRollup"
    try:
        raw_prs = _run_gh(
            [
                "pr",
                "list",
                "-R",
                repo,
                "--state",
                "open",
                "--limit",
                "200",
                "--json",
                fields,
            ]
        )
        prs = json.loads(raw_prs)
    except RuntimeError:  # pragma: no cover - older gh without statusCheckRollup
        base_fields = "number,title,body,url,headRefOid,isDraft,author,labels"
        raw_prs = _run_gh(
            [
                "pr",
                "list",
                "-R",
                repo,
                "--state",
                "open",
                "--limit",
                "200",
                "--json",
                base_fields,
            ]
        )
        prs = json.loads(raw_prs)
        for pr in prs:
            extra = _run_gh(
                [
                    "pr",
                    "view",
                    str(pr.get("number")),
                    "-R",
                    repo,
                    "--json",
                    "statusCheckRollup",
                ]
            )
            pr["statusCheckRollup"] = json.loads(extra).get("statusCheckRollup") or []

    raw_issues = _run_gh(
        [
            "issue",
            "list",
            "-R",
            repo,
            "--state",
            "open",
            "--label",
            "stream:review",
            "--limit",
            "200",
            "--json",
            "number,title,body,url,labels,state",
        ]
    )
    return {"prs": prs, "issues": json.loads(raw_issues), "repo": repo}


def _load_input(path: Path) -> dict[str, Any]:
    text = sys.stdin.read() if str(path) == "-" else path.read_text(encoding="utf-8")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise RuntimeError("input JSON must be an object")
    return data


def _looks_like_verdict(text: str) -> bool:
    return parse_verdict_comment(text).get("verdict") is not None


def _comment_text(item: Any) -> str:
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        for key in ("body", "comment", "text"):
            value = item.get(key)
            if isinstance(value, str):
                return value
    return ""


def _comment_issue_number(item: Any) -> int | None:
    if not isinstance(item, dict):
        return None
    for key in ("issue_number", "issue"):
        value = item.get(key)
        if isinstance(value, int):
            return value
        if isinstance(value, str) and value.strip().isdigit():
            return int(value.strip())
    for key in ("issue_url", "html_url", "url"):
        value = item.get(key)
        if isinstance(value, str):
            match = re.search(r"/issues/(\d+)\b", value)
            if match:
                return int(match.group(1))
    return None


def _comment_pr_number(item: Any) -> int | None:
    if not isinstance(item, dict):
        return None
    for key in ("pr", "pr_number", "pull_number"):
        value = item.get(key)
        if isinstance(value, int):
            return value
        if isinstance(value, str):
            stripped = value.strip().lstrip("#")
            if stripped.isdigit():
                return int(stripped)
            match = re.search(r"/pulls?/(\d+)\b", value)
            if match:
                return int(match.group(1))
    for key in ("pr_url", "pull_request_url", "html_url", "url", "issue_url"):
        value = item.get(key)
        if isinstance(value, str):
            match = re.search(r"/pulls?/(\d+)\b", value)
            if match:
                return int(match.group(1))
    for key in ("issue_number", "issue", "issue_url", "html_url", "url"):
        value = item.get(key)
        if isinstance(value, int):
            return value
        if isinstance(value, str):
            stripped = value.strip().lstrip("#")
            if stripped.isdigit():
                return int(stripped)
            match = re.search(r"/issues/(\d+)\b", value)
            if match:
                return int(match.group(1))
    return None


def _first_nonempty_line(text: str) -> str:
    stripped = text.strip()
    if not stripped:
        return ""
    return stripped.splitlines()[0].strip()


def _holder_from_markers(comments: list[Any]) -> tuple[str | None, bool]:
    holder: str | None = None
    seen = False
    for item in comments:
        line = _first_nonempty_line(_comment_text(item))
        if not line:
            continue
        claim_match = _CLAIM_MARKER_RE.match(line)
        if claim_match:
            holder = claim_match.group(1).strip().lstrip("@")
            seen = True
            continue
        if _RELEASE_MARKER_RE.match(line):
            holder = None
            seen = True
    return holder, seen


def _all_issues(data: dict[str, Any]) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    seen: set[int] = set()
    for key in ("issues", "review_issues"):
        value = data.get(key)
        if not isinstance(value, list):
            continue
        for issue in value:
            if not isinstance(issue, dict):
                continue
            number = issue.get("number")
            if isinstance(number, int):
                if number in seen:
                    continue
                seen.add(number)
            issues.append(issue)
    return issues


def _issue_pr_number(issue: dict[str, Any], prs: list[dict[str, Any]]) -> int | None:
    for key in ("pr", "pr_number", "pull_number"):
        value = issue.get(key)
        if isinstance(value, int):
            return value
        if isinstance(value, str):
            stripped = value.strip().lstrip("#")
            if stripped.isdigit():
                return int(stripped)
            match = re.search(r"/pulls?/(\d+)\b", value)
            if match:
                return int(match.group(1))
    text = "\n".join(str(issue.get(key) or "") for key in ("title", "body", "url", "html_url"))
    for pattern in (
        r"/pulls?/(\d+)\b",
        r"\bPR\s*#\s*(\d+)\b",
        r"\bPR\s+(\d+)\b",
    ):
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            return int(match.group(1))
    explicit_sha = str(issue.get("head_sha") or issue.get("sha") or "").strip().lower()
    if not explicit_sha:
        match = re.search(r"\b[0-9a-fA-F]{40}\b", text)
        explicit_sha = match.group(0).lower() if match else ""
    matches: list[int] = []
    for pr in prs:
        sha = _get_head_sha(pr)
        number = pr.get("number")
        if not isinstance(number, int) or not _SHA_RE.match(sha):
            continue
        if explicit_sha:
            if sha == explicit_sha:
                matches.append(number)
        elif _sha_in_text(sha, text):
            matches.append(number)
    if len(matches) == 1:
        return matches[0]
    return None


def _is_review_issue_like(issue: dict[str, Any]) -> bool:
    labels = _extract_labels(issue)
    if "stream:review" in labels:
        return True
    title = str(issue.get("title") or "")
    if "[review]" in title.lower():
        return True
    if any(key in issue for key in ("pr", "pr_number", "pull_number")):
        return True
    text = "\n".join(str(issue.get(key) or "") for key in ("body", "url", "html_url"))
    return re.search(r"/pulls?/\d+\b", text) is not None


def _verdict_issue_index(data: dict[str, Any], prs: list[dict[str, Any]]) -> dict[str, Any]:
    issues = _all_issues(data)
    issues_by_number = {
        int(issue["number"]): issue for issue in issues if isinstance(issue.get("number"), int)
    }
    comments_by_issue: dict[int, list[Any]] = {}
    for number, issue in issues_by_number.items():
        embedded = issue.get("comments")
        if isinstance(embedded, list):
            comments_by_issue.setdefault(number, []).extend(embedded)
    for key in ("comments", "issue_comments"):
        value = data.get(key)
        if isinstance(value, list):
            for item in value:
                number = _comment_issue_number(item)
                if number is not None:
                    comments_by_issue.setdefault(number, []).append(item)

    issue_to_pr: dict[int, int] = {}
    pr_issue_numbers: dict[int, list[int]] = {}
    issue_holders: dict[int, str | None] = {}
    for number, issue in issues_by_number.items():
        if _is_review_issue_like(issue):
            pr_number = _issue_pr_number(issue, prs)
            if pr_number is not None:
                issue_to_pr[number] = pr_number
                pr_issue_numbers.setdefault(pr_number, []).append(number)
        holder = _explicit_holder(issue)
        if holder is None:
            marker_holder, seen = _holder_from_markers(comments_by_issue.get(number, []))
            if not seen:
                body_line = _first_nonempty_line(str(issue.get("body") or ""))
                body_match = _CLAIM_MARKER_RE.match(body_line)
                if body_match:
                    marker_holder = body_match.group(1).strip().lstrip("@")
                    seen = True
            holder = marker_holder if seen else _assignee_holder(issue)
        issue_holders[number] = holder
    return {
        "issues_by_number": issues_by_number,
        "issue_to_pr": issue_to_pr,
        "pr_issue_numbers": pr_issue_numbers,
        "issue_holders": issue_holders,
    }


def _holder_for_pr(pr: dict[str, Any], context: dict[str, Any]) -> str | None:
    explicit = _explicit_holder(pr)
    if explicit is not None:
        return explicit
    number = pr.get("number")
    if not isinstance(number, int):
        return None
    issue_numbers = context["pr_issue_numbers"].get(number, [])
    if not issue_numbers:
        return None
    head_sha = _get_head_sha(pr)
    matching = [
        issue_number
        for issue_number in issue_numbers
        if _issue_matches_pr(context["issues_by_number"][issue_number], pr, head_sha)
    ]
    candidates = matching or issue_numbers
    return context["issue_holders"].get(max(candidates))


def _meta_for(
    item: Any,
    *,
    source: str,
    holder: str | None,
) -> dict[str, Any]:
    meta = dict(item) if isinstance(item, dict) else {}
    meta["source"] = source
    meta["_holder"] = holder
    meta["_comment_author"] = _comment_author(item)
    return meta


def _resolve_target_pr(
    item: Any,
    text: str,
    *,
    prs: list[dict[str, Any]],
    by_number: dict[int, dict[str, Any]],
    context: dict[str, Any],
) -> tuple[dict[str, Any] | None, str | None]:
    raw_number = _comment_pr_number(item)
    target: dict[str, Any] | None = None
    holder: str | None = None
    source_issue_number = _comment_issue_number(item)
    if raw_number is not None:
        target = by_number.get(raw_number)
        if target is None and raw_number in context["issue_to_pr"]:
            mapped = context["issue_to_pr"][raw_number]
            target = by_number.get(mapped)
            holder = context["issue_holders"].get(raw_number)
        if target is None and raw_number in context["issue_holders"]:
            holder = context["issue_holders"].get(raw_number)
    if source_issue_number is not None and source_issue_number != raw_number:
        if source_issue_number in context["issue_to_pr"]:
            mapped = context["issue_to_pr"][source_issue_number]
            if target is None:
                target = by_number.get(mapped)
            if holder is None:
                holder = context["issue_holders"].get(source_issue_number)
        elif holder is None and source_issue_number in context["issue_holders"]:
            holder = context["issue_holders"].get(source_issue_number)
    if target is None:
        parsed_sha = (parse_verdict_comment(text).get("sha") or "").lower()
        matches = [pr for pr in prs if parsed_sha and _get_head_sha(pr) == parsed_sha]
        if len(matches) == 1:
            target = matches[0]
    if target is None and len(prs) == 1:
        target = prs[0]
    if target is not None and holder is None:
        holder = _explicit_holder(item) or _holder_for_pr(target, context)
    return target, holder


def _gather_verdict_comments(
    data: dict[str, Any],
) -> list[tuple[dict[str, Any], str, dict[str, Any]]]:
    prs = [
        pr for pr in (data.get("prs") or data.get("pull_requests") or []) if isinstance(pr, dict)
    ]
    by_number: dict[int, dict[str, Any]] = {}
    for pr in prs:
        number = pr.get("number")
        if isinstance(number, int):
            by_number[number] = pr

    single_pr = data.get("pr") if isinstance(data.get("pr"), dict) else None
    if single_pr is not None:
        prs.append(single_pr)
        if isinstance(single_pr.get("number"), int):
            by_number[int(single_pr["number"])] = single_pr
    context = _verdict_issue_index(data, prs)
    choices: list[tuple[dict[str, Any], str, dict[str, Any]]] = []

    def add_choice(
        target: dict[str, Any] | None,
        text: str,
        meta: dict[str, Any],
    ) -> None:
        if target is not None and text and text.strip():
            choices.append((target, text, meta))

    if single_pr is not None:
        holder = _holder_for_pr(single_pr, context)
        for key in ("comment", "verdict", "verdict_comment"):
            text = data.get(key)
            if isinstance(text, str) and text.strip():
                add_choice(single_pr, text, _meta_for({}, source="pr", holder=holder))
        for item in single_pr.get("comments") or []:
            text = _comment_text(item)
            if text and _looks_like_verdict(text):
                add_choice(
                    single_pr,
                    text,
                    _meta_for(
                        item,
                        source="pr",
                        holder=_explicit_holder(item) or holder,
                    ),
                )

    for pr in prs:
        holder = _holder_for_pr(pr, context)
        for item in pr.get("comments") or []:
            text = _comment_text(item)
            if text and _looks_like_verdict(text):
                add_choice(
                    pr,
                    text,
                    _meta_for(
                        item,
                        source="pr",
                        holder=_explicit_holder(item) or holder,
                    ),
                )

    for issue_number, issue in context["issues_by_number"].items():
        holder = context["issue_holders"].get(issue_number)
        pr_number = context["issue_to_pr"].get(issue_number)
        for item in issue.get("comments") or []:
            text = _comment_text(item)
            if not text or not _looks_like_verdict(text):
                continue
            target = by_number.get(pr_number) if pr_number is not None else None
            item_holder = _explicit_holder(item) or holder
            if target is None:
                target, item_holder = _resolve_target_pr(
                    item,
                    text,
                    prs=prs,
                    by_number=by_number,
                    context=context,
                )
                item_holder = _explicit_holder(item) or item_holder or holder
            add_choice(
                target,
                text,
                _meta_for(item, source="issue", holder=item_holder),
            )

    top_items: list[tuple[str, Any]] = []
    for key in ("verdicts", "comments", "issue_comments"):
        value = data.get(key)
        if isinstance(value, list):
            top_items.extend((key, item) for item in value)
        elif isinstance(value, dict):
            top_items.append((key, value))
    for source, item in top_items:
        text = _comment_text(item)
        if not text:
            continue
        if source in ("comments", "issue_comments") and not _looks_like_verdict(text):
            continue
        target, holder = _resolve_target_pr(
            item,
            text,
            prs=prs,
            by_number=by_number,
            context=context,
        )
        if target is not None:
            add_choice(target, text, _meta_for(item, source=source, holder=holder))

    deduped: list[tuple[dict[str, Any], str, dict[str, Any]]] = []
    seen: set[tuple[Any, str]] = set()
    for pr, text, meta in choices:
        key = (pr.get("number"), text)
        if key not in seen:
            seen.add(key)
            deduped.append((pr, text, meta))
    return deduped


def verify_verdicts(data: dict[str, Any]) -> dict[str, Any]:
    results = []
    for pr, text, meta in _gather_verdict_comments(data):
        holder = meta.get("_holder") if isinstance(meta, dict) else None
        comment_author = meta.get("_comment_author") if isinstance(meta, dict) else None
        outcome = validate_verdict(
            pr,
            text,
            holder=holder,
            comment_author=comment_author,
        )
        outcome["pr"] = pr.get("number")
        outcome["url"] = _get_pr_url(pr, data.get("repo"))
        if isinstance(meta, dict) and meta.get("source"):
            outcome["source"] = meta["source"]
        results.append(outcome)
    valid_count = sum(1 for item in results if item["valid"])
    return {
        "verdicts": results,
        "valid_count": valid_count,
        "invalid_count": len(results) - valid_count,
        "missing": not results,
    }


def _gh_api_list(endpoint: str) -> list[dict[str, Any]]:
    raw = _run_gh(["api", "--paginate", endpoint, "--jq", ".[]"])
    decoder = json.JSONDecoder()
    items: list[dict[str, Any]] = []

    def collect(value: Any) -> None:
        if isinstance(value, list):
            for nested in value:
                collect(nested)
        elif isinstance(value, dict):
            items.append(value)

    index = 0
    length = len(raw)
    while index < length:
        while index < length and raw[index].isspace():
            index += 1
        if index >= length:
            break
        try:
            value, end = decoder.raw_decode(raw, index)
        except ValueError as exc:
            raise RuntimeError(f"could not parse gh api output for {endpoint}") from exc
        collect(value)
        index = end
    return items


def _fetch_live_verdict_data(repo: str) -> dict[str, Any]:
    data = _fetch_live(repo)
    for pr in data.get("prs") or []:
        number = pr.get("number")
        comments: list[dict[str, Any]] = []
        if number is not None:
            for endpoint in (
                f"repos/{repo}/issues/{number}/comments",
                f"repos/{repo}/pulls/{number}/comments",
            ):
                comments.extend(_gh_api_list(endpoint))
        pr["comments"] = comments
    issue_map: dict[int, dict[str, Any]] = {}
    for issue in data.get("issues") or []:
        number = issue.get("number")
        if isinstance(number, int):
            issue_map[number] = issue
    try:
        raw_all = _run_gh(
            [
                "issue",
                "list",
                "-R",
                repo,
                "--state",
                "all",
                "--label",
                "stream:review",
                "--limit",
                "200",
                "--json",
                "number,title,body,url,labels,state",
            ]
        )
        for issue in json.loads(raw_all):
            if isinstance(issue, dict) and isinstance(issue.get("number"), int):
                issue_map.setdefault(issue["number"], issue)
    except (RuntimeError, ValueError):
        pass
    data["issues"] = list(issue_map.values())
    issue_comments: list[dict[str, Any]] = []
    for issue in data["issues"]:
        number = issue.get("number")
        if number is None:
            continue
        issue_comments.extend(_gh_api_list(f"repos/{repo}/issues/{number}/comments"))
    data["comments"] = issue_comments
    return data


def _print_analysis_text(result: dict[str, Any]) -> None:
    for record in result["prs"]:
        family = record["family"] or "unknown"
        flags = []
        if record["draft"]:
            flags.append("draft")
        if record["ci"] != "green":
            flags.append(f"ci={record['ci']}")
        if record["has_open_review"]:
            flags.append("review-open")
        elif record["missing_review"]:
            flags.append("missing-review")
        if record["needs_review"]:
            flags.append("route-now")
        if record["notes"]:
            flags.extend(record["notes"])
        print(
            f"PR #{record['number']} [{family}] sha={record['head_sha'] or '?'} "
            f"{' '.join(flags) or 'ok'}"
        )
    for payload in result["payloads"]:
        label = payload["review_not_label"] or "manual-family-check"
        print(f"PAYLOAD PR #{payload['pr']} label={label} title={payload['title']}")
    print(f"route_review: {len(result['prs'])} PR(s), {result['payload_count']} payload(s)")


def _apply_payloads(repo: str, payloads: list[dict[str, Any]]) -> list[dict[str, Any]]:
    created: list[dict[str, Any]] = []
    for payload in payloads:
        args = [
            "issue",
            "create",
            "-R",
            repo,
            "--title",
            payload["title"],
            "--body",
            payload["body"],
        ]
        for label in payload["labels"]:
            args.extend(["--label", label])
        url = _run_gh(args).strip()
        created.append({"pr": payload["pr"], "url": url})
    return created


def _print_verdicts_text(result: dict[str, Any]) -> None:
    for item in result["verdicts"]:
        status = "VALID" if item["valid"] else "INVALID"
        reasons = f" reasons={','.join(item['reasons'])}" if item["reasons"] else ""
        print(
            f"{status} PR #{item['pr']} verdict={item['verdict']} "
            f"family={item['family']} sha={item['sha']}{reasons}"
        )
    if result["missing"]:
        print("route_review: no verdict comments found")
    print(f"route_review: {result['valid_count']} valid, {result['invalid_count']} invalid")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", help="GitHub repository in OWNER/NAME form")
    parser.add_argument(
        "--input",
        type=Path,
        help="offline JSON fixture (or '-' for stdin) with prs, issues, comments",
    )
    parser.add_argument(
        "--include-drafts",
        action="store_true",
        help="also inspect draft pull requests",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="live mode only: open the generated review issues via gh",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit machine-readable JSON",
    )
    parser.add_argument(
        "--verify-verdict",
        action="store_true",
        help="validate returned verdict comments instead of routing PRs",
    )
    parser.add_argument(
        "--agent",
        help="agent ID (login:session-id) appended to generated review issue bodies",
    )
    args = parser.parse_args(argv)

    if args.agent is not None and (not _AGENT_RE.match(args.agent) or "--" in args.agent):
        print(
            "route_review: invalid --agent (expected <login>:<session-id>)",
            file=sys.stderr,
        )
        return 2
    if args.apply and args.input is not None:
        print("route_review: --apply is only supported in live --repo mode", file=sys.stderr)
        return 2
    if args.apply and args.verify_verdict:
        print("route_review: --apply cannot be combined with --verify-verdict", file=sys.stderr)
        return 2
    if args.apply and not args.agent:
        print(
            "route_review: --apply requires --agent <login>:<session-id> for the issue footer",
            file=sys.stderr,
        )
        return 2

    try:
        if args.input is not None:
            data = _load_input(args.input)
        elif args.repo:
            data = (
                _fetch_live_verdict_data(args.repo)
                if args.verify_verdict
                else _fetch_live(args.repo)
            )
        else:
            parser.error("provide --input JSON or --repo OWNER/NAME")
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"route_review: {exc}", file=sys.stderr)
        return 2

    if args.verify_verdict:
        result = verify_verdicts(data)
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            _print_verdicts_text(result)
        return 1 if result["invalid_count"] or result["missing"] else 0

    result = analyze_prs(
        data,
        include_drafts=args.include_drafts,
        repo=args.repo,
        agent=args.agent,
    )
    if args.apply and args.repo:
        try:
            result["created"] = _apply_payloads(args.repo, result["payloads"])
        except RuntimeError as exc:
            print(f"route_review: {exc}", file=sys.stderr)
            return 2
    else:
        result["created"] = []

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        _print_analysis_text(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
