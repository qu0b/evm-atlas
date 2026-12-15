#!/usr/bin/env python3
"""Triage swarm join requests and produce a sorted ``.github/swarm-workers`` diff.

Read-only by default. It inspects open ``swarm:join`` issues (live via ``gh`` or
an offline JSON fixture), rejects bodies with hygiene problems or malformed
logins, and computes a deduplicated, sorted workers merge. ``--apply`` writes
the merged workers file locally; GitHub is never mutated.
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

_LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
_LOGIN_INLINE_RE = re.compile(
    r"^\s*(?:[-*]\s*)?(?:\*\*|__)?\s*(?:github\s+)?(?:login|username)"
    r"\s*(?:\*\*|__)?\s*:\s*(?:\*\*|__)?\s*(.*?)\s*$",
    re.IGNORECASE,
)
_FAMILY_INLINE_RE = re.compile(
    r"^\s*(?:[-*]\s*)?(?:\*\*|__)?\s*(?:workflow\s*/\s*)?(?:model\s+)?family"
    r"(?:\*\*|__)?\s*:\s*(?:\*\*|__)?\s*(.+?)\s*$",
    re.IGNORECASE,
)
_HEADING_RE = re.compile(r"^\s*(?:#{1,6}\s+(.+?)\s*|\*\*([^*]+)\*\*\s*:?\s*)$")

_HYGIENE_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("hygiene/local-path", re.compile(r"(?<![\w.])/(?:home|Users|root)/[\w.-]+")),
    ("hygiene/local-path", re.compile(r"\b[A-Za-z]:[/\\]Users[/\\]")),
    ("hygiene/local-path", re.compile(r"(?<![\w.])~/[\w.-]+")),
    ("hygiene/token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b")),
    ("hygiene/token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("hygiene/token", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("hygiene/token", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("hygiene/token", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("hygiene/token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("hygiene/token", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    (
        "hygiene/token",
        re.compile(r"(?i)\bauthorization:\s*bearer\s+[A-Za-z0-9._-]{16,}"),
    ),
    (
        "hygiene/email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    (
        "hygiene/rpc-key",
        re.compile(r"(?:infura\.io/v3/|alchemy\.com/v2/|quiknode\.pro/)[A-Za-z0-9_-]{16,}"),
    ),
    (
        "hygiene/private-host",
        re.compile(r"\b[\w-]+\.(?:ts\.net|internal|lan|localdomain)\b", re.IGNORECASE),
    ),
]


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


def _fetch_live(repo: str) -> dict[str, Any]:
    raw = _run_gh(
        [
            "issue",
            "list",
            "-R",
            repo,
            "--state",
            "open",
            "--label",
            "swarm:join",
            "--limit",
            "200",
            "--json",
            "number,title,body,url,labels,state,author",
        ]
    )
    return {"issues": json.loads(raw), "repo": repo}


def _load_input(path: Path) -> dict[str, Any]:
    text = sys.stdin.read() if str(path) == "-" else path.read_text(encoding="utf-8")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise RuntimeError("input JSON must be an object")
    return data


def normalize_family(raw: str | None) -> str | None:
    """Map a free-form family string to a canonical swarm family."""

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


def valid_login(login: str | None) -> bool:
    if not login:
        return False
    if not _LOGIN_RE.fullmatch(login):
        return False
    return "--" not in login


def hygiene_findings(body: str) -> list[dict[str, Any]]:
    """Return hygiene findings for an issue body without echoing secret text."""

    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for line_number, line in enumerate(body.splitlines(), 1):
        for rule, pattern in _HYGIENE_RULES:
            if pattern.search(line) and (rule, line_number) not in seen:
                seen.add((rule, line_number))
                findings.append({"rule": rule, "line": line_number})
    return findings


def _section_lines(body: str, heading_keywords: tuple[str, ...]) -> list[str]:
    lines = body.splitlines()
    collected: list[str] = []
    active = False
    for line in lines:
        heading_match = _HEADING_RE.match(line)
        inline = re.match(
            r"^\s*(?:[-*]\s*)?(?:\*\*|__)?\s*([A-Za-z/ ]+?)\s*(?:\*\*|__)?\s*:\s*(.+)$",
            line,
        )
        if heading_match:
            heading = (heading_match.group(1) or heading_match.group(2) or "").strip().lower()
            active = any(keyword in heading for keyword in heading_keywords)
            continue
        if inline:
            label = inline.group(1).strip().lower()
            if any(keyword in label for keyword in heading_keywords):
                collected.append(inline.group(2).strip())
                continue
        if active:
            stripped = line.strip()
            if not stripped:
                if collected:
                    active = False
                continue
            if re.match(r"^#{1,6}\s+", line):
                active = False
                continue
            collected.append(stripped)
    return collected


def _clean_login_candidate(raw: str) -> str:
    value = raw.strip().strip("`").strip()
    for marker in ("**", "__"):
        if value.startswith(marker):
            value = value[len(marker) :].strip()
        if value.endswith(marker):
            value = value[: -len(marker)].strip()
    value = value.strip("`").strip()
    if value.startswith("@"):
        value = value[1:].strip()
    return value


def extract_login(body: str) -> str | None:
    """Extract an explicitly declared GitHub login from the issue body."""

    for line in body.splitlines():
        match = _LOGIN_INLINE_RE.match(line)
        if match:
            return _clean_login_candidate(match.group(1))
    section = _section_lines(body, ("github login", "login", "username"))
    if section:
        return _clean_login_candidate(section[0])
    return None


def _issue_author(issue: dict[str, Any]) -> str | None:
    author = issue.get("author") or issue.get("user") or issue.get("login")
    if isinstance(author, dict):
        value = author.get("login") or author.get("name")
        return str(value).strip() if value else None
    if isinstance(author, str) and author.strip():
        return author.strip()
    return None


def extract_family_raw(body: str) -> str | None:
    """Extract the declared model family text from an issue body."""

    for line in body.splitlines():
        match = _FAMILY_INLINE_RE.match(line)
        if match:
            value = match.group(1).strip().strip("`*_ ").strip()
            if value:
                return value
    section = _section_lines(body, ("model family", "workflow", "family"))
    if section:
        return section[0].strip().strip("`*_ ").strip()
    return None


def parse_workers_file(text: str) -> tuple[list[str], list[dict[str, Any]]]:
    """Split a workers file into preserved comment/blank lines and login entries."""

    comments: list[str] = []
    entries: list[dict[str, Any]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            comments.append(line)
            continue
        code, sep, comment = line.partition("#")
        login = code.strip()
        if not login:
            comments.append(line)
            continue
        entries.append(
            {
                "login": login,
                "comment": comment.strip() if sep else None,
                "raw": line,
            }
        )
    return comments, entries


def _safe_family(family: Any) -> str:
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(family or ""))
    return " ".join(text.split())


def _safe_number(number: Any) -> str:
    if isinstance(number, int) and not isinstance(number, bool):
        return str(number)
    if isinstance(number, str):
        text = number.strip()
        if re.fullmatch(r"\d+", text):
            return text
    return "?"


def _join_line(login: str, family: str, number: Any) -> str:
    return f"{login} # family={_safe_family(family)} join=#{_safe_number(number)}"


def _addition_sort_key(item: dict[str, Any]) -> tuple[int, int, str]:
    number = item.get("number")
    if isinstance(number, int) and not isinstance(number, bool):
        return (0, number, "")
    if isinstance(number, str) and number.strip().isdigit():
        return (0, int(number.strip()), "")
    return (1, 0, str(number or ""))


def _issue_sort_key(item: dict[str, Any]) -> tuple[int, int, str]:
    return _addition_sort_key(item)


def _split_leading_header(text: str) -> tuple[str, str]:
    """Split leading comment/blank lines from the entries/rest of a workers file."""

    header_lines: list[str] = []
    rest_lines: list[str] = []
    in_header = True
    for line in text.splitlines():
        stripped = line.strip()
        if in_header and (not stripped or stripped.startswith("#")):
            header_lines.append(line)
        else:
            in_header = False
            rest_lines.append(line)
    return "\n".join(header_lines), "\n".join(rest_lines)


def merge_workers(
    current_text: str,
    additions: list[dict[str, Any]],
) -> dict[str, Any]:
    """Merge approved join additions into a sorted, deduplicated workers file.

    Each addition is a dict with ``login``, ``family``, and ``number`` keys.
    Existing leading header comments and entry lines (including inline
    comments) are preserved.
    """

    header_text, rest_text = _split_leading_header(current_text)
    header_comments = header_text.split("\n") if header_text else []
    trailing_comments, existing = parse_workers_file(rest_text)
    existing_keys: set[str] = set()
    merged_entries: list[dict[str, Any]] = []
    for entry in existing:
        key = entry["login"].lower()
        if key in existing_keys:
            continue
        existing_keys.add(key)
        merged_entries.append(entry)

    added: list[dict[str, Any]] = []
    skipped_existing: list[dict[str, Any]] = []
    skipped_duplicate: list[dict[str, Any]] = []
    skipped_invalid: list[dict[str, Any]] = []
    seen_requested: set[str] = set()
    for addition in sorted(additions, key=_addition_sort_key):
        login = str(addition.get("login") or "").strip()
        family = str(addition.get("family") or "").strip()
        number = addition.get("number")
        if not valid_login(login):
            skipped_invalid.append({"login": login, "family": family, "number": number})
            continue
        key = login.lower()
        if key in existing_keys:
            skipped_existing.append({"login": login, "family": family, "number": number})
            continue
        if key in seen_requested:
            skipped_duplicate.append({"login": login, "family": family, "number": number})
            continue
        seen_requested.add(key)
        line = _join_line(login, family, number)
        entry = {
            "login": login,
            "comment": f"family={_safe_family(family)} join=#{_safe_number(number)}",
            "raw": line,
        }
        merged_entries.append(entry)
        added.append(
            {
                "login": login,
                "family": family,
                "number": number,
                "line": line,
            }
        )

    merged_entries.sort(key=lambda item: (item["login"].lower(), item["login"]))
    output_lines = header_comments + [entry["raw"] for entry in merged_entries]
    if trailing_comments:
        output_lines.extend(trailing_comments)
    merged_text = "\n".join(output_lines)
    if merged_text:
        merged_text += "\n"
    diff = "".join(
        difflib.unified_diff(
            current_text.splitlines(keepends=True),
            merged_text.splitlines(keepends=True),
            fromfile="swarm-workers",
            tofile="swarm-workers",
        )
    )
    return {
        "merged": merged_text,
        "diff": diff,
        "added": added,
        "skipped_existing": skipped_existing,
        "skipped_duplicate": skipped_duplicate,
        "skipped_invalid": skipped_invalid,
        "changed": merged_text != current_text,
    }


def triage_issues(
    data: dict[str, Any],
    current_workers: str,
) -> dict[str, Any]:
    """Triage open join issues and compute the merged workers file."""

    issues: list[dict[str, Any]] = []
    for issue in data.get("issues") or data.get("join_issues") or []:
        if not isinstance(issue, dict) or not _is_open(issue):
            continue
        labels = _extract_labels(issue)
        if labels and "swarm:join" not in labels:
            continue
        issues.append(issue)
    issues.sort(key=_issue_sort_key)

    reports: list[dict[str, Any]] = []
    additions: list[dict[str, Any]] = []
    for issue in issues:
        body = str(issue.get("body") or "")
        explicit_login = extract_login(body)
        login = explicit_login if explicit_login is not None else _issue_author(issue)
        family_raw = extract_family_raw(body)
        family = normalize_family(family_raw)
        reasons: list[str] = []
        if not login:
            reasons.append("missing-login")
        elif not valid_login(login):
            reasons.append("invalid-login")
        if not family_raw:
            reasons.append("missing-family")
        elif family is None:
            reasons.append("invalid-family")
        findings = hygiene_findings(body)
        reason_rules = list(dict.fromkeys(item["rule"] for item in findings))
        reasons.extend(rule for rule in reason_rules if rule not in reasons)

        report: dict[str, Any] = {
            "number": issue.get("number"),
            "title": issue.get("title", ""),
            "url": issue.get("url") or issue.get("html_url") or "",
            "login": login,
            "family": family,
            "family_raw": family_raw,
            "status": "rejected" if reasons else "approved",
            "reasons": reasons,
            "hygiene": findings,
        }
        reports.append(report)
        if not reasons and login is not None and family is not None:
            additions.append(
                {
                    "login": login,
                    "family": family,
                    "number": issue.get("number"),
                }
            )

    merge = merge_workers(current_workers, additions)
    added_keys = {item["login"].lower() for item in merge["added"]}
    existing_skipped = {item["login"].lower() for item in merge["skipped_existing"]}
    duplicate_numbers = {item.get("number") for item in merge["skipped_duplicate"]}
    for report in reports:
        if report["status"] != "approved" or not report["login"]:
            continue
        key = report["login"].lower()
        if report.get("number") in duplicate_numbers:
            report["status"] = "duplicate-request"
            report["reasons"].append("duplicate-login")
        elif key in added_keys:
            report["status"] = "added"
            report["line"] = _join_line(report["login"], report["family"] or "", report["number"])
        elif key in existing_skipped:
            report["status"] = "already-listed"

    return {
        "repo": data.get("repo"),
        "issues": reports,
        "approved": [
            {
                "login": item["login"],
                "family": item["family"],
                "number": item["number"],
                "line": _join_line(item["login"] or "", item["family"] or "", item["number"]),
            }
            for item in reports
            if item["status"] != "rejected"
        ],
        "rejected": [item for item in reports if item["status"] == "rejected"],
        "added": merge["added"],
        "skipped_existing": merge["skipped_existing"],
        "skipped_duplicate": merge["skipped_duplicate"],
        "merged": merge["merged"],
        "diff": merge["diff"],
        "changed": merge["changed"],
    }


def _print_text(result: dict[str, Any], workers_file: Path, applied: bool) -> None:
    for issue in result["issues"]:
        status = issue["status"].upper()
        reasons = f" reasons={','.join(issue['reasons'])}" if issue.get("reasons") else ""
        extra = f" line={issue['line']}" if issue.get("line") else ""
        print(
            f"{status} #{issue['number']} login={issue['login'] or '-'} "
            f"family={issue['family'] or '-'}{extra}{reasons}"
        )
    if result["diff"]:
        print(result["diff"], end="" if result["diff"].endswith("\n") else "\n")
    mode = "applied" if applied else "dry-run"
    print(
        f"join_triage: {len(result['added'])} added, "
        f"{len(result['skipped_existing'])} already-listed, "
        f"{len(result['rejected'])} rejected ({mode})"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", help="GitHub repository in OWNER/NAME form")
    parser.add_argument(
        "--input",
        type=Path,
        help="offline JSON fixture (or '-' for stdin) with join issues",
    )
    parser.add_argument(
        "--workers-file",
        type=Path,
        default=Path(".github/swarm-workers"),
        help="path to the current swarm-workers file (default: .github/swarm-workers)",
    )
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="write the merged workers file (default is read-only dry-run)",
    )
    args = parser.parse_args(argv)

    try:
        if args.input is not None:
            data = _load_input(args.input)
        elif args.repo:
            data = _fetch_live(args.repo)
        else:
            parser.error("provide --input JSON or --repo OWNER/NAME")
        current_workers = (
            args.workers_file.read_text(encoding="utf-8") if args.workers_file.exists() else ""
        )
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"join_triage: {exc}", file=sys.stderr)
        return 2

    result = triage_issues(data, current_workers)
    applied = False
    if args.apply and result["changed"]:
        try:
            args.workers_file.write_text(result["merged"], encoding="utf-8")
        except OSError as exc:
            print(f"join_triage: {exc}", file=sys.stderr)
            return 2
        applied = True
    result["workers_file"] = str(args.workers_file)
    result["applied"] = applied

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        _print_text(result, args.workers_file, applied)
    return 0


if __name__ == "__main__":
    sys.exit(main())
