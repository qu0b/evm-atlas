#!/usr/bin/env python3
"""Detect overlapping task and pull-request scopes for the evm-atlas swarm.

The helper is read-only. It reads live GitHub data through the ``gh`` CLI or an
offline JSON fixture (``--input``), parses ``Scope owned`` / ``Allowed files``
lists from task issues, and reports exact overlaps.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import subprocess
import sys
from collections import deque
from pathlib import Path
from typing import Any

STATE_LABELS = ("swarm:ready", "swarm:claimed", "swarm:stale")
_BULLET_RE = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+(.*)$")
_FENCE_RE = re.compile(r"^\s*```")
_PATH_HINT_RE = re.compile(r"[/.*?\[\]{}]")
_GLOB_META_RE = re.compile(r"[*?\[{]")
_RUST_MOD_FILE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\.rs$")
_FIELD_HEADER_RE = re.compile(
    r"^(?:goal|out\s+of\s+scope|done\s+when|base|size|stream|needs|context|"
    r"what\s+changed|checklist|requirements?|scope\s*\([^)]*\))\b",
    re.IGNORECASE,
)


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


def _fetch_live(repo: str) -> dict[str, Any]:
    issues: list[dict[str, Any]] = []
    seen: set[int] = set()
    for label in STATE_LABELS:
        raw = _run_gh(
            [
                "issue",
                "list",
                "-R",
                repo,
                "--state",
                "open",
                "--label",
                label,
                "--limit",
                "200",
                "--json",
                "number,title,body,url,labels,state",
            ]
        )
        for issue in json.loads(raw):
            number = issue.get("number")
            if isinstance(number, int) and number not in seen:
                seen.add(number)
                issues.append(issue)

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
                "number,title,body,url,headRefOid,isDraft,files",
            ]
        )
        prs = json.loads(raw_prs)
    except RuntimeError:  # pragma: no cover - older gh without files field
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
                "number,title,body,url,headRefOid,isDraft",
            ]
        )
        prs = json.loads(raw_prs)
        for pr in prs:
            number = pr.get("number")
            raw_files = _run_gh(
                [
                    "api",
                    "--paginate",
                    f"repos/{repo}/pulls/{number}/files",
                    "--jq",
                    ".[].filename",
                ]
            )
            pr["files"] = [line for line in raw_files.splitlines() if line]

    return {"issues": issues, "prs": prs, "repo": repo}


def _load_input(path: Path | None) -> dict[str, Any]:
    if path is None:
        raise RuntimeError("no input source")
    text = sys.stdin.read() if str(path) == "-" else path.read_text(encoding="utf-8")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise RuntimeError("input JSON must be an object")
    return data


def _normalize_header_line(line: str) -> str | None:
    stripped = line.strip()
    if not stripped:
        return None
    if stripped.startswith("#"):
        stripped = stripped.lstrip("#").strip()
    elif _BULLET_RE.match(line):
        return None
    stripped = stripped.strip("*_ ").rstrip(":").strip("*_ ").strip()
    if not stripped:
        return None
    return stripped


def _is_scope_header(line: str) -> bool:
    text = _normalize_header_line(line)
    if text is None:
        return False
    low = text.lower()
    if low.startswith("out of scope"):
        return False
    if "scope owned" in low or "allowed files" in low:
        return True
    if low == "scope" or low.startswith("scope ") or low.startswith("scope:"):
        return True
    return False


def _is_boundary(line: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return False
    if _is_scope_header(stripped):
        return True
    if re.match(r"^#{1,6}\s+", stripped):
        return True
    if re.match(r"^\*\*[^*]+\*\*\s*:?\s*$", stripped):
        return True
    if _FIELD_HEADER_RE.match(stripped):
        return True
    return False


def _strip_markdown_emphasis(token: str) -> str:
    value = str(token).strip()
    for marker in ("**", "__"):
        if value.startswith(marker) and value.endswith(marker) and len(value) >= 2 * len(marker):
            inner = value[len(marker) : -len(marker)].strip()
            if inner and not inner.startswith(("*", "/")) and not inner.endswith(("*", "/")):
                return inner
    return value


def _normalize_slashes(path: str) -> str:
    path = re.sub(r"/+", "/", path)
    while path.startswith("./"):
        path = path[2:]
    while "/./" in path:
        path = path.replace("/./", "/")
    if path == ".":
        return ""
    return path


def _clean_path(raw: str, *, strip_markdown: bool = True) -> str:
    path = str(raw).strip()
    if strip_markdown:
        path = _strip_markdown_emphasis(path)
    path = path.strip("`").strip()
    if strip_markdown:
        path = _strip_markdown_emphasis(path)
    path = _normalize_slashes(path)
    path = path.rstrip(",;")
    if path.endswith(".") and not path.endswith(".."):
        path = path[:-1]
    return path.strip().strip("`").strip()


def _looks_like_path(token: str) -> bool:
    if not token or token.lower() in {"none", "n/a", "na", "-", "—"}:
        return False
    if " " in token:
        return False
    return bool(_PATH_HINT_RE.search(token))


def _line_paths(line: str) -> list[str]:
    if _FENCE_RE.match(line):
        return []
    bullet = _BULLET_RE.match(line)
    item = bullet.group(1).strip() if bullet else line.strip()
    if not item:
        return []
    item = re.sub(r"\s*\([^)]*\)\s*$", "", item).strip()
    if not item or _FENCE_RE.match(item):
        return []

    candidates: list[str] = []
    spans = re.findall(r"`([^`]+)`", item)
    if spans:
        for span in spans:
            cleaned = _clean_path(span, strip_markdown=False)
            if _looks_like_path(cleaned):
                candidates.append(cleaned)

    if not candidates:
        if bullet is None and not item.startswith(("`", "*", "_")):
            candidate = item.split(maxsplit=1)[0].rstrip(",;.")
            if not _looks_like_path(_clean_path(candidate)):
                return []
        token = item.split(maxsplit=1)[0].rstrip(",;.")
        cleaned = _clean_path(token)
        if _looks_like_path(cleaned):
            candidates.append(cleaned)

    out: list[str] = []
    for path in candidates:
        if path and path not in out:
            out.append(path)
    return out


def parse_scope_patterns(body: str) -> list[str]:
    """Extract scope path patterns from a task issue body."""

    patterns: list[str] = []
    in_scope = False
    for line in body.splitlines():
        if _is_scope_header(line):
            in_scope = True
            continue
        if in_scope and _is_boundary(line):
            in_scope = False
            continue
        if not in_scope:
            continue
        for path in _line_paths(line):
            if path not in patterns:
                patterns.append(path)
    return patterns


def _expand_braces(pattern: str) -> list[str]:
    match = re.search(r"\{([^{}]*)\}", pattern)
    if match is None:
        return [pattern]
    alternatives = match.group(1).split(",")
    out: list[str] = []
    for alternative in alternatives:
        expanded = pattern[: match.start()] + alternative + pattern[match.end() :]
        out.extend(_expand_braces(expanded))
    return out


def _normalize_pattern(pattern: str) -> str:
    value = str(pattern).strip()
    if len(value) >= 2 and value.startswith("`") and value.endswith("`"):
        value = value[1:-1].strip()
    return _normalize_slashes(value)


def _as_glob(pattern: str) -> list[str]:
    expanded = _expand_braces(_normalize_pattern(pattern))
    out: list[str] = []
    for item in expanded:
        item = _normalize_slashes(item)
        if not item:
            continue
        if item.endswith("/"):
            item = item + "**"
        if item not in out:
            out.append(item)
    return out


def _module_split_variants(item: str) -> list[str]:
    if _GLOB_META_RE.search(item) or not item.endswith(".rs"):
        return []
    basename = item.rsplit("/", 1)[-1]
    if basename == "mod.rs" or not _RUST_MOD_FILE_RE.match(basename):
        return []
    return [item[:-3] + "/**"]


def _pattern_variants(pattern: str) -> list[str]:
    variants: list[str] = []
    for item in _as_glob(pattern):
        variants.append(item)
        for extra in _module_split_variants(item):
            if extra not in variants:
                variants.append(extra)
    return variants


def _tokenize(pattern: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    index = 0
    length = len(pattern)
    while index < length:
        char = pattern[index]
        if char == "*":
            start = index
            while index < length and pattern[index] == "*":
                index += 1
            tokens.append(("globstar" if index - start >= 2 else "star", ""))
            continue
        if char == "?":
            tokens.append(("?", ""))
            index += 1
            continue
        if char == "[":
            end = index + 1
            if end < length and pattern[end] in "!^":
                end += 1
            if end < length and pattern[end] == "]":
                end += 1
            while end < length and pattern[end] != "]":
                end += 1
            if end < length:
                tokens.append(("[", pattern[index + 1 : end]))
                index = end + 1
                continue
        tokens.append(("lit", char))
        index += 1
    return tokens


def _alphabet(tokens: list[tuple[str, str]]) -> list[str]:
    chars: set[str] = {"\0"}
    for kind, value in tokens:
        if kind == "lit":
            chars.add(value)
        elif kind == "[":
            for char in value:
                if char not in "!-^":
                    chars.add(char)
    return sorted(chars)


def _token_accepts(token: tuple[str, str], char: str) -> bool:
    kind, value = token
    if kind == "globstar":
        return True
    if kind == "lit":
        return value == char
    if kind in ("star", "?"):
        return True
    if kind == "[":
        return fnmatch.fnmatchcase(char, f"[{value}]")
    return False


def _globs_overlap(pattern_a: str, pattern_b: str) -> bool:
    tokens_a = _tokenize(pattern_a)
    tokens_b = _tokenize(pattern_b)
    alphabet = _alphabet(tokens_a + tokens_b)
    end_a = len(tokens_a)
    end_b = len(tokens_b)
    start = (0, 0)
    visited: set[tuple[int, int]] = {start}
    queue: deque[tuple[int, int]] = deque([start])

    def push(state: tuple[int, int]) -> None:
        if state not in visited:
            visited.add(state)
            queue.append(state)

    while queue:
        index_a, index_b = queue.popleft()
        if index_a == end_a and index_b == end_b:
            return True

        if index_a < end_a and tokens_a[index_a][0] in ("star", "globstar"):
            push((index_a + 1, index_b))
            if (
                tokens_a[index_a][0] == "globstar"
                and index_a + 1 < end_a
                and tokens_a[index_a + 1] == ("lit", "/")
            ):
                push((index_a + 2, index_b))
        if index_b < end_b and tokens_b[index_b][0] in ("star", "globstar"):
            push((index_a, index_b + 1))
            if (
                tokens_b[index_b][0] == "globstar"
                and index_b + 1 < end_b
                and tokens_b[index_b + 1] == ("lit", "/")
            ):
                push((index_a, index_b + 2))

        if index_a == end_a or index_b == end_b:
            continue
        token_a = tokens_a[index_a]
        token_b = tokens_b[index_b]
        star_a = token_a[0] in ("star", "globstar")
        star_b = token_b[0] in ("star", "globstar")
        if star_a and star_b:
            continue
        if star_a:
            if any(
                _token_accepts(token_a, char) and _token_accepts(token_b, char) for char in alphabet
            ):
                push((index_a, index_b + 1))
            continue
        if star_b:
            if any(
                _token_accepts(token_a, char) and _token_accepts(token_b, char) for char in alphabet
            ):
                push((index_a + 1, index_b))
            continue
        if any(
            _token_accepts(token_a, char) and _token_accepts(token_b, char) for char in alphabet
        ):
            push((index_a + 1, index_b + 1))

    return False


def _glob_match(pattern: str, path: str) -> bool:
    tokens = _tokenize(pattern)
    end = len(tokens)
    path_length = len(path)
    memo: dict[tuple[int, int], bool] = {}

    def match(index: int, position: int) -> bool:
        key = (index, position)
        if key in memo:
            return memo[key]
        if index == end:
            result = position == path_length
        else:
            kind, value = tokens[index]
            if kind == "star":
                result = match(index + 1, position) or (
                    position < path_length and match(index, position + 1)
                )
            elif kind == "globstar":
                result = match(index + 1, position)
                if not result and index + 1 < end and tokens[index + 1] == ("lit", "/"):
                    result = match(index + 2, position)
                if not result and position < path_length:
                    result = match(index, position + 1)
            else:
                result = (
                    position < path_length
                    and _token_accepts(tokens[index], path[position])
                    and match(index + 1, position + 1)
                )
        memo[key] = result
        return result

    return match(0, 0)


def patterns_overlap(pattern_a: str, pattern_b: str) -> bool:
    """Return True when two scope entries can select at least one common path."""

    variants_a = _pattern_variants(pattern_a)
    variants_b = _pattern_variants(pattern_b)
    for left in variants_a:
        for right in variants_b:
            if _globs_overlap(left, right):
                return True
    return False


def _strip_dot_slash(path: str) -> str:
    return _normalize_slashes(path)


def _normalize_concrete_path(path: str) -> str:
    normalized = _normalize_slashes(str(path).strip())
    return normalized.rstrip("/") if normalized.endswith("/") and normalized != "/" else normalized


def pattern_matches_path(pattern: str, path: str) -> bool:
    """Return True when a scope entry covers a concrete repository path."""

    normalized = _normalize_concrete_path(path.replace("\\", "/"))
    if not normalized:
        return False
    path_variants = [normalized]
    path_variants.extend(_module_split_variants(normalized))
    for candidate in _pattern_variants(pattern):
        for path_variant in path_variants:
            if path_variant.endswith("/**"):
                if _globs_overlap(candidate, path_variant):
                    return True
            elif _glob_match(candidate, path_variant):
                return True
    return False


def _is_open(item: dict[str, Any]) -> bool:
    state = item.get("state")
    if state is None:
        return True
    if isinstance(state, str):
        return state.lower() == "open"
    return True


def _issue_ref(issue: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "task",
        "number": issue.get("number"),
        "title": issue.get("title", ""),
        "url": issue.get("url", ""),
    }


def _pr_ref(pr: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "pr",
        "number": pr.get("number"),
        "title": pr.get("title", ""),
        "url": pr.get("url") or pr.get("html_url") or "",
    }


def _pr_files(pr: dict[str, Any]) -> list[str]:
    raw = pr.get("files") or pr.get("modified_files") or pr.get("changed_files") or []
    files: list[str] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, str):
                path = item
            elif isinstance(item, dict):
                path = item.get("path") or item.get("filename") or ""
            else:
                continue
            path = _strip_dot_slash(str(path))
            if path and path not in files:
                files.append(path)
    return files


def _normalize_data(data: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    tasks: list[dict[str, Any]] = []
    for issue in data.get("issues") or data.get("tasks") or []:
        if not isinstance(issue, dict) or not _is_open(issue):
            continue
        labels = _extract_labels(issue)
        if labels and not any(label in STATE_LABELS for label in labels):
            continue
        body = issue.get("body") or ""
        patterns = parse_scope_patterns(str(body))
        tasks.append(
            {
                "number": issue.get("number"),
                "title": issue.get("title", ""),
                "url": issue.get("url") or issue.get("html_url") or "",
                "patterns": patterns,
            }
        )

    prs: list[dict[str, Any]] = []
    for pr in data.get("prs") or data.get("pull_requests") or []:
        if not isinstance(pr, dict) or not _is_open(pr):
            continue
        prs.append(
            {
                "number": pr.get("number"),
                "title": pr.get("title", ""),
                "url": pr.get("url") or pr.get("html_url") or "",
                "files": _pr_files(pr),
            }
        )
    return tasks, prs


def find_conflicts(
    data: dict[str, Any],
    candidate_patterns: list[str] | None = None,
) -> dict[str, Any]:
    """Compute all task/task, task/PR, and candidate/existing conflicts."""

    tasks, prs = _normalize_data(data)
    tasks.sort(key=lambda item: (item["number"] is None, item["number"] or 0))
    prs.sort(key=lambda item: (item["number"] is None, item["number"] or 0))
    candidate = list(dict.fromkeys(candidate_patterns or []))

    conflicts: list[dict[str, Any]] = []

    for index, left in enumerate(tasks):
        for right in tasks[index + 1 :]:
            overlaps: list[dict[str, str]] = []
            for pattern_a in left["patterns"]:
                for pattern_b in right["patterns"]:
                    if patterns_overlap(pattern_a, pattern_b):
                        overlaps.append({"left": pattern_a, "right": pattern_b})
            if overlaps:
                conflicts.append(
                    {
                        "kind": "task-vs-task",
                        "left": _issue_ref(left),
                        "right": _issue_ref(right),
                        "overlaps": overlaps,
                    }
                )

    for task in tasks:
        for pr in prs:
            overlaps = []
            for pattern in task["patterns"]:
                for file_path in pr["files"]:
                    if pattern_matches_path(pattern, file_path):
                        overlaps.append({"left": pattern, "right": file_path})
            if overlaps:
                conflicts.append(
                    {
                        "kind": "task-vs-pr",
                        "left": _issue_ref(task),
                        "right": _pr_ref(pr),
                        "overlaps": overlaps,
                    }
                )

    for pattern in candidate:
        candidate_ref = {"type": "candidate", "path": pattern}
        for task in tasks:
            overlaps = []
            for task_pattern in task["patterns"]:
                if patterns_overlap(pattern, task_pattern):
                    overlaps.append({"left": pattern, "right": task_pattern})
            if overlaps:
                conflicts.append(
                    {
                        "kind": "candidate-vs-existing",
                        "left": candidate_ref,
                        "right": _issue_ref(task),
                        "overlaps": overlaps,
                    }
                )
        for pr in prs:
            overlaps = []
            for file_path in pr["files"]:
                if pattern_matches_path(pattern, file_path):
                    overlaps.append({"left": pattern, "right": file_path})
            if overlaps:
                conflicts.append(
                    {
                        "kind": "candidate-vs-existing",
                        "left": candidate_ref,
                        "right": _pr_ref(pr),
                        "overlaps": overlaps,
                    }
                )

    return {
        "tasks": [
            {
                "number": task["number"],
                "title": task["title"],
                "url": task["url"],
                "patterns": task["patterns"],
            }
            for task in tasks
        ],
        "prs": [
            {
                "number": pr["number"],
                "title": pr["title"],
                "url": pr["url"],
                "files": pr["files"],
            }
            for pr in prs
        ],
        "candidate": {"patterns": candidate} if candidate else None,
        "conflicts": conflicts,
        "conflict_count": len(conflicts),
    }


def _format_ref(ref: dict[str, Any]) -> str:
    kind = ref.get("type", "item")
    if kind == "candidate":
        return str(ref.get("path", "candidate"))
    label = "PR" if kind == "pr" else "task"
    number = ref.get("number")
    title = ref.get("title") or ""
    title_part = f" {title!r}" if title else ""
    return f"{label} #{number}{title_part}" if number is not None else f"{label}{title_part}"


def _print_text(result: dict[str, Any]) -> None:
    for conflict in result["conflicts"]:
        overlap_text = ", ".join(
            f"{item['left']} <-> {item['right']}" for item in conflict["overlaps"]
        )
        print(
            f"CONFLICT {conflict['kind']}: {_format_ref(conflict['left'])} "
            f"vs {_format_ref(conflict['right'])} [{overlap_text}]"
        )
    print(f"scope_check: {result['conflict_count']} conflict(s)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", help="GitHub repository in OWNER/NAME form")
    parser.add_argument(
        "--input",
        type=Path,
        help="offline JSON fixture (or '-' for stdin) with issues and prs",
    )
    parser.add_argument(
        "--candidate-path",
        action="append",
        default=[],
        help="candidate scope path/glob to compare against existing work (repeatable)",
    )
    parser.add_argument(
        "--candidate-issue",
        type=Path,
        help="markdown issue body file whose scope to treat as a candidate (or '-' for stdin)",
    )
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args(argv)

    try:
        if args.input is not None:
            data = _load_input(args.input)
        elif args.repo:
            data = _fetch_live(args.repo)
        else:
            parser.error("provide --input JSON or --repo OWNER/NAME")
        candidate_patterns = list(args.candidate_path)
        if args.candidate_issue is not None:
            text = (
                sys.stdin.read()
                if str(args.candidate_issue) == "-"
                else args.candidate_issue.read_text(encoding="utf-8")
            )
            candidate_patterns.extend(parse_scope_patterns(text))
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"scope_check: {exc}", file=sys.stderr)
        return 2

    result = find_conflicts(data, candidate_patterns)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        _print_text(result)
    return 1 if result["conflict_count"] else 0


if __name__ == "__main__":
    sys.exit(main())
