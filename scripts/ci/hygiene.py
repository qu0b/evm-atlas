#!/usr/bin/env python3
"""Public-hygiene gate for evm-atlas. Stdlib only; exits 1 on any finding.

Usage:
  python3 scripts/ci/hygiene.py --root .                        # tracked files
  python3 scripts/ci/hygiene.py --root . --commits BASE..HEAD   # + commit emails and messages
  python3 scripts/ci/hygiene.py --hash-token NAME               # owner: print one salted digest

Findings print as `path:line: hygiene/<rule>` and never echo matched secret text.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
from pathlib import Path

MAX_BYTES = 1 << 20  # 1 MiB
LARGE_OK_PREFIXES = ("corpus/golden/",)
LARGE_OK_NAMES = ("Cargo.lock", "py/uv.lock")
BAD_SUFFIXES = (
    ".db",
    ".db-wal",
    ".db-shm",
    ".sqlite",
    ".sqlite3",
    ".redb",
    ".zst",
    ".parquet",
    ".pem",
    ".key",
    ".p12",
)
BAD_NAMES = (".env",)
POINTER_FILES = ("CLAUDE.md",)
EMAIL_OK = re.compile(r"^(?:\d+\+)?[a-z0-9-]+@users\.noreply\.github\.com$|^noreply@github\.com$")
ALLOW = re.compile(r"hygiene:\s*allow\s+([a-z-]+)")
TRAILER_LINE = re.compile(
    r"(?i)^[ \t]*(?:co-authored-by|signed-off-by|reviewed-by|acked-by)[ \t]*:"
)
ANGLE_EMAIL = re.compile(r"<([^<>\s]+)>")
THREAD_TRAILER = re.compile(r"(?i)^[ \t]*(?:[a-z0-9-]*-)?thread-id[ \t]*:[ \t]*\S")
THREAD_URL = re.compile(r"(?i)\bhttps?://[^\s/]+/threads/[^\s)]+")
WORD = re.compile(r"[a-z0-9][a-z0-9._-]{1,63}")
SALT = "evm-atlas-hygiene\0"


def _r(*parts: str) -> re.Pattern[str]:
    # Assembled from fragments so this file never matches its own patterns.
    return re.compile("".join(parts))


# (rule, pattern, waivable via inline `hygiene: allow <rule>`)
RULES: list[tuple[str, re.Pattern[str], bool]] = [
    ("local-path", _r(r"(?<![\w.])/", "home/", r"[a-z_][a-z0-9_.-]*/"), True),
    ("local-path", _r(r"(?<![\w.])/", "Users/", r"[A-Za-z][\w.-]*/"), True),
    ("local-path", _r(r"\b[A-Za-z]:\\", r"Users\\"), True),
    (
        "private-ip",
        _r(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))", r"\.\d{1,3}\.\d{1,3}\b"),
        True,
    ),
    (
        "private-ip",
        _r(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])", r"\.\d{1,3}\.\d{1,3}\b"),
        True,
    ),
    ("private-host", _r(r"\b[\w-]+\.(?:ts\.net|internal|lan|localdomain)\b"), True),
    ("private-key", _r(r"-----BEGIN [A-Z ]*", "PRIVATE KEY-----"), False),
    ("token", _r(r"\b(?:gh[opsur]_[A-Za-z0-9]{36}|github_pat_", r"[A-Za-z0-9_]{40,})"), False),
    ("token", _r(r"\bAKIA", r"[0-9A-Z]{16}\b"), False),
    ("token", _r(r"\bsk-(?:ant-|proj-)?", r"[A-Za-z0-9_-]{20,}"), False),
    ("token", _r(r"\bAIza", r"[0-9A-Za-z_-]{35}\b"), False),
    ("token", _r(r"\bxox[abprs]-", r"[A-Za-z0-9-]{10,}"), False),
    (
        "rpc-key",
        _r(r"(?:infura\.io/v3/|alchemy\.com/v2/|quiknode\.pro/)", r"[A-Za-z0-9_-]{16,}"),
        False,
    ),
    ("bearer", _r(r"(?i)\bauthorization:\s*bearer\s+", r"[A-Za-z0-9._-]{16,}"), False),
]


def salted_sha(token: str) -> str:
    return hashlib.sha256((SALT + token.lower()).encode()).hexdigest()


def load_denylist(path: Path) -> set[str]:
    if not path.is_file():
        return set()
    lines = (ln.split("#", 1)[0].strip().lower() for ln in path.read_text().splitlines())
    return {ln for ln in lines if re.fullmatch(r"[0-9a-f]{64}", ln)}


def denied_digest(text: str, deny: set[str]) -> str | None:
    if not deny:
        return None
    for word in WORD.findall(text.lower()):
        parts = [p for p in re.split(r"[._-]", word) if p]
        for i in range(len(parts)):
            for j in range(i + 1, min(len(parts), i + 6) + 1):
                for sep in ("-", "_", "."):
                    digest = salted_sha(sep.join(parts[i:j]))
                    if digest in deny:
                        return digest[:12]
    return None


def scan_text(label: str, text: str, deny: set[str], *, allow_waivers: bool = True) -> list[str]:
    out: list[str] = []
    for n, line in enumerate(text.splitlines(), 1):
        waived = set(ALLOW.findall(line)) if allow_waivers else set()
        for rule, pat, waivable in RULES:
            if pat.search(line) and not (waivable and rule in waived):
                out.append(f"{label}:{n}: hygiene/{rule}")
        hit = denied_digest(line, deny)
        if hit is not None:
            out.append(f"{label}:{n}: hygiene/denylisted-name ({hit})")
    return out


def scan_workflow(rel: str, text: str) -> list[str]:
    out: list[str] = []
    uses_re = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
    pr_trigger = bool(re.search(r"^\s*pull_request\s*:", text, re.M))
    for n, line in enumerate(text.splitlines(), 1):
        stripped = line.split("#", 1)[0]
        if "pull_request_target" in stripped:
            out.append(f"{rel}:{n}: hygiene/workflow-pull-request-target")
        if pr_trigger and "secrets." in stripped:
            out.append(f"{rel}:{n}: hygiene/workflow-secret-on-pr")
        m = uses_re.match(stripped)
        if m:
            ref = m.group(1).strip("\"'")
            if not ref.startswith("./") and "@" in ref:
                rev = ref.rsplit("@", 1)[1]
                if not re.fullmatch(r"[0-9a-f]{40}", rev):
                    out.append(f"{rel}:{n}: hygiene/workflow-unpinned-action")
    return out


def tracked_files(root: Path) -> list[str]:
    res = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        capture_output=True,
        check=True,
    )
    return [p for p in res.stdout.decode().split("\0") if p]


def scan_tree(root: Path, deny: set[str]) -> list[str]:
    out: list[str] = []
    files = tracked_files(root)
    for rel in files:
        path = root / rel
        name = path.name.lower()
        if (
            name.endswith(BAD_SUFFIXES)
            or name in BAD_NAMES
            or (name.startswith(".env.") and name != ".env.example")
        ):
            out.append(f"{rel}:0: hygiene/forbidden-file")
            continue
        if not path.is_file():
            continue
        data = path.read_bytes()
        if (
            len(data) > MAX_BYTES
            and rel not in LARGE_OK_NAMES
            and not rel.startswith(LARGE_OK_PREFIXES)
        ):
            out.append(f"{rel}:0: hygiene/large-file")
        if b"\0" in data[:8192]:
            continue
        text = data.decode("utf-8", errors="replace")
        out.extend(scan_text(rel, text, deny))
        if rel in POINTER_FILES:
            body = [ln for ln in text.splitlines() if ln.strip()]
            if len(body) > 3 or "@AGENTS.md" not in text:
                out.append(f"{rel}:1: hygiene/pointer-file")
        if rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml")):
            out.extend(scan_workflow(rel, text))
    hit = denied_digest(" ".join(files), deny)
    if hit is not None:
        out.append(f"(file paths):0: hygiene/denylisted-name ({hit})")
    return out


def scan_commits(root: Path, rng: str, deny: set[str], allowed: set[str]) -> list[str]:
    fmt = "%H%x1f%ae%x1f%ce%x1f%B%x1e"
    res = subprocess.run(
        ["git", "-C", str(root), "log", f"--format={fmt}", rng],
        capture_output=True,
        check=True,
    )
    out: list[str] = []
    for rec in res.stdout.decode(errors="replace").split("\x1e"):
        if not rec.strip():
            continue
        sha_, author, committer, body = rec.strip("\n").split("\x1f", 3)
        emails = {author.lower(), committer.lower()}
        if any(not (EMAIL_OK.match(e) or e in allowed) for e in emails):
            out.append(f"commit {sha_[:12]}:0: hygiene/commit-email")
        for n, line in enumerate(body.splitlines(), 1):
            if TRAILER_LINE.match(line):
                for email in ANGLE_EMAIL.findall(line):
                    addr = email.lower()
                    if not (EMAIL_OK.match(addr) or addr in allowed):
                        out.append(f"commit {sha_[:12]}:{n}: hygiene/commit-email")
            if THREAD_TRAILER.match(line) or THREAD_URL.search(line):
                out.append(f"commit {sha_[:12]}:{n}: hygiene/commit-thread-id")
        out.extend(scan_text(f"commit {sha_[:12]} message", body, deny, allow_waivers=False))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Public-hygiene scanner for evm-atlas")
    ap.add_argument("--root", type=Path, default=Path("."))
    ap.add_argument("--denylist", type=Path, default=None)
    ap.add_argument("--commits", default=None, help="git commit range, e.g. BASE..HEAD")
    ap.add_argument("--hash-token", default=None, help="print salted sha256 digest for a token")
    args = ap.parse_args()

    if args.hash_token:
        print(salted_sha(args.hash_token))
        return 0

    root = args.root.resolve()
    deny = load_denylist(args.denylist or (root / "scripts/ci/hygiene_denylist.sha256"))
    allowed_file = root / ".github/allowed-emails"
    allowed = (
        {ln.strip().lower() for ln in allowed_file.read_text().splitlines() if ln.strip()}
        if allowed_file.is_file()
        else set()
    )

    findings = scan_tree(root, deny)
    if args.commits and not args.commits.startswith("0000000"):
        findings.extend(scan_commits(root, args.commits, deny, allowed))

    for f in findings:
        loc, rule = f.rsplit(": ", 1)
        path, _, line = loc.rpartition(":")
        if line != "0" and not path.startswith("commit "):
            print(f"::error file={path},line={line}::{rule}")
        else:
            print(f"::error::{f}")
    print(f"hygiene: {len(findings)} finding(s)", file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
