"""Validate the offline catalog and release manifests with Python 3.11+."""

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SLUG = r"[a-z0-9]+(?:-[a-z0-9]+)*"
DIGEST = r"[0-9a-f]{64}"


def fields(record, required, optional=()):
    if not isinstance(record, dict):
        raise TypeError("expected an object")
    missing = set(required) - record.keys()
    unknown = record.keys() - set(required) - set(optional)
    if missing or unknown:
        raise ValueError(f"missing: {sorted(missing)}, unknown: {sorted(unknown)}")


def match(record, key, pattern):
    value = record[key]
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError(f"invalid {key}: {value!r}")


def entry(path):
    if path.stat().st_size > 32 * 1024:
        raise ValueError("entry exceeds 32 KiB")
    with path.open("rb") as file:
        item = tomllib.load(file)
    fields(item, ("id", "kind", "status", "description"), ("bytecode", "codehash"))
    match(item, "id", f"{SLUG}/{SLUG}")
    if item["id"] != f"{path.parent.name}/{path.stem}":
        raise ValueError("id must match path")
    match(item, "kind", "idiom|failure")
    match(item, "status", "observed|in-progress|handled|wont-handle")
    match(item, "description", r"\S[^\r\n]*")
    if ("bytecode" in item) == ("codehash" in item):
        raise ValueError("provide exactly one of bytecode or codehash")
    if "bytecode" in item:
        match(item, "bytecode", r"0x(?:[0-9a-f]{2})+")
    else:
        match(item, "codehash", "0x" + DIGEST)
    return item


def manifest(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    fields(data, ("dataset", "release", "segments"))
    match(data, "dataset", "addresses|bytecodes|ground-truth")
    match(data, "release", SLUG)
    if (data["dataset"], data["release"]) != (path.parent.name, path.stem):
        raise ValueError("dataset and release must match path")
    if not isinstance(data["segments"], list) or not data["segments"]:
        raise ValueError("expected nonempty segments array")
    key = "0x[0-9a-f]{40}" if data["dataset"] == "addresses" else "0x" + DIGEST
    previous = ""
    for segment in data["segments"]:
        fields(segment, ("first", "last", "sha256", "content_sha256"))
        for name in ("sha256", "content_sha256"):
            match(segment, name, DIGEST)
        for name in ("first", "last"):
            match(segment, name, key)
        if not previous < segment["first"] <= segment["last"]:
            raise ValueError(
                "segment ranges must be sorted, non-overlapping and inclusive"
            )
        previous = segment["last"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index", action="store_true", help="print a Markdown catalog")
    args = parser.parse_args()
    items = []
    errors = 0
    for directory, pattern, validate in (
        (ROOT / "corpus/idioms", "*.toml", entry),
        (ROOT / "datasets/manifests", "*.json", manifest),
    ):
        for path in sorted(directory.rglob(pattern)):
            try:
                if path.parent.parent != directory:
                    raise ValueError("expected one subdirectory")
                item = validate(path)
                if item is not None:
                    items.append(item)
            except (OSError, TypeError, ValueError) as error:
                print(f"{path.relative_to(ROOT)}: {error}", file=sys.stderr)
                errors += 1
    if errors or not items:
        if not items:
            print("no valid catalog entries", file=sys.stderr)
        return 1
    if args.index:
        print("| ID | Kind | Status | Description |\n|---|---|---|---|")
        for item in items:
            description = item["description"].replace("|", r"\|")
            print(
                f"| {item['id']} | {item['kind']} | {item['status']} | {description} |"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
