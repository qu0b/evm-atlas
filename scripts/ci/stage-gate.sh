#!/usr/bin/env bash
# Copy the hygiene policy gate from the base commit so a PR cannot weaken the check that judges it.
set -euo pipefail

base="${1:-}"
dest="$2"
mkdir -p "$dest"

for f in scripts/ci/hygiene.py scripts/ci/hygiene_denylist.sha256; do
  if [ -n "$base" ] && git cat-file -e "$base:$f" 2>/dev/null; then
    git show "$base:$f" > "$dest/$(basename "$f")"
  else
    cp "$f" "$dest/$(basename "$f")"
  fi
done
