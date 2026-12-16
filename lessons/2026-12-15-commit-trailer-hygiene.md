# 2026-12-15: Commit trailers bypassed email and identifier hygiene checks

- Tried: Auditing commits for public-repo email and trailer hygiene during cross-family reviews (reviews #52, #58, #59).
- Scope: Commit author/committer headers, commit bodies, and trailers across PR branches, enforced by `scripts/ci/hygiene.py` (`scan_commits`).
- Yield: Commits with valid GitHub noreply author/committer headers still carried non-noreply personal emails in `Co-authored-by:` trailers and internal thread/session-ID trailers (and `/threads/` or `/sessions/` URLs).
- Retry of: no
- Killed by: `scan_commits` validated only author/committer header emails and applied generic text regexes to the commit body; it did not parse identity trailers for emails or detect thread/session-ID trailers, so reviews found violations while `hygiene.py --commits` reported 0 findings.
- Worth retrying: no; prevention: validate emails in identity trailers (`Co-authored-by`, `Signed-off-by`, `Reviewed-by`, `Acked-by`, case-insensitive) against the same GitHub noreply and optional `.github/allowed-emails` allowlist as headers, reject session/thread-ID trailers and `/threads/` or `/sessions/` URLs (rules `hygiene/commit-email` and `hygiene/commit-thread-id` in `scripts/ci/hygiene.py`, PR #66), and inspect `git log <base>..HEAD` (e.g. `origin/main..HEAD`) plus `python3 scripts/ci/hygiene.py --root . --commits <base>..HEAD` during reviews.
- Evidence: reviews #52, #58, #59, PR #66.
