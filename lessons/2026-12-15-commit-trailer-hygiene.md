# 2026-12-15: Commit trailers bypassed email and identifier hygiene checks

- Tried: Auditing commits for public-repo email and trailer hygiene during cross-family reviews (reviews #52, #58, #59).
- Scope: commit author/committer headers, commit bodies, and trailers across PR branches.
- Yield: Commits with valid GitHub noreply author/committer headers still carried non-noreply personal emails in `Co-authored-by:` trailers and internal agent session/thread-ID trailers.
- Retry of: no
- Killed by: The hygiene scan checked only author/committer emails and file content; it never parsed commit-body trailers.
- Worth retrying: no; prevention: validate emails in commit trailers (`Co-authored-by`, `Signed-off-by`, etc.) against the same GitHub noreply plus `.github/allowed-emails` policy, reject internal session/thread-ID trailers in CI (`scripts/ci/hygiene.py`, PR #66), and inspect `git log origin/main..HEAD` during reviews.
- Evidence: reviews #52, #58, #59, PR #66.
