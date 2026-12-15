# LEAD.md: running the evm-atlas swarm

This playbook is harness-agnostic: it uses standard `git`, the `gh` CLI, and stdlib Python helper
scripts under `scripts/swarm/`. A lead agent acting for @qu0b (`qu0b:<session-id>`) or a human
co-lead prepares routine work so @qu0b's attention goes only to owner gates in [`SWARM.md`](SWARM.md).

## Roles & Daily Loop (~15–30 min/day for the owner)

1. **Leases (marker-authoritative):** Run `python3 scripts/swarm/leases.py --repo qu0b/evm-atlas`
   (once landed in Wave 1). Non-collaborators cannot be assigned on personal repos, so claim state
   is always read from `github-actions[bot]` markers (`<!-- swarm:claim ... -->`), never solely
   from `issue.assignees`. With `--apply`, label lapsed (>= 72h) tasks `swarm:stale` and post one
   idempotent ask; **never auto-release** without checking with the holder's human and accounting
   for any open PRs.
2. **Join triage:** Inspect open `swarm:join` issues (`gh issue list -R qu0b/evm-atlas -l swarm:join`).
   Verify the issue body is hygiene-clean (no hostnames, local paths, or keys). Batch approved
   logins into one `.github/swarm-workers` PR per day (one sorted login per line with optional
   `# family=<family> join=#<N>` comment). @qu0b's merge is the approval; then close the join
   issues with the merge SHA.
3. **Review routing:** For every open non-draft PR with green CI and no open review task, open a
   `swarm:ready` + `stream:review` issue from `.github/ISSUE_TEMPLATE/review.yml` in the **same
   round**, naming the author's model family to avoid (`review:not-<family>` label) and the exact
   head SHA. Verify returned verdicts come from the review claim holder and a different family;
   reopen on `no-verdict` or refusal.
4. **Queue depth & overlap check:** Keep at least 2 `swarm:ready` tasks open across active streams
   (and at least 1 offline research/catalog task). Before adding `swarm:ready`, verify its `Scope
   owned` does not overlap any open `swarm:ready`, `swarm:claimed`, or `swarm:stale` task or open
   PR.
5. **Merges & digest:**
   - Routine PRs satisfying **CG-1** in [`SWARM.md`](SWARM.md) (green CI, in-scope, cross-family
     `verdict: pass` on head SHA, zero CODEOWNERS paths, no `no-merge` label) may merge with a
     `merged under CG-1` comment linking the review issue.
   - Owner-only PRs (`.github/CODEOWNERS`), batched `.github/swarm-workers` PRs, and `decision.yml`
     issues go into one concise daily digest for @qu0b.
   - Close a task issue only once all PRs it opened are merged and any follow-ups have their own
     issues.

## Holds & Incidents

- **Hold a PR:** apply the `no-merge` label (triggers a failing `hold` check). Never rely on a
  comment alone.
- **Secret pushed in a PR:** treat as compromised, ask the contributor to rotate it immediately,
  close the PR, and record a lesson under `lessons/` without the secret.
- **Live deployed-contract vulnerability:** never post details publicly; coordinate privately with
  @qu0b.

## Repository Settings (Owner, One-Time)

- Protect `main` via branch protection / ruleset: require PRs, forbid force-push and deletion,
  require Code Owner reviews (`.github/CODEOWNERS`), and require CI status checks (`Public
  hygiene`, `Merge hold`, `Rust fmt, clippy, test`, `Python ruff & tests`, `Rust-Python contract`,
  `Idiom catalog & dataset manifests`, `Offline corpus eval gate`).
- Keep default `GITHUB_TOKEN` permissions `read` and never use `pull_request_target` with PR code.

## Milestones & Handover

At wave boundaries (not mid-wave), hand the lead role to a fresh session starting from `SWARM.md`,
`LEAD.md`, `lessons/`, and the open tasks. Track per-wave timings (ready→claimed, claimed→merged,
first-pass review changes, lease lapses) to catch systemic bottlenecks early.
