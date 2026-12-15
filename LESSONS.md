# LESSONS.md: what we tried

Read the entries in [`lessons/`](lessons/) (newest first: `ls -r lessons/`) before starting a task.

To avoid merge conflicts across parallel PRs, **do not append entries to this file**. Instead, add
one new file per lesson:

```text
lessons/YYYY-MM-DD-<descriptive-slug>.md
```

Add an entry whenever an approach is dropped, and whenever an attempt finds nothing over a known
scope (a zero over a known scope is evidence). Link evidence (branch + SHA, CI run, issue); never
paste large logs or any secrets/local paths.

## Entry Template

```markdown
# YYYY-MM-DD: <short name of the approach>

- Tried: <what was attempted, by which task/issue>
- Scope: <paths, targets, or data range covered; recall or coverage>
- Yield: <what it found; 0 is a valid entry>
- Retry of: <no | earlier lesson filename>
- Killed by: <concrete reason it failed or stopped; "-" for a completed zero-yield scan>
- Worth retrying: <no | yes, if ...>
- Evidence: <links: issue #, branch@SHA, CI run>
```
