# LESSONS.md: what we tried

Read this before starting a task. Add an entry whenever an approach is dropped, and whenever
an attempt finds nothing: a zero over a known scope is evidence. Newest first. Link evidence
(branch + SHA, CI run, issue); never paste logs here.

## Template

```markdown
## YYYY-MM-DD: <short name of the approach>

- Tried: <what was attempted, by which task/issue>
- Scope: <paths, targets, or data range covered; recall or coverage>
- Yield: <what it found; 0 is a valid entry>
- Retry of: <no | earlier entry>
- Killed by: <the concrete reason it failed or stopped; "-" for a completed zero-yield scan>
- Worth retrying: <no | yes, if ...>
- Evidence: <links: issue #, branch@SHA, CI run>
```
