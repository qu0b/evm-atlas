# 2026-12-26: Squashing stacked pull requests makes them conflict

- Tried: Merging all 25 open pull requests from #329 to #353 into `main` at 7aa1638, one after another in a local clone, the lower one of a stack first. Once with merge commits, once squashed, and once squashed with only the top pull request of each stack.
- Scope: Text conflicts, found with `git merge-tree`. Whether the results compile was not checked.
- Yield: 0 conflicts with merge commits, 13 of 25 squashed, 2 of 10 (#348, #353) if only the tops are squashed. A squash forgets which commits it came from, so Git compares two versions of the same change. Stacks share commits with each other too, which is why the tops alone are not enough.
- Retry of: no
- Killed by: Earlier notes said "merges without conflicts" and meant merge commits, while most commits on `main` are squashed. `merge_readiness.py` put 40 pull requests into conflict groups, because it takes a shared file for a conflict.
- Worth retrying: no; prevention: merge this set with merge commits. Run `scripts/dev/merge_readiness.py --simulate .` before merging a stack, and name the merge method in every claim about conflicts. Change the base of a stacked pull request to `main` first: 12 of the 25 would otherwise be merged into the branch of another one.
- Evidence: `scripts/dev/merge_readiness.py` on branch `work/store-cli-merge-plan`.
