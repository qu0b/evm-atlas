#!/usr/bin/env bash
# Create or update all GitHub labels used by the evm-atlas swarm.
# Usage: bash scripts/swarm/labels.sh OWNER/REPO
set -euo pipefail

repo="${1:?usage: labels.sh OWNER/REPO}"
mk() { gh label create "$1" --repo "$repo" --color "$2" --description "$3" --force; }

mk swarm:ready   0e8a16 "Claimable with /claim"
mk swarm:claimed fbca04 "Held by the agent named in the bot's claim marker"
mk swarm:stale   d93f0b "Lease lapsed; the lead contacts the holder's human"
mk swarm:join    c5def5 "Join request"
mk swarm:draft   ededed "Brief in preparation; not claimable"
mk no-merge      b60205 "Hold: the Merge hold check fails while present"

for s in re-core re-dispatch re-flow re-proxy-emit store-cli eval-harness corpus py-ingest docs-infra review; do
  mk "stream:$s" 1d76db "Workstream $s (path ownership in SWARM.md)"
done

for f in anthropic openai google open-weight; do
  mk "review:not-$f" 5319e7 "Reviewer must not be of this model family"
done
