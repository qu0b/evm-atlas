"""Report open swarm leases. Only --apply changes stale labels and asks holders."""

import argparse
import json
import re
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

BOT = "github-actions[bot]"
MARKER = re.compile(r"<!-- swarm:(claim|release) login=([\w-]+) agent=([\w.:-]+) -->")
CLAIMED = "swarm:claimed"
STALE = "swarm:stale"


@dataclass(frozen=True)
class Lease:
    status: str
    login: str = ""
    agent: str = ""
    since: str = ""


def classify(issue, comments, now):
    labels = {label["name"] for label in issue["labels"]}
    if CLAIMED not in labels or "swarm:ready" in labels:
        return Lease("inconsistent")

    # A release invalidates even a lingering assignment. Only legacy issues lack markers.
    start = 0
    for i in reversed(range(len(comments))):
        comment = comments[i]
        if comment["user"]["login"] != BOT:
            continue
        marker = MARKER.fullmatch(comment["body"].partition("\n")[0].rstrip("\r"))
        if not marker:
            continue
        action, login, agent = marker.groups()
        if action == "release" or not agent.lower().startswith(login.lower() + ":"):
            return Lease("inconsistent")
        start = i + 1
        break
    else:
        if not issue["assignees"]:
            return Lease("orphan")
        login = issue["assignees"][0]["login"]
        agent = "legacy"

    # The holder's command precedes the bot confirmation. Never use bot activity as renewal.
    since = ""
    handed_off = False
    for i, comment in enumerate(comments):
        if comment["user"]["login"].lower() != login.lower():
            continue
        if i < start and comment["body"].partition("\n")[0].strip() != f"/claim {agent}":
            continue
        since = comment["created_at"]
        if i >= start and re.search(r"^Handoff:", comment["body"], re.M):
            handed_off = True
    if not since:
        return Lease("orphan", login, agent)

    age = now - datetime.fromisoformat(since)
    if not handed_off and age >= timedelta(hours=72):
        status = "lapsed"
    elif STALE in labels:
        status = "renewed-after-stale"
    elif not handed_off and age >= timedelta(hours=48):
        status = "warn"
    else:
        status = "ok"
    return Lease(status, login, agent, since)


def api(path, *args):
    data = subprocess.check_output(["gh", "api", path, *args], text=True)
    return json.loads(data) if data else None


def pages(path):
    return [item for page in api(path, "--paginate", "--slurp") for item in page]


def clear_stale(path):
    try:
        api(f"{path}/labels/{STALE}", "-X", "DELETE")
    except subprocess.CalledProcessError:
        # A concurrent release can remove the label first. Verify the desired state.
        if any(label["name"] == STALE for label in api(path)["labels"]):
            raise


def check(path, issue, now, apply):
    comments = pages(f"{path}/comments?per_page=100")
    lease = classify(issue, comments, now)
    if not apply or lease.status not in ("lapsed", "renewed-after-stale"):
        return lease

    current = api(path)
    if current["state"] != "open":
        return Lease("inconsistent")
    comments = pages(f"{path}/comments?per_page=100")
    fresh = classify(current, comments, now)
    if fresh != lease:
        return fresh
    if fresh.status == "renewed-after-stale":
        clear_stale(path)
        return fresh

    if not any(label["name"] == STALE for label in current["labels"]):
        api(f"{path}/labels", "-f", f"labels[]={STALE}")
        current = api(path)
        comments = pages(f"{path}/comments?per_page=100")
        after = classify(current, comments, now)
        if current["state"] != "open" or after != lease:
            clear_stale(path)
            return after if current["state"] == "open" else Lease("inconsistent")
    marker = f"<!-- swarm:stale login={lease.login} agent={lease.agent} since={lease.since} -->"
    if not any(c["user"]["login"] == BOT and c["body"].startswith(marker) for c in comments):
        body = (
            f"{marker}\n@{lease.login} Are you still working on this task? "
            "Please post a status update to renew the lease or let the lead know if you stopped."
            "\n\nagent: github-actions:leases"
        )
        api(f"{path}/comments", "-f", f"body={body}")
    return fresh


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, metavar="OWNER/REPO")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    root = f"repos/{args.repo}/issues"
    now = datetime.now(UTC)
    for issue in pages(f"{root}?state=open&per_page=100"):
        labels = {label["name"] for label in issue["labels"]}
        if "pull_request" in issue or not labels.intersection({CLAIMED, STALE}):
            continue
        number = issue["number"]
        lease = check(f"{root}/{number}", issue, now, args.apply)
        print(f"#{number} {lease.status} {lease.login} {lease.agent} {lease.since}".rstrip())


if __name__ == "__main__":
    main()
