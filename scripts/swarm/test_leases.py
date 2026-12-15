"""Offline GitHub lease transitions and mutation checks."""

import json
import subprocess
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import leases

DATA = Path(__file__).parent / "testdata" / "leases"
NOW = datetime(2026, 1, 4, tzinfo=UTC)
PATH = "repos/example/project/issues/1"


class LeaseTests(unittest.TestCase):
    def setUp(self):
        claim = json.loads((DATA / "claim.json").read_text())
        self.issue = claim["issue"]
        self.comments = claim["comments"]
        self.reclaim = json.loads((DATA / "reclaim.json").read_text())
        self.writes = []
        self.enterContext(patch.object(leases, "api", self.api))

    def api(self, path, *args):
        if path == PATH:
            return self.issue
        if path == PATH + "/comments?per_page=100":
            return [self.comments[:2], self.comments[2:]]
        self.writes.append((path, *args))
        if path == PATH + "/labels":
            self.assertEqual(args, ("-f", "labels[]=swarm:stale"))
            self.issue["labels"].append({"name": "swarm:stale"})
        elif path == PATH + "/comments":
            self.comments.append(
                {"user": {"login": leases.BOT}, "body": args[1].removeprefix("body=")}
            )
        else:
            self.assertEqual((path, *args), (PATH + "/labels/swarm:stale", "-X", "DELETE"))
            self.issue["labels"].remove({"name": "swarm:stale"})

    def test_concurrent_release_during_add(self):
        def release(path, *args):
            result = self.api(path, *args)
            if path == PATH + "/labels":
                self.issue["labels"].remove({"name": "swarm:claimed"})
                self.comments.extend(self.reclaim[:2])
            return result

        with patch.object(leases, "api", release):
            self.assertEqual(leases.check(PATH, self.issue, NOW, True).status, "inconsistent")
        self.assertEqual(self.issue["labels"], [])
        self.assertEqual(len(self.writes), 2)

    def test_delete_failure_only_tolerated_when_label_gone(self):
        error = subprocess.CalledProcessError(1, "gh")
        with patch.object(leases, "api", side_effect=[error, self.issue]):
            leases.clear_stale(PATH)
        self.issue["labels"].append({"name": "swarm:stale"})
        with patch.object(leases, "api", side_effect=[error, self.issue]):
            with self.assertRaises(subprocess.CalledProcessError):
                leases.clear_stale(PATH)

    def test_unassigned_boundary_and_spoof(self):
        for seconds, status in [(86401, "ok"), (86400, "warn"), (1, "warn"), (0, "lapsed")]:
            lease = leases.check(PATH, self.issue, NOW - timedelta(seconds=seconds), False)
            self.assertEqual(
                lease, leases.Lease(status, "alice", "alice:first", "2026-01-01T00:00:00Z")
            )
        self.assertEqual(self.writes, [])

    def test_release_and_reclaim_override_assignee(self):
        self.issue["assignees"] = [{"login": "alice"}]
        self.comments.extend(self.reclaim[:2])
        self.assertEqual(leases.check(PATH, self.issue, NOW, True).status, "inconsistent")
        self.comments.extend(self.reclaim[2:])
        lease = leases.check(PATH, self.issue, NOW, True)
        self.assertEqual((lease.status, lease.agent), ("ok", "bob:second"))
        self.assertEqual(self.writes, [])

    def test_orphan_and_legacy(self):
        del self.comments[1]
        self.assertEqual(leases.check(PATH, self.issue, NOW, True).status, "orphan")
        self.issue["assignees"] = [{"login": "alice"}]
        self.assertEqual(leases.check(PATH, self.issue, NOW, False).status, "lapsed")
        self.assertEqual(self.writes, [])

    def test_apply_twice_and_renew(self):
        for _ in range(2):
            self.assertEqual(leases.check(PATH, self.issue, NOW, True).status, "lapsed")
        self.assertEqual(len(self.writes), 2)
        self.assertIn(
            "<!-- swarm:stale login=alice agent=alice:first since=2026-01-01T00:00:00Z -->",
            self.comments[-1]["body"],
        )
        self.comments.append(
            {"user": {"login": "alice"}, "created_at": "2026-01-04T00:00:00Z", "body": "Back"}
        )
        self.assertEqual(leases.check(PATH, self.issue, NOW, True).status, "renewed-after-stale")
        self.assertEqual(leases.check(PATH, self.issue, NOW, True).status, "ok")
        self.assertEqual(len(self.writes), 3)

    def test_only_current_handoff_counts(self):
        self.comments.append(self.reclaim[0])
        later = NOW + timedelta(days=10)
        self.assertEqual(leases.check(PATH, self.issue, later, True).status, "ok")
        self.comments.extend(self.reclaim[1:] + self.comments[:2])
        self.assertEqual(leases.check(PATH, self.issue, later, False).status, "lapsed")
        self.assertEqual(self.writes, [])

    def test_changed_during_reread(self):
        with patch.object(
            leases, "pages", side_effect=[self.comments, self.comments + self.reclaim]
        ):
            self.assertEqual(leases.check(PATH, self.issue, NOW, True).agent, "bob:second")
        self.assertEqual(self.writes, [])


if __name__ == "__main__":
    unittest.main()
