import unittest

from audit52 import audit, load


class PublicDeploymentTest(unittest.TestCase):
    def test_selected(self):
        rows = audit(load())
        self.assertEqual([(r["latest"], r["exact"]) for r in rows if r["latest"]],
                         [(1493, 1493), (1634, 1693), (1741, 1787), (1798, 1798)])
        self.assertEqual([r["same_revision_runs"] for r in rows], [1, 1, 3, 3, 3, 1])
        self.assertEqual([r["seconds_after_job"] for r in rows], [0, 1, 1, 0, 1, 1])
        self.assertEqual([r["status"] for r in rows],
                         ["success"] + ["failure"] * 4 + ["success"])
        self.assertEqual(sum(r["pause"] and r["published"] == "success" for r in rows), 5)

    def test_same_revision_other_run(self):
        data = load()
        for row in data["statuses"]:
            if row[0] == 7587112325:
                row[3] = 127592991191
        with self.assertRaises(ValueError):
            audit(data)

    def test_order_and_expired(self):
        data = load()
        for records in data.values():
            if isinstance(records, list):
                records.reverse()
        self.assertEqual(audit(data), audit(load()))

    def test_lost_final(self):
        data = load()
        data["statuses"].pop()
        with self.assertRaises(ValueError):
            audit(data)

    def test_late_marker(self):
        data = load()
        data["policy"]["created"] = data["runs"][1][-1]
        self.assertFalse(audit(data)[1]["pause"])

    def test_wrong_version(self):
        data = load()
        data["deployments"][0][1] = data["deployments"][1][1]
        with self.assertRaises(ValueError):
            audit(data)

    def test_conflicting_outcome(self):
        data = load()
        data["jobs"][-1][-1] = "failure"
        with self.assertRaises(ValueError):
            audit(data)
