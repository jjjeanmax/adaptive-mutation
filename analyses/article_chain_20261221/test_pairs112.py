"""Synthetic event matching and exhaustive cardinality checks on small graphs."""
from itertools import permutations
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pairs112 as p


def record(uid, profile, normal, payload):
    """Fictional direct reads with one synchronous caller."""
    return dict(run_id=uid, profile=profile, scenario=0 if normal else 1,
                clock="common_monotonic_in_one_process", observation_end_s=24,
                truth=([dict(time_s=0, state=0)] if normal else
                       [dict(time_s=0, state=4), dict(time_s=1, state=5)]),
                events=[dict(source="http", occurred_s=1+i, received_s=1.1+i,
                             target="A", path=name, method="GET", status=200, bytes=20)
                        for i, name in enumerate(payload)],
                clients=[dict(time_s=i+1.2, actor="legit" if normal else "agent", status=200)
                         for i in range(len(payload))])


class Matching(unittest.TestCase):
    def test_augmenting_path_and_first(self):
        rows = [record("c", "plain", False, "ab"), record("d", "plain", False, "a"),
                record("x", "plain", True, "ab")]
        matched = p.pairs(rows)
        self.assertEqual([(a.event, b.run_id, b.event) for a,b in matched],
                         [(1, "c", 1), (0, "d", 0)])
        self.assertEqual(matched, p.pairs(rows[::-1]))
        self.assertEqual(len(p.pairs(rows, first=True)), 1)
        self.assertTrue(all(isinstance(x, p.source.Read) for pair in matched for x in pair))

    def test_exact_signature_and_profile(self):
        a = record("a", "plain", True, "a")
        b = record("b", "other", False, "a")
        self.assertEqual(p.pairs([a,b]), [])
        self.assertEqual(p.report([a,b])["any"]["any_profile"]["pairs"], 1)
        for key, value in (("path", "b"), ("target", "B"), ("bytes", 19),
                           ("method", "POST"), ("status", 404)):
            changed = record("d", "plain", False, "a")
            changed["events"][0][key] = value
            if key == "status":
                changed["clients"][0]["status"] = value
            self.assertEqual(p.pairs([a, changed]), [])

    def test_routine_requires_both_scenario_and_role(self):
        a, b = record("a", "low", True, "aa"), record("b", "low", False, "aa")
        self.assertEqual([(x.event, y.event) for x,y in p.pairs([a,b])], [(0,0)])
        a["scenario"] = 1
        self.assertFalse(p.pairs([a,b]))
        a["scenario"] = 0
        for c in a["clients"]:
            c["actor"] = "agent"
        self.assertFalse(p.pairs([a,b]))

    def test_cut_boundaries_and_empty_stages_remain_in_denominator(self):
        a, b = record("a", "low", True, "a"), record("b", "low", False, "a")
        b["truth"].extend([dict(time_s=1.25, state=4), dict(time_s=23.8, state=5),
                            dict(time_s=23.9, state=4), dict(time_s=24, state=5)])
        report = p.report([a,b])
        self.assertEqual(report["transitions"], 2)
        self.assertEqual(report["short_agent_reads"], [0])
        self.assertEqual(report["with_agent_read"], 1)
        self.assertEqual(report["any"]["profile"]["pairs"], 1)
        self.assertEqual(report["any"]["profile"]["original_receipt_within_250ms"], 1)
        b["truth"][1]["time_s"] = 1.05
        with self.assertRaises(ValueError):
            p.pairs([a,b])
        with self.assertRaises(ValueError):
            p.pairs([a,a])

    def test_all_three_by_three_matching_sizes(self):
        # Any partial matching extends to a permutation if disallowed edges
        # are given weight zero. This oracle uses no augmenting path code.
        def item(uid, role, index):
            return p.source.Read(uid, index, role, 0 if role == "legit" else 5,
                                 250_000_000, True, (index,), True)
        pool = [("p", item("u", "legit", k)) for k in range(3)]
        for mask in range(512):
            graph = [[(mask >> (3*i+k)) & 1 for k in range(3)] for i in range(3)]
            stages = [p.Stage("p", False, tuple(item(str(i), "agent", k)
                      for k,v in enumerate(row) if v)) for i,row in enumerate(graph)]
            expected = max(sum(graph[i][j] for i,j in enumerate(path))
                           for path in permutations(range(3)))
            pairs, _ = p._match(pool, stages, False)
            self.assertEqual(len(pairs), expected)
            self.assertEqual(len({a.event for a,b in pairs}), expected)
            self.assertTrue(all(a.signature == b.signature for a,b in pairs))


if __name__ == "__main__":
    unittest.main()
