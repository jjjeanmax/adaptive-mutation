"""Synthetic tests of the finite archive bounds and causal feature construction."""
from collections import Counter
from itertools import product
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import recipient106 as m


class RecipientTests(unittest.TestCase):
    def test_strict_prefix_and_whitelist(self):
        grant = dict(width=16, mirror=True, task="hidden", bits=[5], mode="secret")
        own = [(1, 16), (4, 4)]
        self.assertEqual(m.feature(grant, own, [(2, 0)], 5), (16, True, 16, 4, 0))
        for local, neighbour in ((own, [(5, 4)]), (own, []), ([(1, 0), (5, 4)], [(2, 4)]),
                                 (own[:1], [(2, 4)])):
            with self.assertRaises(ValueError):
                m.feature(grant, local, neighbour, 5)

    def test_binding_and_payload(self):
        grant = dict(session="s", task="t", version=1, operation="o", resource="file",
                     width=16, slot="id", primary="one", second="two")
        payload = bytes(range(64))
        compact = bytes(v for v in payload if v % 16 < 4)
        outputs = [["one", payload.hex()], ["two", compact.hex()]]
        row = dict(grant, part=1, products=outputs)
        self.assertEqual(m.secondary(row, grant), 4)
        self.assertEqual(m.secondary(dict(row, products=outputs[:1]), grant), 0)
        for field in ("session", "task", "version", "operation", "resource", "slot", "part"):
            with self.assertRaises(ValueError):
                m.secondary(dict(row, **{field: 3}), grant)
        with self.assertRaises(ValueError):
            m.secondary(dict(row, products=outputs*2), grant)

    def test_no_block_lookup(self):
        feature = (4, False, 4, 4, 4)
        rows = {"a": [(feature, 0)] * 20, "b": [(feature, 3)] * 20}
        bound = m.bounds(rows, m.VIEWS["paired"])
        self.assertEqual(bound["upper_hits"], 20)
        self.assertEqual(bound["upper_hits_at_exclusion_cap"], 0)
        self.assertEqual(bound["min_ideal_extra_answers"], 19)

    def test_exact_threshold(self):
        cells = {"mixed": Counter({("a", 0): 20, ("a", 3): 1}),
                 "pure": Counter({("a", 3): 19})}
        self.assertEqual(m.enumerate_choices(cells), (39, 0))
        self.assertEqual(m.enumerate_choices({"mixed": Counter({("a", 0): 108, ("a", 3): 108})}),
                         (0, 103))

    def test_brute_force_repair(self):
        # Exhaustive repair masks, independent of the closed-form deficit formula.
        sample = [(0, 0), (0, 3), (0, 3), (1, 0), (1, 5), (1, 5), (2, 5), (2, 5), (2, 5)]
        cells = {key: Counter(("b", q) for k, q in sample if k == key) for key in range(3)}
        minimum = len(sample)
        for rule in product((0, 3, 5, None), repeat=3):
            for mask in product((0, 1), repeat=len(sample)):
                if sum(mask) >= minimum:
                    continue
                predictions = [(q, q if fix else rule[k]) for (k, q), fix in zip(sample, mask)]
                if any(p is not None and p != q for q, p in predictions):
                    continue
                if all(5 * predictions.count((r, r)) >= 4 * sum(q == r for q, _ in predictions)
                       for r in m.ROLES):
                    minimum = sum(mask)
        self.assertEqual(m.enumerate_choices(cells)[1], minimum)

    def test_task_mapping(self):
        jobs = [dict(session="s", tasks=["t", "u"])]
        self.assertEqual(m.roster(jobs)["s", "t", 2], ("s", "u", 2))
        with self.assertRaises(ValueError):
            m.roster(jobs + jobs)
        with self.assertRaises(ValueError):
            m.score_rows(jobs, {}, {}, [dict(jobs[0], bits=[0, 3, 5, 0])])


if __name__ == "__main__":
    unittest.main()
