"""Receipt integrity, coupled controls and the per-phase acceptance rule."""
from collections import Counter, defaultdict
from unittest import TestCase

import score181t as t


class Receipt(TestCase):
    def setUp(self):
        self.meta = [100, 200, 1400, 1500]
        self.row = [300, 400, 500, 600, 700, 800, 900, 1000, 1100, 1200, 2, 1]

    def read(self, answer=2, active=True):
        return t.decode((self.meta, [self.row]), active, (answer,))

    def test_exact(self):
        self.assertEqual(self.read(), [self.row])

    def test_changed_projection(self):
        with self.assertRaises(ValueError):
            self.read(4)

    def test_clock_order(self):
        for pos in range(10):
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                self.row[pos] = 199
                self.read()
            self.row[pos] = 300 + 100*pos

    def test_no_future_submission(self):
        self.meta[0] = 201
        with self.assertRaises(ValueError):
            self.read()

    def test_no_control_receipt(self):
        self.meta[0] = None
        with self.assertRaises(ValueError):
            self.read(active=False)
        self.row[1:5] = [None]*4
        self.row[-2:] = [0, 0]
        self.assertEqual(self.read(active=False), [self.row])

    def test_close_overrun(self):
        times, gaps = defaultdict(list), defaultdict(Counter)
        t.durations("case", [(self.meta, []), ([100, 200, 1400, 1501], [])],
                    times, gaps, 1500)
        self.assertEqual(gaps["case/python"]["overrun"], 0)
        self.assertEqual(gaps["case/native"]["overrun"], 1)


class Decision(TestCase):
    def setUp(self):
        self.s = defaultdict(Counter)
        self.j = defaultdict(Counter)
        for route in t.ROUTES:
            base = "case/" + route
            gain = int(route.startswith("native"))
            self.j[base+"/all"].update(n=328, primary=200+gain)
            for q, n in enumerate((4337, 760, 405, 352, 157, 77)):
                self.s[base+"/q"+str(q)].update(n=n, primary=(4*n+4)//5-1+gain,
                                                issue_excluded=n//20)

    def accepted(self):
        return t.gate(self.s, self.j, "case")["accepted"]

    def test_just_inside(self):
        self.assertTrue(self.accepted())

    def test_no_pooled_success(self):
        self.s["case/native5/q5"]["issue_excluded"] += 1
        self.assertFalse(self.accepted())

    def test_requires_both_deadlines(self):
        self.s["case/native0/q0"]["primary"] -= 1
        self.assertFalse(self.accepted())

    def test_requires_pair_gain(self):
        self.j["case/native5/all"]["primary"] -= 1
        self.assertFalse(self.accepted())

    def test_missing_pair(self):
        self.j["case/python0/all"]["n"] -= 1
        with self.assertRaises(ValueError):
            self.accepted()

    def test_early_harm(self):
        for name in ("timely_exclusions", "timely_false_quiet"):
            with self.subTest(name=name):
                self.s["case/native5/all"][name] += 1
                self.assertFalse(self.accepted())
                self.s["case/native5/all"][name] -= 1
