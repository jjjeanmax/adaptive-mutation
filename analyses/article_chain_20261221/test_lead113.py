"""Fictional passive timing examples. No external archives are needed."""
from decimal import Decimal
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lead113 as a
from lead113 import MS, SCALE, HORIZON


def triple():
    data = dict(source="http", method="GET", status=200, bytes=1212)
    return [
        dict(data,target="peer",path="/records/x",occurred_s=0.28,received_s=0.281),
        dict(source="flow",bytes=1212,occurred_s=0.29,received_s=0.291),
        dict(data,target="A",path="/relay/x",occurred_s=0.3,received_s=0.301),
    ]


class Lead(unittest.TestCase):
    def test_exact_grid_and_deadline_excluded(self):
        for step in a.STEPS[1:]:
            self.assertFalse(a.possible(300*MS,(300+step)*MS,step,0))
            self.assertTrue(a.possible(300*MS,(300+step)*MS+1,step,0))
            self.assertTrue(a.possible(300*MS-1,300*MS+1,step,0))
        self.assertFalse(a.possible(300*MS,301*MS,0,1))
        self.assertTrue(a.possible(300*MS,301*MS+1,0,1))
        self.assertFalse(a.possible(None,301*MS,0,0))
        self.assertFalse(a.possible(HORIZON-1,HORIZON+1,1,0))
        self.assertFalse(a.possible(MS,100*MS,1,0))

    def test_aggregate_requires_both_observations_in_same_pair(self):
        on = 301*MS, 304*MS
        missed = None, 301*MS
        late = 310*MS, 309*MS
        tab = a.stats_for([(on,missed),(missed,on),(late,late),(on,on)])
        self.assertEqual(tab["present"], [3,3,2])
        self.assertEqual(tab["before"]["0"]["0"], [2,2,1])
        self.assertEqual(tab["before"]["1"]["1"], [2,2,1])
        self.assertEqual(tab["before"]["5"]["0"], [0,0,0])
        self.assertEqual(tab["lead"][0]["min_ns"], "-1000000")
        self.assertEqual(tab["lead"][0]["n"], 3)

    def test_fractional_median_and_nearest_ranks(self):
        d = a.describe([-SCALE, SCALE//2, 2*SCALE, 8*SCALE])
        self.assertEqual(Decimal(d["median_ns"]), Decimal("1.25"))
        self.assertEqual(d["p05_ns"], "-1")
        self.assertEqual(d["p95_ns"], "8")
        self.assertEqual(a.describe([]), dict(n=0))

    def test_retrospective_chain_never_fills_missing_direct(self):
        events = triple()
        proxy = a.available(events, a.delivered(events, events[:2]))
        self.assertIsNone(proxy["direct"])
        self.assertEqual(proxy["either_get"], 281*MS)
        self.assertEqual(proxy["chain"], 281*MS)
        only_flow = a.available(events, a.delivered(events, events[1:2]))
        self.assertIsNone(only_flow["either_get"])
        self.assertEqual(only_flow["chain"], 291*MS)
        moved = [dict(events[0], received_s=0.302), events[2]]
        mixed = a.available(events, a.delivered(events, moved))
        self.assertEqual(mixed["either_get"], mixed["direct"])

    def test_ambiguous_or_early_observations_raise(self):
        events = triple()
        for bad in ([events[0]]*2, [dict(events[0],received_s=0.27)],
                    [dict(events[1],bytes=0)]):
            with self.assertRaises(ValueError):
                a.delivered(events,bad)
        with self.assertRaises(ValueError):
            a.delivered(events+[events[0]],events)

    def test_check_archive_specific_link(self):
        class Item:
            event = 2
        events = triple()
        expected = {2:280*MS}
        self.assertEqual(a.linked(dict(events=events),Item(),expected),tuple(events))
        events[-1]["path"] = "/relay/y"
        with self.assertRaises(ValueError):
            a.linked(dict(events=events),Item(),expected)

    def test_finer_nested_grids_and_processing_never_add_time(self):
        samples = [(i*MS+1,(i+8)*MS) for i in range(200, 307)]
        for t, end in samples:
            for cost in a.COSTS:
                for step in a.STEPS:
                    self.assertLessEqual(a.possible(t,end,step,cost), a.possible(t,end,0,0))
                for fast,slow in ((1,5),(5,10),(10,20),(10,50)):
                    self.assertLessEqual(a.possible(t,end,slow,cost),
                                         a.possible(t,end,fast,cost))


if __name__ == "__main__":
    unittest.main()
