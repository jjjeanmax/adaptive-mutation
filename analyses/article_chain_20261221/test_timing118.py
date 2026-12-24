from collections import Counter
import json
import unittest
import limits118
import timing118 as t


class Coverage(unittest.TestCase):
    def test_recompute(self):
        src=t.HERE/'calls118.jsonl'
        for module, name in ((t,'timing'),(limits118,'limits')):
            self.assertEqual(module.calculate(src),json.loads((t.HERE/(name+'118_result.json')).read_bytes()))

    def test_strict_finish(self):
        op=dict(call='a',begin=0,finish=t.DUE+1,role=3)
        self.assertEqual(t.score(op,['a',[3],t.DUE+5],t.DUE),'hit')
        self.assertEqual(t.score(op,['a',[3],t.DUE+5],t.DUE+1),'late')
        self.assertEqual(t.score(op,['a',[3],t.DUE],t.DUE),'late')
        self.assertEqual(t.score(op,['b',[3],t.DUE+5],t.DUE),'stale')

    def test_distributions(self):
        self.assertEqual(t.times(list(range(20)))['p95'],18)
        self.assertEqual(t.times([2,4,1,3])['central'],[2,3])

    def test_no_double_count(self):
        b=limits118.bounds({0:Counter({0:20,3:20}),1:Counter({0:20,5:20})})
        self.assertEqual(b['total_cap_5pct'],4)
        self.assertEqual(b['required'],64)
        self.assertEqual(b['forced_best'],40)

    def test_unbalanced_not_applicable(self):
        with self.assertRaises(ValueError):
            limits118.bounds({0:Counter({0:1,3:3})})
