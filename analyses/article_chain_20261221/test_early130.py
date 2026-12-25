"""Regression checks for the paired decision and known missing information."""
import gzip
import json
from pathlib import Path
import unittest

import score130 as remote
import score130b as local
import sources130
import verify130b


HERE = Path(__file__).resolve().parent


class TestPair(unittest.TestCase):
    def test_strict_budget(self):
        for limit in (100,remote.LIMIT):
            self.assertEqual(remote.rank((0,),0,limit-1,limit),'ok')
            self.assertEqual(remote.rank((0,),0,limit,limit),'late')
            self.assertEqual(remote.rank((0,3),0,limit,limit),'uncertain')
            self.assertEqual(remote.rank((3,5),0,limit,limit),'wrong')

    def test_denominator(self):
        from collections import Counter
        self.assertTrue(remote.passed(Counter(ok=16,wrong=1,late=3)))
        self.assertFalse(remote.passed(Counter(ok=16,wrong=1,late=4)))
        self.assertFalse(remote.passed(Counter(ok=18,wrong=2)))
        self.assertFalse(remote.passed(Counter()))

    def test_no_reuse_of_pair(self):
        data = {(1,1,2,1):([{'rule':'ok'},{'rule':'late'}],[{'rule':'ok'}]),
                (1,1,2,2):([],[{'rule':'late'}])}
        self.assertEqual(local.pairs(data)['by_rule']['rule/all'],{'both':1})

    def test_registration_faults(self):
        with gzip.open(HERE/'receiver130b'/'seen.jsonl.gz') as f:
            obs = json.loads(next(f))[0]
        self.assertEqual(len([s for s,_ in local.replays(obs) if s=='common']),2)
        for name,codes in local.replays(obs):
            if name in ('missing_plan','missing_executor','missing_field','one','version'):
                self.assertEqual(tuple(codes),tuple(range(6)))

    def test_shared_order_ambiguity(self):
        with gzip.open(HERE/'receiver130b'/'seen.jsonl.gz') as f:
            observations = json.loads(next(f))
        for obs in observations:
            for name,estimates in sources130.prefix(obs):
                if name in ('clean','both_orders'):
                    self.assertIn(0,estimates['two_roots'])
                    self.assertGreater(len(estimates['two_roots']),1)

    def test_wire_and_actual_counts(self):
        for suffix,verifier in (('',remote.verify130),('b',verify130b)):
            data = verifier.audit(HERE/('receiver130'+suffix))
            saved = json.loads((HERE/('result130'+suffix+'.json')).read_bytes())
            self.assertEqual(data,saved['audit'])
