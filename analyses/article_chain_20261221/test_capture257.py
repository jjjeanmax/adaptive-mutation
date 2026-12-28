"""Causality, exact tie and input controls for task replay."""
import unittest
from unittest.mock import patch
import capture257 as c


def row(t, label, before, after, status=200):
    return t, (label, before, (1,'/items'),'GET'), (after,status)


class Archive(unittest.TestCase):
    def test_group_scope(self):
        rows = [row(1,'x','a','a'),row(3,'y','a','b'),row(3,'z','b','b'),
                row(5,'v','b','b')]
        stream = list(c.linked(rows,0,'clean'))
        self.assertEqual(stream[0][0],{((),)})
        self.assertEqual(stream[2][0],set())
        self.assertEqual(len(next(iter(stream[3][0]))[0]),3)
        alt = [rows[0],row(3,'different','a','b',404),*rows[2:]]
        changed = list(c.linked(alt,0,'clean'))
        self.assertEqual(stream[:3],changed[:3])
        self.assertNotEqual(stream[-1],changed[-1])

    def test_loss(self):
        rows = [row(1,'x','a','a'),row(2,'z','a','a')]
        with patch.object(c.a.ARCH.m,'losses',return_value=[True,False]):
            stream = list(c.linked(rows,0,'both_bursts'))
        self.assertEqual(stream[0][-1],0)
        self.assertEqual(stream[1][0],{(((0,0,0),),)})

    def test_cold_and_stale(self):
        rows = [row(1,'x','a','a'),row(500_000_000,'y','a','a')]
        result = list(c.linked(rows,0,'clean'))
        self.assertEqual(result[0],result[1])

    def test_status_enters_only_after_issue(self):
        event = row(10,'t','a','a')
        alternative = row(10,'t','a','a',401)
        self.assertEqual(list(c.linked([event],0,'clean')),
                         list(c.linked([alternative],0,'clean')))

    def test_reliability_coverage(self):
        from collections import Counter, defaultdict
        from fit257 import ARMS,reliability
        hist = defaultdict(Counter)
        left = (1000000,0,0,0,0,0)
        right = left[::-1]
        reliability(hist,[(left,right)]*len(ARMS),0)
        reliability(hist,[(left,)]*len(ARMS),5)
        self.assertEqual(hist['coverage'],dict(evaluated=1,labelled=2))
        self.assertEqual(hist['sequential']['brier_sum_e9'],2_000_000_000)
