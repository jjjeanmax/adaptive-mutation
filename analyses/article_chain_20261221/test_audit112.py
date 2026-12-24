"""Synthetic edge cases for clock and transition attribution."""
from decimal import Decimal
import unittest
from audit112 import borders, classify
from score112 import changes, s


class Audit(unittest.TestCase):
    def test_float_edges(self):
        self.assertEqual(borders([{'received_s': 0.3}]),1)
        self.assertEqual(borders([{'received_s': 0.25}]),0)
        self.assertEqual(borders([{'received_s': 0.3+1e-8}]),0)
        with self.assertRaises(ValueError):
            borders([{'received_s': 0.3},{'received_s': 0.1}])

    def test_boundary_and_after(self):
        refs = ([Decimal('0'),Decimal('100000000'),Decimal('300000000')],[5,0,4])
        activity = [dict(received_s=.2,occurred_s=.175)]
        self.assertEqual(classify(200000000,refs,activity),('after_q5','first_100',False))
        self.assertEqual(classify(300000000,refs,activity),('after_q5','first_250',True))
        self.assertEqual(classify(500000000,([0],[0]),activity),('start','later',True))
        with self.assertRaises(ValueError):
            classify(100000000,refs,activity)

    def test_separate_delays(self):
        t = 250000000
        ref = ([1,t+1000],[5,0])
        base = (t,t+50000001,0,1,0)
        faster = (t,t+1,5,0,5)
        rows = [('',False,ref,dict(confirm=[base],pulse=[faster]),[])]
        c = changes(rows,'pulse')
        self.assertEqual(c['early_q5'],1)
        self.assertEqual(c['early_wrong_to_hit'],1)
        self.assertEqual(c['early_routine'],0)
        self.assertEqual(s.STOP,24000000000)
