"""Boundary checks and a second pass over measured clocks, with no private input."""
from collections import Counter
import unittest

import score157 as first
import score157b as second
from score157 import p, read, HERE, digest


class PairedTiming(unittest.TestCase):
    def test_strict_on_open_use_and_both_clocks(self):
        ctrl = [1,3,7,10,12,15,20]
        for applied,good,active in [(6,True,False),(7,True,False),(8,True,True),
                                    (11,True,True),(12,False,False)]:
            row = [1,3,7,10,13,15,20,4,5,applied,2]
            first.validate(row,method=2)
            result = first.flags(row,ctrl)
            self.assertEqual((result['strict'],result['active']),(good,active))
        row = [1,3,7,9,10,15,20,8,9,10,2]
        self.assertFalse(first.flags(row,ctrl)['strict'])
        with self.assertRaises(ValueError):
            first.validate([1,3,7,9,10,15,20,4,5,8,2],method=1)

    def test_uncertainty_compares_two_durations(self):
        row = [1,3,7,10,15,16,20,7,8,9,2]
        ctrl = [1,3,7,10,13,15,20]
        self.assertTrue(first.eligible(row,ctrl,0))
        self.assertFalse(first.eligible(row,ctrl,1))
        ctrl[4] = 14
        self.assertTrue(first.eligible(row,ctrl,1))
        row[4] = 11
        self.assertFalse(first.eligible(row,ctrl,1))

    def test_on_entry_needs_strict_order_and_both_deadlines(self):
        ctrl = [1,2,3,4,None,None,9,10,11,12,0]
        traced = [1,2,3,4,5,None,11,12,14,16,0]
        for applied,good in [(5,False),(9,True),(10,False),(11,False)]:
            test = [1,2,3,4,5,applied,11,12,14,16,4]
            flags = second.flags(ctrl,traced,test)
            self.assertEqual(flags['strict'],good)
            self.assertEqual(flags['before_use'],5<applied<11)
            self.assertEqual(flags['traced'],5<applied<11)

    def test_reconstruct_controlled_timings(self):
        for suffix,trial in (('',first),('b',second)):
            name = 'times157'+suffix
            self.assertEqual(digest(HERE/(name+'.json')),trial.TIME)
            raw = read(name)
            score = read('score157'+suffix)
            self.assertIsNone(score['corporate_validation'])
            self.assertEqual(len(raw['batches']),60)
            totals = Counter()
            fits = Counter()
            for key,blob in raw['batches'].items():
                setup,rows = p.unpack(blob)
                condition = key.rsplit('/',1)[0]
                self.assertEqual(sum(r[0] for r in setup),len(rows))
                totals[condition]+=len(rows)
                for order,ctrl,ref,test in rows:
                    self.assertEqual(sorted(order),[0,1,2])
                    if not suffix:
                        self.assertEqual(ref[10],test[10])
                        ok = test[9] < min(ctrl[4],test[4],250000000)
                    else:
                        ok = test[4]<test[5]<min(test[6],test[7],ctrl[7],250000000)
                    fits[condition]+=int(ok)
            self.assertEqual(sum(totals.values()),30440)
            for cond,n in totals.items():
                self.assertEqual(n,6088)
                tag = cond if suffix else cond+'/dispatch'
                self.assertEqual(fits[cond],score['performance'][tag]['strict'])
                self.assertEqual(score['pairs'][tag+'/all']['n'],328)

    def test_timing_alone_is_not_success(self):
        rows = read('score157b')
        for prefix in ('primary','ordered'):
            ref = rows['groups']['256/empty/'+prefix+'/all/all']
            self.assertEqual((ref['strict'],ref['maximal']),(0,6088))
            self.assertFalse(rows['comparisons']['256/clean/'+prefix]['all_met'])
            self.assertFalse(rows['comparisons']['256/clean/'+prefix]['improved'])
        self.assertEqual(rows['comparisons']['256/clean/primary']['change']['q5'],-2)
