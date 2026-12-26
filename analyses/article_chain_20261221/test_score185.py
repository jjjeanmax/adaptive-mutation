"""Cross-check result identities, clock order, attribution and paired acceptance."""
from collections import Counter, defaultdict
from copy import deepcopy
from hashlib import sha256
from random import Random
import unittest

import score185 as s
from test_early181 import item


class Arm(unittest.TestCase):
    def setUp(self):
        self.items = ((0,item(1,0,0),None),)
        self.seq = list(range(5))
        Random(7).shuffle(self.seq)
        self.arms = [None]*5
        for g,k in enumerate(self.seq,5):
            active = k in s.LIVE
            meta = [300,600,500,0,100,2400,2600,400]
            row = [900,1000,1200,1300,1400,1500,1600,1700,1800,1900,2,1]
            if not active:
                meta[0] = meta[2] = meta[7] = None
                row[1:5] = [None]*4
                row[-2:] = [0,0]
            self.arms[k] = [[meta,[row]],200 if active else None,[2] if active else [],
                            None,[[g,g,1,1]]]

    def verify(self):
        issued = {k:sha256() for k in s.LIVE}
        return s.verify_group(Random(7),self.seq,self.arms,self.items,4,5,1,issued)

    def test_exact(self):
        self.assertEqual(self.verify(),(9,10))

    def test_sums_in_every_arm(self):
        for k in range(5):
            for j in range(4):
                with self.subTest(k=k,j=j),self.assertRaises(ValueError):
                    self.arms[k][4][0][j] += 1
                    self.verify()
                self.arms[k][4][0][j] -= 1

    def test_adjacent_identity(self):
        self.arms[2][4] = deepcopy(self.arms[3][4])
        with self.assertRaises(ValueError):
            self.verify()

    def test_no_substitution(self):
        self.arms[2][2][0] = 4
        with self.assertRaises(ValueError):
            self.verify()

    def test_only_quiet_may_widen(self):
        for k in (3,):
            self.arms[k][2][0] = self.arms[k][0][1][0][10] = 63
        with self.assertRaises(ValueError):
            self.verify()
        for k in (1,2):
            self.arms[k][2][0] = self.arms[k][0][1][0][10] = 1
        self.verify()

    def test_preissue_decode(self):
        self.arms[1][0][0][1] = 400
        with self.assertRaises(ValueError):
            self.verify()

    def test_admission_after_start(self):
        self.arms[1][0][0][4] = 300
        with self.assertRaises(ValueError):
            self.verify()

    def test_arrival_after_sample(self):
        self.arms[1][0][0][7] = 1400
        with self.assertRaises(ValueError):
            self.verify()

    def test_order(self):
        self.seq.reverse()
        with self.assertRaises(ValueError):
            self.verify()

    def test_clock_tie(self):
        row = self.arms[2][0][1][0]
        row[2] = row[1]
        self.verify()
        hits,tally = s.readings(row,1,1700,1700,2)
        self.assertFalse(hits[1])
        self.assertEqual(tally['correct'],1)

    def test_timely_exclusion(self):
        row = self.arms[2][0][1][0]
        hits,tally = s.readings(row,0,1700,1700,2)
        self.assertFalse(hits[1])
        self.assertEqual(tally['timely_exclusions'],1)


class Comparison(unittest.TestCase):
    def test_change_attribution(self):
        cell = Counter()
        s.change(cell,(63,False,False),(1,True,True))
        s.change(cell,(1,True,False),(1,True,True))
        s.change(cell,(1,True,True),(1,True,False))
        s.change(cell,(1,True,True),(2,False,False))
        self.assertEqual([cell[k] for k in ('gain','loss','gain_same','gain_changed',
                                             'loss_same','loss_changed')],[2,2,1,1,1,1])

    def test_gate_requires_improvement_and_no_new_overrun(self):
        cells,pairs,extra = (defaultdict(Counter) for _ in range(3))
        for mode in s.c.MODES:
            for size in s.a.SIZES:
                for k in s.LIVE:
                    name = f'{mode}/{size}/{s.NAMES[k]}/'
                    cells[name+'all']['n'] = 6088
                    pairs[name+'all'].update(n=328,primary=200+k)
                    for q,n in enumerate((4337,760,405,352,157,77)):
                        cells[name+f'q{q}'].update(n=n,primary=n-5+k,issue_excluded=0)
        prefix = 'single/256/cell-bound'
        self.assertTrue(s.gates(cells,pairs,extra)[prefix]['passed'])
        extra[prefix]['gain'] = 1
        self.assertFalse(s.gates(cells,pairs,extra)[prefix]['passed'])
        extra[prefix]['gain'] = 0
        cells['single/256/bound/all']['timely_exclusions'] += 1
        self.assertFalse(s.gates(cells,pairs,extra)[prefix]['passed'])
