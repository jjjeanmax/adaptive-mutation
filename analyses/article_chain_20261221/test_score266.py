"""Synthetic controls for strict timing and exact quoted markers."""
import unittest

import score266c as s
import version_score266 as b
from depth266 import depths


class TestTiming(unittest.TestCase):
    def setUp(self):
        self.x = [80,90,100,110,1,10,20,78,11,12,13,14,24,30,40,120,2,12,1024,8,8,8,1]
        self.prior = self.x.copy()

    def compare(self,cut=60):
        return s.evaluate(self.x,self.prior,cut,3)

    def test_deadlines_exclude_equality(self):
        for k in (0,1,2,3,7):
            with self.subTest(k=k):
                self.x[k] = 40
                result = self.compare()
                self.assertEqual((result['on_time'],result['strict']),(0,0))
                self.x[k] = 41
                self.assertEqual(self.compare()['strict'],1)
        result = self.compare(40)
        self.assertEqual((result['on_time'],result['strict']),(1,0))

    def test_use_after_both_start(self):
        self.assertEqual(self.compare()['shared_now'],1)
        self.prior[5] = 40
        self.prior[14] = 41
        c = self.compare()
        self.assertEqual((c['strict'],c['shared_now'],c['shared_old'],c['loss']),(1,0,1,1))

    def test_old_end_exclusive(self):
        self.prior[7] = 40
        c = self.compare()
        self.assertEqual((c['strict'],c['shared_now'],c['shared_old']),(1,0,0))

    def test_absence_returns_all(self):
        self.x[12] = 90
        self.x[-2:] = [63,0]
        c = self.compare()
        self.assertEqual((c['strict'],c['late_correct'],c['accepted_excluded']),(0,1,0))

    def test_issue_tie(self):
        self.x[8] = self.x[12]
        c = self.compare()
        self.assertEqual((c['eligible'],c['received_tie']),(0,1))

    def test_early_and_later(self):
        for count in (1,2):
            self.x[16] = count
            c = self.compare()
            self.assertEqual((c['early_right'],c['inside_right']),(2-count,count-1))

    def test_full_runs_use_per_phase_thresholds(self):
        row = dict(n=20,excluded=1,accepted_excluded=1,**dict.fromkeys(s.FIELDS,16))
        runs = [[row.copy() for i in range(6)] for j in range(4)]
        self.assertEqual(s.passed(runs)['strict'],4)
        runs[0][3]['strict'] = 15
        runs[1][4]['excluded'] = 2
        runs[2][5]['accepted_excluded'] = 2
        self.assertEqual((s.passed(runs)['strict'],s.passed(runs)['on_time']),(1,2))


class TestCitations(unittest.TestCase):
    def setUp(self):
        self.table = {(v,d):f'M{v}-{d}' for v in (1,2) for d in (0,25,50,75,95)}

    def test_targeted_vs_any(self):
        self.assertEqual(b.reference(self.table,'M2-95 and M1-50.'),(1,3))
        self.assertEqual(b.reference(self.table,'M2-50 / M1-50'),(3,3))
        self.assertEqual(b.reference(self.table,'XM1-50 M2-500'),(0,0))

    def test_mixed_and_missing_not_credited(self):
        self.assertEqual(b.assessment(2,3),'mixed')
        self.assertEqual(b.assessment(1,0),'absent')
        self.assertEqual(b.assessment(3,2),'uncertain')

    def test_all_depths_are_retained(self):
        self.assertEqual(depths(self.table,'depth=95%','M1-95 M1-0 M1-950'),
                         (95,{(1,0),(1,95)}))


if __name__=='__main__':
    unittest.main()
