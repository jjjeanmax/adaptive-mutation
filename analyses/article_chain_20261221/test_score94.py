"""Paired delivery, independent label timing, censoring and calibration."""
from collections import Counter
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from score94 import (START, DUE, STEP, RULES, schedule, verdict, groups, evaluate, finish, calibrate)


def log():
    return [[1, 0, 6, -1, -1, -1] for _ in range(477)]


def replay(rows, ts, qs):
    bins = {name:[Counter(n=0, right=0, ppm=0, squared=0) for _ in range(10)]
            for name in ('top', 'change')}
    cells = groups()
    pairs = Counter()
    evaluate(rows, ts, qs, False, cells, bins, {m:[] for m in RULES}, pairs)
    return cells, finish(cells), pairs, bins


class Accounting(unittest.TestCase):
    def test_deadline_and_receipt(self):
        stop = START + DUE
        self.assertEqual(verdict(1,stop,START,stop,1), 'late')
        self.assertEqual(verdict(1,stop,START,stop+1,1), 'hit')
        self.assertEqual(verdict(1,stop+1,START,stop+2,1), 'late')
        self.assertEqual(verdict(1,None,START,stop,6), 'unknown')

    def test_queue_delays_answer(self):
        rows = log()
        rows[1][0] = DUE
        self.assertEqual(schedule(rows)[3], START+STEP+DUE+2)

    def test_correction_in_time(self):
        rows = log()
        rows[0][1] = 4
        rows[3][2:] = [0,0,990000,5000]
        _, c, p, bins = replay(rows,[0],[0])
        self.assertEqual(p['wrong/hit/hit'],1)
        self.assertEqual(c['survival']['fixed'],1)
        self.assertAlmostEqual(calibrate(bins['top'])['brier'],.0001)
        self.assertAlmostEqual(calibrate(bins['change'])['ece'],.005)
        self.assertEqual(c['survival']['terminal'],1)
        self.assertEqual(c['instant']['use_n'],119)

    def test_return_is_not_a_hit(self):
        rows = log()
        rows[3][2:] = [0,0,950000,1000]
        cells, _, _, bins = replay(rows, [0, START+2, START+3], [0, 4, 0])
        self.assertEqual(cells['survival'][0]['lost_to_late'],1)
        self.assertAlmostEqual(calibrate(bins['change'])['brier'],.999**2)

    def test_changed_at_use(self):
        rows = log()
        rows[3][2:] = [2,2,900000,4000]
        cells, _, _, _ = replay(rows,[0, START+3*STEP+1],[0,2])
        self.assertEqual(cells['survival'][0]['hit_to_wrong'],1)
        self.assertEqual(cells['survival'][2]['use_hit'],1)

    def test_invalid_missing_output(self):
        rows = log()
        rows[3][2] = 1
        with self.assertRaises(ValueError):
            schedule(rows)

    def test_inclusive_threshold(self):
        cells = groups()
        for m in RULES:
            cells[m][0].update(n=20,hit=16,wrong=1,unknown=3,stable_wrong=1)
        self.assertEqual(finish(cells)['instant']['passed'],1)


if __name__ == '__main__':
    unittest.main()
