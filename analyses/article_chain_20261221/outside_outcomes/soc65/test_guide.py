from collections import Counter
import csv
from io import StringIO
import itertools
from random import Random
import unittest

from guide import TP, BP, FP, absorb, bounds, count_local, fractional, summary, validate


def read(rows):
    f = StringIO()
    w = csv.writer(f)
    w.writerow('OrgId IncidentId AlertId Timestamp IncidentGrade Usage Category DetectorId AlertTitle MitreTechniques EntityType EvidenceRole'.split())
    for org, incident, alert, grade, date, detail in rows:
        ts = '2024-01-01T00:00:0%d.000Z' % date if date else ''
        w.writerow([org, incident, alert, ts, grade, 'Public', 'a', 1, 2, '', detail, 'entity'])
    f.seek(0)
    return absorb(f)


class TestAnalysis(unittest.TestCase):
    def test_duplicates_and_first_ties(self):
        rows = [(1, 3, 5, TP, 1, 'a'),(1, 3, 6, TP, 1, 'b'),(1, 3, 7, TP, 2, 'c'),
                (2, 3, 5, BP, 1, 'a')]
        for records in [rows, rows[::-1], rows*2]:
            cases, _ = read(records)
            self.assertEqual(len(cases), 2)
            self.assertEqual(len(cases[1, 3].first_alerts), 2)
            self.assertEqual(len(cases[1, 3].tokens), 2)
            self.assertEqual(count_local(cases,1)[1,(('a',),)],Counter([TP]))
            self.assertEqual(bounds(count_local(cases, 1))['mixed_tp_bp'], 0)

    def test_incomplete(self):
        cases, _ = read([(1, 3, 5, TP, 2, 'a'), (1, 3, 6, BP, 3, 'a'),
                         (2, 3, 5, TP, 0, 'a'), (2, 3, 5, TP, 1, 'a')])
        self.assertIsNone(cases[1,3].grade)
        self.assertEqual(cases[2,3].when, -1)

    def test_no_self_influence_and_fallback(self):
        # Org A sees only BP outside for x and the outside base 1/2 for y.
        # Org B sees TP for x and only TP elsewhere for z.
        cells = {(1,'x'):Counter({TP:3}), (1,'y'):Counter({TP:1}),
                 (2,'x'):Counter({BP:1,FP:4}), (2,'z'):Counter({TP:1})}
        ans = validate(cells)
        model = ans['profile']
        self.assertEqual(model['fallback_n'], 2)
        self.assertEqual(model['hard'],dict(true_positive=2,false_negative=3,
                                             false_positive=1,true_negative=0))
        self.assertEqual(model['brier'], round(4.25/6,12))
        self.assertEqual(ans['baseline']['brier'], round(2/6,12))
        self.assertEqual(model['macro_brier'],(3.25/4+.5)/2)
        self.assertEqual(model['selective']['tp_as_both'],1)
        self.assertEqual(model['bins'][9]['n'],2)
        self.assertEqual(model['bins'][0]['n'],3)
        self.assertEqual(model['bins'][5]['n'],1)

    def test_counts_with_fixed_thresholds(self):
        r,_ = summary([(1,1,1,19,20,False), (2,2,1,1,20,False), (3,1,3,1,10,False)])
        self.assertEqual(r['selective'],dict(tp_as_tp=1,bp_as_tp=1,tp_as_bp=2,
                                              bp_as_bp=1,tp_as_both=1,bp_as_both=3))
        self.assertEqual(r['bins'][1]['n'],4)
        self.assertAlmostEqual(r['ece10'],(.9 + 1.85 + .6)/9)
        with self.assertRaises(ValueError):
            validate({(1,'x'): Counter({TP:5})})

    def test_relaxed_bound(self):
        c = {(0,0):Counter({TP:2,BP:3}), (0,1):Counter({BP:17}), (0,2):Counter({TP:4,FP:6})}
        self.assertEqual(fractional(c, TP, BP)['relaxed'], [14,3])
        self.assertEqual(bounds(c)['max_binary'],24)
        self.assertEqual(bounds(c)['disjoint_opposite_pairs'],2)
        self.assertEqual(bounds(c)['max_three'],26)
        rnd = Random(2607)
        for _ in range(20):
            counts = {i:Counter({BP:rnd.randrange(11),TP:rnd.randrange(9)}) for i in range(7)}
            cap = sum(v[BP] for v in counts.values())//20
            brute = max(sum(counts[i][TP] for i,x in enumerate(bits) if x)
                        for bits in itertools.product((0,1), repeat=7)
                        if sum(counts[i][BP] for i,x in enumerate(bits) if x)<=cap)
            self.assertGreaterEqual(fractional(counts,TP,BP)['upper'],brute)


if __name__ == '__main__':
    unittest.main()
