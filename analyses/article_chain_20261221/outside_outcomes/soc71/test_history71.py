import json
from pathlib import Path
import unittest

import history71 as h
import check71 as independent
from compare71 import compare


class History(unittest.TestCase):
    def test_synthetic_two_clocks(self):
        # Same signature at the cutoff must not be used, even with a known outcome.
        rows = [(0,1,1,('A',)), (0,2,2,('A',)), (0,3,3,('B',)),
                (3,1,1,('A',)), (3,2,2,('A',)), (3,3,3,('B',)),
                (4,1,1,('A',)), (4,2,1,('A',)), (4,3,1+h.DAY,('B',)),
                (4,4,2+h.DAY,('A',)), (4,5,3+h.DAY,('A',))]
        labels = {(o,i): [h.TP,h.BP,h.FP,h.BP,h.TP][i-1] for o,i,t,k in rows}
        a = h.analyze(rows,labels)
        self.assertEqual(a,h.analyze(rows[::-1],labels))
        self.assertEqual(a['scores']['base']['test']['n'],4)
        counts = h.prior_counts(rows,0,window=h.DAY)
        self.assertEqual([counts[4,i] for i in range(1,6)],[(0,0),(0,0),(0,2),(0,1),(1,2)])
        self.assertEqual(independent.histories([1,1,h.DAY+1,h.DAY+2],h.DAY+1),(2,2,0))
        for t in (h.DAY+1,h.DAY+2):
            self.assertEqual(h.bucket(t),independent.group(t))
        labels[4,1] = h.BP
        self.assertEqual(a['scores']['all_match_1']['control'],
                         h.analyze(rows,labels)['scores']['all_match_1']['control'])

    def test_saved_totals(self):
        a = json.loads(Path(__file__).with_name('result.json').read_bytes())
        self.assertEqual(a['sha256'],h.SHA)
        self.assertEqual(sum(r['n'] for r in a['parts'].values()),303220)
        self.assertEqual((len(a['counts']),len(a['scores'])),(10,20))
        self.assertEqual((a['counts']['base']['pairs'],a['counts']['all_match']['pairs']),(3671,2938))
        for scores in a['scores'].values():
            self.assertEqual(set(scores),{'control','test','test_mixed','control_mixed'})
            for subset,s in scores.items():
                ref = a['scores']['base'][subset]
                self.assertEqual(s['n'],ref['n'])
                self.assertEqual(sum(s['decisions']['tp']),s['tp'])
                self.assertEqual(sum(s['decisions']['bp']),s['n']-s['tp'])
                self.assertEqual(s['correct_half']-ref['correct_half'],s['gain']-s['loss'])
                self.assertEqual(sum(cell[0] for cell in s['bins']),s['n'])
                self.assertEqual(sum(cell[1] for cell in s['bins']),s['tp'])
                self.assertAlmostEqual(sum(abs(p-t) for n,t,p in s['bins'])/s['n'],s['ece'],10)
        self.assertEqual(a['scores']['all_match_1']['test_mixed']['decisions']['bp'][1],1020)
        self.assertEqual(a['scores']['all_match_20']['test_mixed']['decisions']['tp'],[0,1,3805])
        with self.assertRaises(ValueError):
            compare(a,dict(conflicts={}))
