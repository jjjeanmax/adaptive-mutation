"""Paired threshold sensitivity with no fitting and a fixed clock."""
from collections import Counter
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import threshold96 as a


def empty():
    return [[1,6,6,6,6]+[-1]*18 for _ in range(477)]


def score(log,ts=(0,),qs=(5,)):
    checks = {model:Counter() for model in a.NATIVE}
    cells = a.plans()
    a.count(log,ts,qs,'slower_agent',cells,checks)
    return {k:a.summarize(v) for k,v in cells.items()}, checks


class Thresholds(unittest.TestCase):
    def test_native_rounding_keeps_saved_code(self):
        for t in (830000,780000):
            p = [0,t,0,1000000-t,0,0]
            for code in (1,6):
                self.assertEqual(a.decision(p,code,t,t,False),code)
            with self.assertRaises(ValueError):
                a.decision(p,3,t,t,False)

    def test_shared_thresholds_move_the_decisions_in_opposite_directions(self):
        log = empty()
        log[0] = [1,6,5,6,6]+[200000,0,0,0,0,800000]*2+[-1]*6
        out,checks = score(log)
        for k,r in out.items():
            c = r['q5_slower']
            hit = int(k[1]==780000)
            self.assertEqual((c['n'],c['use_n']),(120,119))
            self.assertEqual((c['hit'],c['use_hit']),(hit,hit))
            self.assertEqual((c['unknown'],c['singleton']),(120-hit,hit))
            self.assertEqual((c['no_vector'],c['use_no_vector']),(119,118))
            self.assertEqual(c['rounded_equal'],0)
            self.assertEqual(checks[k[0]]['checked'],477)

    def test_rounded_peak_at_other_threshold(self):
        log = empty()
        log[0] = [1,6,0,6,6]+[780000,220000,0,0,0,0]+[830000,170000,0,0,0,0]+[-1]*6
        out,checks = score(log)
        for m,t in [('recurrence',780000),('duration',830000)]:
            self.assertEqual(checks[m]['other_rounded_equal'],1)
            for accept in (False,True):
                c = out[m,t,accept]['q5_slower']
                self.assertEqual(c['rounded_equal'],1)
                self.assertEqual(c['use_rounded_equal'],1)
                self.assertEqual(c['q0'],int(accept))
                self.assertEqual(c['false_q0'],int(accept))
                self.assertEqual(c['use_wrong'],int(accept))

    def test_change_at_receipt_preserves_original_clock(self):
        log = empty()
        log[0] = [1,0,0,6,6]+[900000,100000,0,0,0,0]*2+[-1]*6
        out,_ = score(log,[0,200000001],[5,0])
        for r in out.values():
            c = r['total']
            self.assertEqual((c['wrong'],c['hit'],c['false_q0']),(1,0,1))
            self.assertEqual((c['use_wrong'],c['use_hit'],c['use_false_q0']),(0,1,0))
            self.assertEqual(r['q5_slower']['use_n'],0)
            self.assertFalse(r['q5_slower']['pass_both'])

    def test_delayed_response_is_not_a_hit(self):
        log = empty()
        log[3][0] = 300000000
        log[4] = [1,5,5,6,6]+[100000,0,0,0,0,900000]*2+[-1]*6
        for r in score(log)[0].values():
            c = r['total']
            self.assertEqual((c['hit'],c['late'],c['use_hit'],c['use_late']),(0,1,0,1))

    def test_native_decision_checked_even_off_grid(self):
        log = empty()
        log[3] = [1,6,6,6,6]+[900000,100000,0,0,0,0]+[-1]*12
        with self.assertRaisesRegex(ValueError,'native response'):
            score(log)

    def test_pass_requires_both_clocks_in_the_same_cell(self):
        data = a.tables()
        for q in (4,5):
            data['slower_agent'][q].update(n=20,hit=16,wrong=1,unknown=3,singleton=17,
                                          use_n=20,use_hit=16,use_wrong=1,use_unknown=3,use_singleton=17)
        data['slower_agent'][4].update(hit=-1,late=1)
        data['slower_agent'][5].update(use_wrong=1,use_singleton=1,use_unknown=-1)
        stats = a.summarize(data)['total']
        self.assertEqual([stats[k] for k in a.audit.GATES],[1,1,0])


if __name__ == '__main__':
    unittest.main()
