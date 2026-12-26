"""Independent finite checks of the adverse envelope and published schedules."""
from itertools import product
import unittest

import score197b as s
from prepare135 import read, digest, HERE


class IsolatedResults(unittest.TestCase):
    def test_independent_minimum_and_maximum(self):
        for a,b,q in product(range(1,64),range(1,64),range(6)):
            truth = 1<<q
            v = s.adverse(a,b,truth)
            self.assertEqual(v['correct'],min(int(u==truth) for u in (a,b,a|b)))
            self.assertEqual(v['excluded'],max(int(not u&truth) for u in (a,b,a|b)))

    def test_first_change_is_local(self):
        arms = dict(s.variants(bytes([1,4,8]),bytes([1,2,16])))
        self.assertEqual(arms['first'], bytes([1,2,8]))
        self.assertEqual(arms['missing'], bytes([1,6,24]))

    def test_partition_and_bounds(self):
        x = read('score197b')
        old = read('score197')
        self.assertEqual(digest(HERE/'sealed197b.json'),s.SEAL)
        self.assertEqual(read('sealed197b')['pins'],s.p.pins())
        self.assertIsNone(x['decision_deadline'])
        self.assertIsNone(x['real_incidents'])
        for m in ('single','bursts'):
            v = x['scores'][m+'/truthful']
            local = x['local'][m]
            self.assertEqual((local['requests'],local['gaps'],local['n']),(6088,5108,5120))
            for q in range(6):
                k = f'q{q}'
                self.assertEqual(v[k],old['scores'][m+'/absent/trust'][k])
                worst = x['scores'][m+'/worst'][k]
                self.assertEqual(worst['correct']+worst['can_lose'],v[k]['correct'])
                self.assertEqual(worst['excluded']-worst['can_exclude'],v[k]['excluded'])
                for arm in ('first','inverted','missing','truthful'):
                    cell = x['scores'][m+'/'+arm][k]
                    self.assertLessEqual(worst['correct'],cell['correct'])
                    self.assertGreaterEqual(worst['excluded'],cell['excluded'])
                    self.assertEqual(sum(cell[t] for t in ('correct','uncertain','wrong')),cell['n'])

    def test_direct_answer_equality_with_old_replay_is_not_assumed(self):
        # Recompute aggregate deltas against the separate no-object comparison.
        x = read('score197b')
        for mode, cells in x['delta_from_186'].items():
            base = read('replay186')['scores'][mode+'/no_object']
            for q,delta in cells.items():
                target = x['scores'][mode+'/truthful'][q]
                self.assertEqual(target['correct']-base[q]['right'],delta['correct'])
                self.assertEqual(target['excluded']-base[q]['excluded'],delta['excluded'])


if __name__ == '__main__':
    unittest.main()
