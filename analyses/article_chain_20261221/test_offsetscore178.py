"""Audit retained answers, phase sums and paired outcomes on stored forecasts."""
from collections import Counter
import unittest

import offsetscore178 as s


class Shift(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = s.positions()
        cls.results = s.c.read('offsetscore178')
        cls.base = s.c.read('score178')

    def test_seal_and_scope(self):
        self.assertEqual(self.results['seal'], s.PIN)
        self.assertIsNone(self.results['receipt_times'])
        self.assertIsNone(self.results['corporate_validation'])
        self.assertTrue(self.results['fixed']['controls_unchanged'])
        self.assertEqual(len(self.results['scores']), 180)

    def test_masks_and_added_decisions(self):
        for w in (1, 5):
            for j in range(10*w):
                key = f'{w}/{j}/fill'
                total = changes = 0
                for i in range(12):
                    _, _, old, _, active, _, new = s.c.recover(self.raw[f'{i}/{w}/{j}'], 7)
                    total += len(old)
                    for a, b, d in zip(old, active, new, strict=True):
                        if a != d:
                            self.assertEqual(a, 63)
                            self.assertEqual(d, b)
                            self.assertIn(d, (2,4,8,16,32))
                            changes += 1
                        elif a == 63:
                            self.assertEqual(b, a)
                r = self.results['scores'][key]['all']
                self.assertEqual(total, 6088)
                self.assertEqual(changes, r['gain']+r['introduced'])

    def test_partition_and_comparison(self):
        for key, rows in self.results['scores'].items():
            old = self.results['scores'][key.rsplit('/',1)[0]+'/repeat']
            stats = self.results['changes'][key]
            self.assertEqual(stats['n'], 12)
            self.assertLessEqual(stats['both'], stats['improved'])
            self.assertEqual(stats['harmed']==0, rows['all']['introduced']==0)
            self.assertEqual(self.results['checks'][key], s.assess(rows))
            total = Counter()
            for q in range(6):
                cell = rows[f'q{q}']
                total.update(cell)
                self.assertEqual(cell['right']+cell['excluded']+cell['unknown'],cell['total'])
                self.assertEqual(old[f'q{q}']['right']+cell['gain'], cell['right'])
                self.assertEqual(old[f'q{q}']['excluded']+cell['introduced'],cell['excluded'])
                self.assertEqual(cell['loss']+cell['rescued']+cell['new_false_quiet'],0)
            self.assertEqual(total, rows['all'])
            pairs = self.results['pairs'][key]
            self.assertEqual(pairs['all']['n'],328)
            self.assertEqual(sum(r['right'] for k,r in pairs.items() if k!='all'),pairs['all']['right'])

    def test_retrospective_fixed(self):
        for key, cells in self.results['fixed']['scores'].items():
            for q, x in cells.items():
                a = self.base['scores'][key+'/repeat'][q]
                b = self.base['scores'][key+'/active'][q]
                self.assertEqual(x['total'], a['total'])
                self.assertLessEqual(a['right'], x['right'])
                self.assertLessEqual(x['right'], b['right'])
                self.assertLessEqual(x['introduced'], b['introduced'])
                self.assertEqual(x['quiet'],a['quiet'])
                if key.endswith('/clean'):
                    self.assertEqual(x, a)


if __name__ == '__main__':
    unittest.main()
