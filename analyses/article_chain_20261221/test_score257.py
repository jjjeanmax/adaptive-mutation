"""Cross-check published counts and decision masks without private request logs."""
import hashlib
import json
from pathlib import Path
import unittest

import capture257d as grid
import score257d as grade

HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE / name).read_bytes())


class ScoringTests(unittest.TestCase):
    def test_strict_and_exploratory_matching_are_distinct(self):
        def event(q, edge=False):
            return (0, 0, 'staff' if not q else 'agent', q, None, edge,
                    3, 5, ('site','item','GET'), 0)

        row = (63, 1, 1, 1, 1, 1, 1, 2, 1)
        blocks = [([event(0),event(0),event(3,True)], [row]*3), ([event(3)], [row])]
        self.assertEqual(grade.pairs(blocks), [((0,0),(1,0))])
        self.assertEqual([x for b in blocks for x in grade.prior.matching(*b)], [])
        self.assertEqual(grade.pairs([blocks[0], ([event(3)], [row[:-1]+(2,)])]), [])

    def test_presealed_outputs(self):
        for suffix, name in (('', 'forecasts257'), ('b', 'records257b'),
                             ('c','forecasts257c'), ('d','forecasts257d')):
            s = read('score257'+suffix+'.json')
            self.assertEqual(s['seal'], hashlib.sha256((HERE/(name+'.json')).read_bytes()).hexdigest())
            self.assertEqual(s['script'], hashlib.sha256((HERE/('score257'+suffix+'.py')).read_bytes()).hexdigest())
            self.assertIsNone(s['corporate'])
            self.assertIsNone(s['archive_delivery' if suffix == 'b' else 'delivery'])

    def test_run_criteria(self):
        for suffix, field in (('c','per_run_n_h_e'),('d','runs_n_h_e')):
            for variant, summary in read('score257'+suffix+'.json')['results'].items():
                with self.subTest(variant=variant):
                    counts = summary[field]
                    full = [v for v in counts if min(n for n,_,_ in v)>0]
                    self.assertEqual(len(full),4)
                    self.assertEqual(sum(all(h >= (4*n+4)//5 and e <= n//20
                                             for n,h,e in v) for v in full),summary['passed'])
                    cells = summary['cells']
                    for j,key in enumerate(('n','correct','excluded')):
                        self.assertEqual(sum(cells[f'q{i}'][key] for i in range(6)),cells['all'][key])
                        for i in range(6):
                            self.assertEqual(sum(row[i][j] for row in counts),cells[f'q{i}'][key])

    def test_change_only_full_masks(self):
        for suffix, module in (('c',grid.p), ('d',grid)):
            info = read('forecasts257'+suffix+'.json')
            for packed in info['records'].values():
                for previous,current,agreement,*_ in module.unpack(packed):
                    self.assertIn(agreement,(current,previous))
                    if previous != current:
                        self.assertEqual(previous,63)
                        self.assertEqual(current.bit_count(),1)

    def test_clock_stress_preserves_denominators(self):
        s = read('score257d.json')['results']
        self.assertEqual(len(s), 2*8*3)
        for key,row in s.items():
            c = row['cells']
            self.assertEqual((c['all']['n'],c['read_q3']['n'],c['pairs']['n'],c['pairs_q3']['n']),
                             (6088,22,524,3))
            self.assertEqual((row['strict_post_opening_n'], row['cross']['n']), (0,3))
            if key.endswith('/receipt'):
                self.assertEqual((c['all']['loss'],c['all']['new_errors']), (0,0))


if __name__ == '__main__':
    unittest.main()
