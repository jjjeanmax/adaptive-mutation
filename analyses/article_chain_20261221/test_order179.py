"""Aggregate-only regression tests for causal-order sensitivity, without logs."""
import unittest
from collections import Counter

import order179 as o


class Order(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = o.s.c.read('order179')

    def test_pins_and_archive_consistency(self):
        d = self.doc
        self.assertEqual(d['pins'], o.PINS)
        self.assertEqual(tuple(d['fields']), o.FIELDS)
        self.assertEqual(tuple(d['shifts']), o.SHIFTS)
        self.assertEqual(d['counts'], o.s.c.read('reference_order146')['counts'])
        self.assertEqual(set(d['scores']), {f'{shift}/{arm}/{v}' for shift in o.SHIFTS
                                           for arm in o.ARMS for v in o.VIEWS})
        self.assertIsNone(d['receipt_times'])
        self.assertIsNone(d['corporate_validation'])
        for name, pin in o.PINS.items():
            self.assertEqual(o.digest(o.HERE/name), pin)
        o.verify_primary(d['scores'], d['pairs'], o.s.c.read('offsetscore178'))

    def test_two_distinct_partitions_and_empty_intervals(self):
        d = self.doc
        for key, cells in d['scores'].items():
            view = key.split('/')[-1]
            self.assertEqual(set(cells), set(o.STRATA))
            self.assertEqual(sum(r[0] for r in cells['all']), 6088)
            self.assertEqual(sum(r[0] for r in cells['edge']), 138)
            intervals = d['intervals'][view]
            self.assertEqual(len(cells['all']), 6)
            for q, row in enumerate(cells['all']):
                self.assertEqual(cells['first'][q][0], intervals[f'q{q}']-intervals[f'q{q}_empty'])
                for keys in (('edge','apart'), ('first','later','other')):
                    self.assertEqual(row, [sum(values) for values in
                                          zip(*(cells[k][q] for k in keys), strict=True)])
                n, right, excluded, unknown, missed, hidden, quiet, carry, introduced, gain = row
                self.assertEqual(missed, excluded+unknown)
                self.assertEqual(n, right+missed)
                self.assertLessEqual(max(carry, quiet, introduced), excluded)
        for view, skipped in (('primary',3), ('ordered',18)):
            intervals = d['intervals'][view]
            self.assertEqual(sum(intervals[f'q{q}'] for q in range(6)), 108)
            self.assertEqual(sum(intervals[f'q{q}_empty'] for q in range(6)), skipped)

    def test_pairs_keep_original_members_not_original_semantics(self):
        d = self.doc
        self.assertEqual(d['matched']['q2_before'], 24)
        self.assertEqual(d['matched']['q2_positive_margin'], 0)
        for arm in o.ARMS:
            for width, right, worker in ((1,23,24),(5,822,842)):
                later = Counter()
                for j in range(10*width):
                    key = f'{width}/{j}/{arm}/'
                    original, changed = (d['pairs'][key+v] for v in o.VIEWS)
                    for table in (original, changed):
                        self.assertEqual([table.get(f'q{i}',{}).get('n',0) for i in range(1,6)],
                                         [300,24,3,0,1])
                    self.assertEqual(original['q2']['right_worker'], 0)
                    self.assertEqual(changed['q2']['reassigned'], 24)
                    later.update(changed['q2'])
                self.assertEqual((later['right'], later['right_worker']), (right, worker))

    def test_changes_in_both_directions(self):
        d = self.doc
        for arm, expected in (('repeat', (4063,1986)), ('fill', (4114,1992))):
            totals = Counter()
            removed = added = 0
            for w in (1,5):
                switch = d['label_changes'][f'{w}/{arm}']
                self.assertEqual(switch['n'], 98*w*10)
                removed += switch['removed']
                added += switch['added']
                for j in range(10*w):
                    for view in o.VIEWS:
                        cells = d['scores'][f'{w}/{j}/{arm}/{view}']['all']
                        totals[view] += sum(row[2] for row in cells)
            self.assertEqual(tuple(totals[v] for v in o.VIEWS), expected)
            self.assertEqual(expected[0]+added-removed, expected[1])
            self.assertEqual(d['newly_excluded'][arm+'/q0_to_q1'], dict(n=840,distinct=14))
        extra = d['extra_exclusions']
        self.assertEqual(set(extra), {'primary/q0_to_q1','ordered/q0_to_q1','primary/q1_to_q4'})
        self.assertEqual(extra['primary/q0_to_q1'], extra['ordered/q0_to_q1'])
        self.assertEqual(extra['primary/q0_to_q1']['routine'], 6)
        self.assertEqual(extra['primary/q1_to_q4']['before'], 45)
        for cell in extra.values():
            self.assertEqual(cell['positive_margin'], 0)
            self.assertEqual(cell['distinct'], 1)

    def test_no_timing_claim_from_logical_counts(self):
        for view, arm, passes, safe in (
            ('primary','repeat',(5,11),(5,11)), ('primary','fill',(8,11),(3,0)),
            ('ordered','repeat',(7,50),(7,50)), ('ordered','fill',(10,50),(9,45)),
        ):
            for w, expected, no_added in zip((1,5), passes, safe, strict=True):
                count = kept = 0
                for j in range(10*w):
                    rows = self.doc['scores'][f'{w}/{j}/{arm}/{view}']['all']
                    if all(n > 0 and 5*r >= 4*n and 20*e <= n for n,r,e,*rest in rows):
                        count += 1
                        kept += all(row[8] == 0 for row in rows)
                self.assertEqual((count, kept), (expected,no_added))


if __name__ == '__main__':
    unittest.main()
