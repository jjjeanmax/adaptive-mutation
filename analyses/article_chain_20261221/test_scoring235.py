"""Audit timing and decision semantics independently of an external clock."""
import json
from pathlib import Path
import unittest

import score235 as s


class DeliveryCheck(unittest.TestCase):
    def setUp(self):
        self.d = s.Head(1, 2, 3, 4, 5, 6, 8, 10, 4)
        self.r = s.Row(0, 0, 4, 4, 5, 6, 7, 9, 10, 10, 11, 12, 2, 4, 4, 88)

    def verify(self, r):
        s.check_row(r, self.d, 'one', 0, (4,4), 88)

    def test_strict_min_of_three_clocks(self):
        r = self.r
        self.assertEqual(s.windows(r, r, r), (True, True, True))
        early = r._replace(used=r.selected)
        self.assertEqual(s.windows(r, r, early), (True, True, False))
        self.assertEqual(s.windows(r, early, r), (True, False, False))
        for row in (early, r._replace(done=s.LIMIT), r._replace(hit=0, selected=-1)):
            self.assertEqual(s.windows(row, r, r), (False,)*3)

    def test_receipt_requires_same_masks_at_use(self):
        r = self.r
        self.verify(r)
        self.verify(r._replace(hit=0, selected=-1, main=63, fixed=63))
        self.verify(r._replace(used=s.LIMIT, done=s.LIMIT, main=63, fixed=63))
        for row in (r._replace(hit=0, selected=-1), r._replace(main=1),
                    r._replace(hit=1, probe2=-1, selected=7),
                    r._replace(ready=6), r._replace(source=1),
                    r._replace(used=s.LIMIT, done=s.LIMIT)):
            with self.assertRaises((ValueError, AssertionError, RuntimeError)):
                self.verify(row)

    def test_checked_before_recorded_release(self):
        # A write critical section ends before the sender records its return.
        self.verify(self.r._replace(probe1=9, selected=9, probe2=-1, hit=1))

    def test_score_is_grounded_in_raw_timestamps(self):
        data = json.loads(s.DEST.read_bytes())
        self.assertEqual(data['records'], s.LOCK)
        self.assertEqual(s.a.c.digest(s.h.DEST), s.LOCK)
        self.assertEqual(data['script'], s.a.c.digest(Path(s.__file__)))
        self.assertIsNone(data['corporate'])
        self.assertIsNone(data['original_delivery'])
        self.assertEqual(len(data['stats']), 48)
        for k,g in data['stats'].items():
            a = g['all']
            self.assertEqual(a['n'],6088)
            self.assertEqual(a['n'], a['first_hit']+a['second_hit']+a['absent'])
            self.assertEqual(a['correct'], a['timely'] + a['lost_before_stamp'] + a['lost_after_stamp'])
            self.assertLessEqual(a['timely'], a['plain'])
            self.assertLessEqual(a['plain'], a['own'])
            self.assertEqual(sum(g[f'q{q}']['timely'] for q in range(6)), a['timely'])
            self.assertEqual(len(data['runs'][k]), 12)
            self.assertEqual((g['pair']['n'],g['first']['n']), (524,93))
        first = data['stats']['clean/4096/0/one/main']['all']
        self.assertEqual([first[k] for k in ('correct','used_correct','own','plain','timely')],
                         [5702,4480,3404,1377,895])
