import json
from pathlib import Path
import unittest

import score237 as s


class FrozenGroup(unittest.TestCase):
    def setUp(self):
        self.d = s.v.Head(1,2,2,4,5,6,8,10,4)
        self.r = s.v.Row(0,0,4,4,5,6,7,9,10,10,11,12,2,4,4,88)

    def test_second_check_occurs_earlier_for_large_blocks(self):
        self.assertEqual(s.check_read(self.r,self.d,4096,None),10)
        before = self.r._replace(probe2=8,selected=8)
        self.assertEqual(s.check_read(before,self.d,65536,None),8)
        for size,row in ((4096,before),(65536,self.r)):
            with self.assertRaises((ValueError, AssertionError, RuntimeError)):
                s.check_read(row,self.d,size,None)

    def test_no_copy_time_without_a_real_read(self):
        r = self.r._replace(begin=12,half=13,ready=14,used=15,done=16,
                            hit=3,probe1=-1,probe2=-1,selected=10)
        self.assertEqual(s.check_read(r,self.d,4096,10),10)
        for prior in (None,9,11):
            with self.assertRaises((ValueError, AssertionError, RuntimeError)):
                s.check_read(r,self.d,4096,prior)

    def test_missed_first_position_does_not_inherit_later_success(self):
        r = self.r._replace(hit=0,selected=-1)
        self.assertIsNone(s.check_read(r,self.d,4096,None))
        self.assertFalse(any(s.v.windows(r,self.r,self.r)))

    def test_same_forecasts_and_deadline_order(self):
        data = json.loads(s.DEST.read_bytes())
        self.assertEqual(data['records'], s.LOCK)
        self.assertEqual(s.a.c.digest(s.h.DEST), s.LOCK)
        self.assertEqual(data['script'], s.a.c.digest(Path(s.__file__)))
        self.assertEqual(data['rules'], s.a.c.digest(Path(s.v.__file__)))
        self.assertIsNone(data['corporate'])
        self.assertIsNone(data['original_delivery'])
        for key,g in data['stats'].items():
            mode,size,repeat,arm,cut = key.split('/')
            base = data['stats'][f'{mode}/{size}/{repeat}/joint/{cut}']
            self.assertEqual(sum(g['all'][n] for n in ('first_hit','second_hit',
                                                       'absent','batched')),6088)
            self.assertEqual(g['all']['batched'],g['following']['batched'])
            for tag in ('all','first','pair',*(f'q{i}' for i in range(6))):
                self.assertLessEqual(g[tag]['timely'],g[tag]['used_correct'])
                for limit in ('parts_limit','old_limit'):
                    self.assertLessEqual(g[tag][limit],g[tag]['timely'])
                if tag!='pair':
                    for field in ('correct','excluded'):
                        self.assertEqual(g[tag][field],base[tag][field])


if __name__=='__main__':
    unittest.main()
