import json
from pathlib import Path
import unittest

import score236c as s


class FrozenDelivery(unittest.TestCase):
    def test_completion_must_precede_history_update(self):
        head = s.v.Head(1,2,2,4,5,6,8,10,4)
        row = s.v.Row(0,0,4,4,5,6,7,9,10,10,11,12,2,4,4,88)
        entries = [(head,[row])]
        self.assertEqual(s.check_barrier(entries,[(12,13)],'joint'), [1])
        for stamps in ([(11,13)],[(13,12)],[],[(12,True)]):
            with self.assertRaises((ValueError, AssertionError, RuntimeError)):
                s.check_barrier(entries,stamps,'joint')

    def test_both_exclusion_limits(self):
        row = dict(n=20, timely=16, excluded=1, used_excluded=1)
        self.assertTrue(s.qualified(row,'timely'))
        for key in ('excluded','used_excluded'):
            self.assertFalse(s.qualified(dict(row, **{key:2}),'timely'))
        self.assertFalse(s.qualified(dict(row,timely=15),'timely'))

    def test_frozen_sources(self):
        data = json.loads(s.DEST.read_bytes())
        self.assertEqual(data['records'], s.LOCK)
        self.assertEqual(s.a.c.digest(s.h.DEST), s.LOCK)
        self.assertEqual(data['script'], s.a.c.digest(Path(s.__file__)))
        self.assertEqual(data['rules'], s.a.c.digest(Path(s.v.__file__)))
        self.assertIsNone(data['corporate'])
        self.assertIsNone(data['original_delivery'])

    def test_answers_before_transmission(self):
        data = json.loads(s.DEST.read_bytes())
        for key,g in data['stats'].items():
            mode,size,repeat,arm,cut = key.split('/')
            base = data['stats'][f'{mode}/{size}/{repeat}/notice/{cut}']
            self.assertEqual(g['all']['n'],6088)
            self.assertEqual(g['all']['first_hit']+g['all']['second_hit']+
                             g['all']['absent'],6088)
            for tag in ('all','first','pair',*(f'q{i}' for i in range(6))):
                self.assertLessEqual(g[tag]['timely'], g[tag]['used_correct'])
                if tag=='pair':
                    continue
                for field in ('correct','excluded'):
                    if arm!='joint' or cut=='fixed':
                        self.assertEqual(g[tag][field],base[tag][field])
                    else:
                        self.assertLessEqual(g[tag][field],base[tag][field])
            if arm=='joint' and cut=='main':
                self.assertEqual(len(g['correct_runs']),4)
                self.assertEqual(g['q2']['correct']+21,base['q2']['correct'])


if __name__=='__main__':
    unittest.main()
