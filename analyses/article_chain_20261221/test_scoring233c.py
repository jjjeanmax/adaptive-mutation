import itertools
import json
import unittest

import score233c as s


class ArchivedPrimaryEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = json.loads(s.DEST.read_bytes())

    def test_lock(self):
        self.assertEqual(self.d['records'],s.LOCK)
        self.assertEqual(self.d['script'],s.a.c.digest(s.HERE/'score233c.py'))
        self.assertIsNone(self.d['corporate'])
        self.assertIsNone(self.d['timely'])
        data = s.load()
        self.assertEqual(len(data),24)
        for mode in s.cap.z.MODES:
            rows = [r for key,v in data.items() if key.endswith('/'+mode) for r in s.cap.decode(v)]
            self.assertEqual(len(rows),6088)
            self.assertEqual(sum(r[2]>0 for r in rows),2744)

    def test_one_missing_side_is_held_fixed(self):
        x = s.effect(1,0,1)
        self.assertEqual((x['eligible'],x['changed'],x['lost'],x['correct']),(0,0,0,1))
        self.assertEqual(s.pair((1,0),(2,0),1)['retained_correct'],1)
        self.assertEqual(s.pair((1,0),(2,3),1)['lost'],1)
        self.assertEqual(s.pair((1,0),(2,3),1)['new_excluded'],0)
        self.assertEqual(s.pair((1,0),(2,1),1)['new_excluded'],1)

    def test_both_sides_separately(self):
        for x,m,y,n in itertools.product((1,2,3,63),(0,1,2,3,63),(1,2,3,63),(0,1,2,3,63)):
            r = s.pair((x,m),(y,n),1)
            outcomes = [(x,y),(m or x,y),(x,n or y)]
            self.assertEqual(r['retained_correct'],int(all(a==1 and b==2 for a,b in outcomes)))
            self.assertEqual(r['new_excluded'],int(any((x&1 and not a&1) or
                                                        (y&2 and not b&2) for a,b in outcomes)))
            self.assertEqual(r['union_correct'],r['retained_correct'])

    def test_full_denominator(self):
        for name,g in self.d['stats'].items():
            self.assertEqual((g['all']['n'],g['all']['eligible']),(6088,2744))
            self.assertEqual((g['pairs']['n'],g['both']['n']),(524,200))
            self.assertEqual(g['both']['retained_correct'],0)
            self.assertEqual(g['union_passed'],[])
            for j in range(6):
                q = g[f'q{j}']
                self.assertEqual(q['excluded']+q['new_excluded']-q['repaired'],q['wrong_key_excluded'])
                self.assertEqual(q['union_correct'],q['correct']-q['lost'])
                self.assertLessEqual(q['union_excluded'],q['excluded'])
            if name.endswith('/main'):
                self.assertEqual(g['passed'],list(range(6)))
                self.assertEqual(g['both']['correct'],186 if name.startswith('clean/') else 180)
