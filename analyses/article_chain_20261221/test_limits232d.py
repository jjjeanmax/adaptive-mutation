import json
from collections import Counter
import unittest

import limits232d as s


class LimitChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = json.loads(s.DEST.read_bytes())

    def test_scoped_diagnostic(self):
        self.assertEqual(self.d['plan'],s.a.c.digest(s.HERE/'PLAN232D.md'))
        self.assertEqual(self.d['script'],s.a.c.digest(s.HERE/'limits232d.py'))
        self.assertEqual(self.d['seal'],s.previous.LOCK)
        self.assertIs(self.d['owner_available_at_decision'],False)
        self.assertIsNone(self.d['timely'])
        for k,r in self.d['cells'].items():
            self.assertLessEqual(r['correct'],r['possible'])
            if 'pair_' in k:
                self.assertEqual(r['n']-r['possible'],r['left_only']+r['right_only']+r['both_out'])
            if 'owner' in k:
                self.assertEqual(r['n']*(2 if 'pair_' in k else 1),
                                 r['one_candidate']+r['two_same']+r['two_different'])

    def test_subgroup_counts(self):
        for mode,first,pairs in [('clean',(77,152,193),(350,430,791)),
                                ('both_bursts',(57,153,188),(316,438,755))]:
            for group,expected in [('first_q4',first),('pair_q4',pairs)]:
                def totals(name):
                    return sum((Counter(self.d['cells'][f'{p}/{mode}/{group}/{name}'])
                                for p in s.a.PARTS),Counter())
                a,b = totals('every'),totals('owner81')
                self.assertEqual((a['correct'],a['possible'],b['correct']),expected)
                self.assertEqual(a['n']-a['possible'],a['locked'])
                self.assertLess(5*a['possible'],4*a['n'])

    def test_joint_impossibility(self):
        counts = s.maximum((16,1),(1,16))
        self.assertEqual((counts['both_out'],counts['single_errors'],counts['locked']),(1,2,1))
        self.assertEqual(s.maximum((3,48),(1,16))['possible'],1)
        self.assertEqual(s.maximum((3,8),(1,16))['possible'],0)
