import json
import unittest
from pathlib import Path

import score230c as s


class AuditTests(unittest.TestCase):
    def test_paired_control(self):
        stamp = [0,1,2,3,4,5,6]
        earlier = [0,1,2,3,3,4,6]
        self.assertEqual(s.deadlines(stamp,stamp,stamp),(True,True))
        self.assertEqual(s.deadlines(stamp,stamp,earlier),(False,True))
        self.assertEqual(s.deadlines(stamp,earlier,stamp),(False,False))
        self.assertEqual(s.deadlines(stamp[:-1]+[250000000],stamp,stamp),(False,False))

    def test_seal(self):
        data = json.loads((s.HERE/'score230c.json').read_bytes())
        self.assertEqual(data['script'],s.a.c.digest(Path(s.__file__)))
        self.assertEqual((data['records'],data['previous']),(s.LOCK,s.old.LOCK))
        self.assertIsNone(data['corporate'])
        self.assertIsNone(data['original_delivery'])
        doc = s.load()
        self.assertEqual(doc['binary'],data['binary'])
        self.assertEqual(len(doc['records']),384)

    def test_successes_and_losses(self):
        data = json.loads((s.HERE/'score230c.json').read_bytes())
        self.assertEqual(sum(r['passes_speed'] for r in data['comparisons'].values()),6)
        for k,r in data['comparisons'].items():
            self.assertTrue(r['faster'])
            stats = data['stats'][k]
            self.assertEqual(stats['all']['n'],6088)
            self.assertEqual(stats['passed']==list(s.Q),'/65536/' in k)
            self.assertLess(stats['full_pass'],4)
            legacy = data['stats'][k.replace('earlier','legacy')]
            for q in s.Q:
                phase = stats[f'q{q}']
                self.assertEqual(phase['correct'],phase['common']+phase['late'])
                self.assertLessEqual(phase['common'],legacy[f'q{q}']['common'])
