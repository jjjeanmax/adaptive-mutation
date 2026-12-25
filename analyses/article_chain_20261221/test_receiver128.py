"""Tests of frozen trial totals, without needing any original organisation logs."""
from collections import Counter
import json
from pathlib import Path
import unittest

import score128 as s


class FrozenTrial(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((Path(__file__).parent/'receiver128_result.json').read_bytes())

    def test_exact_reproduction(self):
        self.assertEqual(self.doc,s.calculate())

    def test_eligibility(self):
        self.assertTrue(s.check_cell(Counter(timely=16,excluded=1,late=3)))
        self.assertFalse(s.check_cell(Counter(timely=15,excluded=1,late=4)))
        self.assertFalse(s.check_cell(Counter(timely=18,excluded=2)))
        self.assertFalse(s.check_cell(Counter()))
        for v,active,k in [([1],True,'timely'),([1],False,'late'),([1,3],True,'uncertain'),
                           ([2,3],True,'excluded'),([0],False,'excluded')]:
            self.assertEqual(s.classify(v,1,active),k)

    def test_controls(self):
        for label in ('actual','delay5'):
            case = self.doc[label]
            for method,rows in case['cells'].items():
                totals = sum(map(Counter,rows.values()),Counter())
                self.assertEqual(totals,case['totals'][method])
                self.assertEqual(totals.total(),12800)
                self.assertEqual(len(rows),24)
                transitions = sum(map(Counter,case['transitions'][method].values()),Counter())
                self.assertEqual(transitions.total(),4480)
                self.assertEqual(transitions['timely'],case['methods'][method]['timely_after_change'])
            for k,raw in case['vs_control'].items():
                pair = Counter(raw)
                self.assertEqual(pair.total(),12800)
                self.assertEqual(pair['gain']+pair['both'],case['totals']['full'].get('timely',0))
                self.assertEqual(pair['loss']+pair['both'],case['totals'][k].get('timely',0))
            for k in ('empty','ambiguous','foreign','lost'):
                self.assertEqual(case['totals'][k],{'uncertain':12800})
            self.assertEqual(case['totals']['common'],{'excluded':12800})
        self.assertLessEqual(self.doc['matched']['all']['total'],6400)
        self.assertEqual(self.doc['limits']['usage_only']['maximum'],6400)
