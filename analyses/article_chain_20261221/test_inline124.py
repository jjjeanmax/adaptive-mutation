from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import score_inline124 as s
from test_verify_use124 import examples


class InlineChecks(unittest.TestCase):
    def setUp(self):
        self.row = next(examples())
        self.entry = dict(call=self.row['id'][3], first=0, control=[1,4],
                          active=[2,3,5,8], phases=[0], union=[0])

    def test_strict(self):
        item = s.verify_pairs([self.entry], [self.row])[0]
        self.assertTrue(item['direct'])
        self.assertFalse(item['in_budget'])
        self.entry['control'][1] += 1
        self.assertTrue(s.verify_pairs([self.entry], [self.row])[0]['in_budget'])

    def test_reject(self):
        for entries in ([], [self.entry]*2, [dict(self.entry, phases=[3])],
                        [dict(self.entry, active=[1,3,4,2])], [dict(self.entry, first=True)]):
            with self.assertRaises(ValueError):
                s.verify_pairs(entries, [self.row])
