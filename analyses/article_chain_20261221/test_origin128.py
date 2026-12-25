"""Check source grouping against the archived receiver decisions."""
from pathlib import Path
import json
import unittest

import root128


class OriginAccounting(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.meta, cls.rows = root128.s.load()
        cls.results = root128.analyze(cls.rows)

    def test_registered_counts(self):
        path = Path(__file__).with_name('root128_result.json')
        self.assertEqual(json.loads(path.read_bytes()),
                         dict(inputs=self.meta['sha256_lf'],results=self.results))
        for branch, excluded in [('registered',0),('common_error',12800)]:
            methods = self.results[branch]['methods']
            self.assertEqual(methods['trusted']['excluded'], excluded)
            self.assertEqual(methods['trusted']['singleton'],11840)
            self.assertEqual(methods['trusted']['correct'],11840 if not excluded else 0)
            self.assertEqual(methods['one_bad']['excluded'],0)
            self.assertEqual(methods['one_bad']['singleton'],0)
            self.assertEqual(methods['one_bad']['omits_normal'],0)
            self.assertEqual(self.results[branch]['sizes']['one_bad'],{'2':10880,'3':1920})

    def test_missing_list_cannot_be_substituted(self):
        row,truth = self.rows[0]
        with self.assertRaisesRegex(ValueError, 'recorded lists'):
            root128.analyze([(dict(row,docs=[]),truth)])
