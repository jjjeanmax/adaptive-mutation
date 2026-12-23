from collections import Counter
import hashlib
import json
from pathlib import Path
import unittest

from check import check


class ArchivedRun(unittest.TestCase):
    def setUp(self):
        raw = Path(__file__).with_name('records.jsonl').read_bytes().replace(b'\r\n', b'\n')
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         'ba2515ace6474a97446e64a851c3d7c397457c20af7a7592fe763aa85a1df450')
        self.rows = [json.loads(r) for r in raw.splitlines()]

    def test_recount_separate_outcomes(self):
        summary = check(self.rows)
        self.assertEqual(len(self.rows),144)
        for state, group in summary.items():
            self.assertEqual((group['n'], group['original'], group['by_deadline']), (36,36,36))
            self.assertEqual(group['receipt'],36 if state in ('active','silent') else 0)
            self.assertEqual(group['worker'],36 if state=='active' else 0)
        pairs = Counter((r['state'],r['phase']) for r in self.rows)
        self.assertEqual(len(pairs),24)
        self.assertEqual(set(pairs.values()),{6})
        self.assertTrue(all(r['retained']==(r['finished']>r['final']) for r in self.rows))

    def test_time_or_denominator_corruption(self):
        with self.assertRaises(ValueError):
            check(self.rows[1:])
        for r in self.rows:
            if r['state']=='active':
                r['finished'] = r['final']
                break
        with self.assertRaises(ValueError):
            check(self.rows)
