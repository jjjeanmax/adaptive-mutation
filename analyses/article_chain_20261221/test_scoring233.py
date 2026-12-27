import json
import unittest

import score233 as s


class WorkerAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = json.loads(s.DEST.read_bytes())

    def test_artifacts(self):
        self.assertEqual(self.d['records'],s.LOCK)
        self.assertEqual(self.d['script'],s.a.c.digest(s.HERE/'score233.py'))
        self.assertEqual(len(s.load()),576)
        self.assertIsNone(self.d['corporate'])
        self.assertIsNone(self.d['original_delivery'])

    def test_strict_deadlines(self):
        def row(choice,use,end):
            return [0,0,0,1,1,5,choice,use,end,23]
        a = row(10,11,12)
        self.assertTrue(s.timely(a,a))
        self.assertFalse(s.timely(a,row(8,10,12)))
        self.assertFalse(s.timely(row(10,10,11),a))
        self.assertFalse(s.timely(row(10,11,s.GAP),a))
        self.assertTrue(s.passed(20,16,1))
        self.assertFalse(s.passed(20,15,1))
        self.assertFalse(s.passed(20,16,2))
        self.assertFalse(s.passed(0,0,0))

    def test_bad_evidence_is_detected(self):
        expected = [[(0,True,True,[(1,1),(2,2)])]]
        e = [0,1,0,63,63,4,5,6,7,23]
        bins = [[1,63,63,23]]
        def audited(row):
            return s.validate(([(2,[row])],bins),expected,'checked',1,23)
        self.assertEqual(audited(e),[e])
        for pos,bad in enumerate([1,0,1,2,2,1,3,4,5,22]):
            x = e.copy()
            x[pos] = bad
            with self.assertRaises(ValueError):
                audited(x)

    def test_no_dropped_or_coerced_replies(self):
        self.assertEqual(self.d['links']['all'],
            dict(change=406,delayed=9,n=6088,server=5937,verified=5928))
        for k,r in self.d['stats'].items():
            self.assertEqual(r['pair']['n'],524)
            self.assertEqual(r['first']['n'],93)
            self.assertEqual(r['unbound']['ambiguous'],151)
            self.assertEqual(r['all']['n'],6088)
            self.assertEqual(sum(r[f'q{i}']['n'] for i in range(6)),6088)
            self.assertEqual(len(self.d['runs'][k]),12)
            if '/checked/' in k:
                self.assertEqual(r['delayed']['ambiguous'],9)
            if '/1/checked/' in k:
                self.assertEqual(r['shifted']['ambiguous'],406)

    def test_correlated_error(self):
        for k,d in self.d['changes'].items():
            if k.endswith('checked/main'):
                self.assertEqual(d['all']['new_excluded'],0)
                self.assertEqual(d['all']['lost'],389 if k.startswith('clean/') else 385)
            if k.endswith('claim/main'):
                self.assertEqual(d['all']['new_excluded'],320 if k.startswith('clean/') else 313)

    def test_each_gate_checked_per_size(self):
        for k,r in self.d['stats'].items():
            if not k.endswith('checked/main'):
                continue
            ok = [] if '/4096/' in k else [0,2,5] if '/1/checked/' in k else list(range(6))
            self.assertEqual(r['passed'],ok)
            self.assertEqual(r['full_pass'],int(len(ok)==6))
