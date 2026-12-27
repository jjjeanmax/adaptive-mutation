import json
import unittest

import score233b as s


class PortableAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = json.loads(s.DEST.read_bytes())

    def test_pins(self):
        self.assertEqual(len(s.load()),576)
        self.assertEqual(self.d['records'],s.LOCK)
        self.assertEqual(self.d['previous'],s.old.LOCK)
        self.assertEqual(self.d['script'],s.a.c.digest(s.HERE/'score233b.py'))
        self.assertIsNone(self.d['corporate'])
        self.assertIsNone(self.d['original_delivery'])

    def test_bad_worker_and_bad_answer(self):
        row = [0,1,0,1,1,4,5,6,7,23,1]
        earlier = [(1,[[0,0,0,1,1,4,5,6,7,23]])]
        route = [(2,[[0,1,0,63,63,4,5,6,7,23]])]
        def run(x):
            return s.validate(([(2,[x])],[[1,1,1,23]]),route,earlier,23)
        self.assertEqual(run(row),[row])
        for pos,bad in enumerate([1,0,1,2,2,1,3,4,5,22,0]):
            x = row.copy()
            x[pos] = bad
            with self.assertRaises(ValueError):
                run(x)

    def test_preservation_and_coverage(self):
        for k,r in self.d['stats'].items():
            if '/portable/' not in k:
                continue
            self.assertEqual(self.d['changes'][k],dict(changed=0,lost=0,new_excluded=0))
            self.assertEqual(r['all']['n'],6088)
            self.assertEqual(r['pair']['n'],524)
            self.assertEqual(r['first']['n'],93)
            if '/1/portable/' in k:
                self.assertEqual(r['shifted']['n'],406)
            if k.endswith('main'):
                self.assertEqual(r['all']['correct'],5702 if k.startswith('clean/') else 5553)
                self.assertEqual(r['all']['excluded'],49 if k.startswith('clean/') else 55)
                self.assertEqual(r['passed'],list(range(6)) if '/65536/' in k else [])
                self.assertEqual(r['full_pass'],int('/65536/' in k))
                self.assertEqual(r['all']['own_missed']+r['all']['over_limit'],0)

    def test_independent_repeat_timing(self):
        self.assertEqual(len(self.d['repeat_flip']),24)
        for k,r in self.d['repeat_flip'].items():
            self.assertEqual(r['n'],6088)
            if k.startswith('233b/') and k.endswith('/portable'):
                self.assertTrue(r['changed']>2200 if '/4096/' in k else 0<r['changed']<60)
