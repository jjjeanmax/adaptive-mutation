import json
from pathlib import Path
import unittest

import score229c as c


class PaceTests(unittest.TestCase):
    def test_stats(self):
        doc = json.loads((c.HERE/'score229c.json').read_bytes())
        self.assertEqual(doc['script'],c.a.c.digest(Path(c.__file__)))
        self.assertEqual(doc['records'],c.LOCK)
        self.assertIsNone(doc['corporate'])
        self.assertIsNone(doc['original_delivery'])
        self.assertEqual(len(doc['sensitivity']),30)
        for k,r in doc['stats'].items():
            if k.endswith('pace/common'):
                self.assertEqual(r['q5']['excluded'],4 if k.startswith('clean/') else 5)
                self.assertEqual(r['full_pass'],1 if k.startswith('clean/') else 0)
                if '/65536/' in k:
                    self.assertEqual(r['passed'],list(range(5)))
        for k,v in doc['sensitivity'].items():
            if k.endswith('mixed/fixed'):
                self.assertEqual(v['interior']['recovered'],0)
                self.assertEqual(v['tied']['recovered'],31 if k.startswith('clean/') else 30)
            if '/relative/' in k and 'current_' not in k:
                self.assertEqual(v,doc['sensitivity'][k.split('/')[0]+'/relative/fixed'])

    def test_independent_span(self):
        h = [('GET',i) for i in [3,20,50,53]]+[('POST',70)]
        self.assertEqual(c.span(h,'POST',115),(45,50))
        self.assertEqual(c.span(h[1:],'POST',115),(45,0))
        self.assertEqual(c.span(h,'GET',115),(0,0))
        self.assertEqual(c.span(h,'POST',250000071),(0,0))
        self.assertEqual(c.span(h,None,115),(0,0))

    def test_relative_clocks(self):
        for xy in [(1,1),(2,2),(4,4)]:
            self.assertEqual(c.expanded(16,90,100,'mixed',xy),49)
            self.assertEqual(c.expanded(16,89,100,'relative',xy),16)
            self.assertEqual(c.expanded(32,100,100,'mixed',xy),32)
        self.assertEqual(c.expanded(16,90,100,'relative',(1,2)),16)
        self.assertEqual(c.expanded(16,45,100,'relative',(4,2)),49)
