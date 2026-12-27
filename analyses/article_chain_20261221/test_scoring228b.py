from copy import deepcopy
from itertools import product
import json
import unittest

import score228b as s


class Audit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = s.load()
        cls.output = json.loads((s.HERE/'score228b.json').read_bytes())

    def test_receipt_corruption(self):
        for mode in s.MODES:
            i = next(i for i,row in enumerate(self.doc['records']) if row[0][-1]==mode)
            for block,path in (('ledger',(1,1,0,2)),('records',(-1,1,-1,2)),
                               ('records',(-1,1,-1,10,0)),('records',(-1,0,0,1,0)),
                               ('records',(-1,0,-1,4)), ('records',(-1,0,-1,11,2))):
                rec,ledger = deepcopy((self.doc['records'][i],self.doc['ledger'][i]))
                item = rec if block=='records' else ledger
                for field in path[:-1]:
                    item = item[field]
                item[path[-1]] = 0
                if path==(-1,0,0,1,0):
                    item[path[-1]] = -1
                with self.assertRaises(ValueError):
                    s.audit(rec,ledger)

    def test_timing(self):
        for mode in s.MODES:
            samples = [row[-1] for x in self.doc['records'] if x[0][-1]==mode for row in x[-1]]
            v = self.output['groups'][mode+'/clock']
            self.assertEqual(len(samples),1728)
            self.assertEqual(v['before_use'],sum(x[6]<x[7] for x in samples))
            self.assertEqual(v['full_in_budget'],1728)
            self.assertEqual(v['before_control'],sum(x[6]<x[7] and x[6]-x[1] < x[-1][1]-x[-1][0]
                                                      for x in samples))

    def test_counts(self):
        groups = self.output['groups']
        for mode in s.MODES:
            for field in ('initial','notice','snapshot','separate'):
                a = groups[f'{mode}/limit/{field}']
                self.assertEqual(sum(a[x] for x in ('correct','late','wrong','unknown')),a['n'])
                self.assertEqual((a['n'],a['over']),(1728,576))
            b = groups[mode+'/limit/snapshot']
            self.assertEqual(b['unknown'],1728 if mode in ('missing','neighbor') else 0)
            self.assertEqual(b['wrong'],640 if mode=='stale' else 0)
            self.assertEqual(groups[mode+'/twins'],dict(equal=864,opposite=288))
            self.assertEqual(groups[mode+'/pairs']['contrast'],480)
            for kind in ('previous','direct','unrestricted','control'):
                for label,q,n in [('mistake',0,864),('deviation',0,576),
                                  ('deviation',3,144),('deviation',5,144)]:
                    a = groups[f'{mode}/{label}/{kind}/q{q}']
                    self.assertEqual(sum(a[x] for x in ('correct','late','excluded','ambiguous')),n)
                    if kind=='unrestricted':
                        self.assertEqual(a['ambiguous'],n)
        self.assertEqual(groups['clean/mistake/direct/q0']['excluded'],288)

    def test_independent_combinatorics(self):
        outcomes = []
        for a,b,k in product(s.PAIRS,s.PAIRS[2:],range(3)):
            buckets = s.bins(a,b)
            self.assertEqual(len(buckets),2**len(set(a+b)))
            outcomes.append([len(buckets)>s.CAPS[j%3] for j in (k,k+1)])
        self.assertEqual(sum(l!=r for l,r in outcomes)*12,480)
        self.assertEqual(sum(map(sum,outcomes))*12,576)

    def test_replay(self):
        self.assertEqual(s.score(self.doc),self.output)
        self.assertIsNone(self.output['corporate'])
