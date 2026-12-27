import json
import random
import unittest

import score243b as s
import live243b as x
from phase_request_pending_demand import Snapshot, applicable, trace


class Dependency(unittest.TestCase):
    def setUp(self):
        self.key = (14,22,10,5)
        self.other = (14,22,10,4)
        self.rng = random.Random(932)

    def test_graph_order_and_opaque_keys(self):
        for k in range(20):
            for mask in range(4):
                branches = [self.key if mask&(1<<bit) else self.other for bit in (0,1)]
                graph = x.snapshot(branches,self.rng,1,100)
                self.assertEqual(trace(graph,self.key,2),mask)
                self.assertEqual(trace(graph,self.other,2),3-mask)
                for i in range(4):
                    altered = list(self.key)
                    altered[i] += 1
                    self.assertEqual(trace(graph,tuple(altered),2),0)
                self.assertEqual(trace(graph,self.key,1),0)
                self.assertEqual(trace(graph,self.key,100),0)

    def test_invalid_missing(self):
        graph = x.snapshot([self.key,self.other],self.rng,1,100)
        bad = [None,Snapshot(1,100,graph.pending,()),Snapshot(1,100,graph.pending,graph.nodes[:-1]),
               Snapshot(1,100,graph.pending+graph.pending,graph.nodes),
               Snapshot(1,100,graph.pending,graph.nodes[::-1]),
               Snapshot(1,100,graph.pending,((13,'sum',(14,)),))]
        for value in bad:
            self.assertEqual(trace(value,self.key,2),0)
            self.assertEqual(x.decide(graph,value,self.key,2),(1,0,0))
        other = x.snapshot([self.other,self.key],self.rng,1,100)
        self.assertEqual(x.decide(graph,other,self.key,2),(1,2,0))

    def test_apply_limits(self):
        self.assertTrue(applicable(1,self.key,self.key,20,25,30,11,100,False))
        for key in (self.other,None):
            self.assertFalse(applicable(2,key,self.key,20,25,30,11,100,False))
        for mask in (0,3,True):
            self.assertFalse(applicable(mask,self.key,self.key,20,25,30,11,100,False))
        for check in (25,31):
            self.assertFalse(applicable(2,self.key,self.key,20,25,check,11,100,False))
        self.assertFalse(applicable(2,self.key,self.key,20,25,30,11,30,False))
        self.assertFalse(applicable(2,self.key,self.key,20,25,30,11,100,True))

    def test_intervention(self):
        # A cache hit at the baseline is numerically indistinguishable from
        # consuming the just-computed result. Only vary the latter.
        for value in (0,1,2,3,4,5,6):
            baseline = set()
            for mask in range(4):
                c = x.Consumer(tuple(range(100)),self.key,mask,value)
                base,a,b = [c.evaluate(k,self.key,value+delta)
                            for k,delta in enumerate((0,-1,1))]
                baseline.add(base)
                raw = json.loads(x.pack([base,[a,b]]))
                self.assertEqual(s.outcome(*raw,value),mask)
            self.assertEqual(len(baseline),1)


class Records(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = s.load()
        cls.results = s.score(cls.data)

    def test_prefix_and_baseline(self):
        groups = {}
        for r in self.data['rows']:
            pred = s.blind(r['views'],r['key'],r['issued'])
            self.assertEqual(list(pred),r['returned'][3])
            key = r['block'],r['n']
            if r['fault']=='ok':
                groups.setdefault(key,set()).add(x.pack([r['key'],r['v'],r['baseline']]))
        self.assertEqual(len(groups),24)
        self.assertTrue(all(len(v)==1 for v in groups.values()))

    def test_summary(self):
        saved = json.loads(s.OUT.read_bytes())
        self.assertEqual(saved.pop('archive'),s.digest(s.DEST))
        self.assertEqual(saved.pop('program'),s.digest(s.Path(s.__file__)))
        self.assertEqual(saved,self.results)

    def test_tradeoff(self):
        counts = self.results['counts']
        self.assertEqual(counts['intact_single']['agreement']['right'],48)
        self.assertEqual(counts['intact_single_256']['agreement']['valid'],0)
        self.assertEqual(counts['intact_single_8192']['agreement']['valid'],24)
        self.assertEqual(counts['one_swap']['notice']['wrong'],48)
        self.assertEqual(counts['one_swap']['agreement']['wrong'],0)
        self.assertEqual(counts['both_swap']['agreement']['wrong'],48)
        self.assertEqual(counts['cancel']['agreement']['foreign'],0)
        self.assertEqual(counts['silent']['agreement']['foreign'],26)
        self.assertEqual(counts['all']['agreement']['available_before_request'],0)

    def test_data_integrity(self):
        for key in ('changed','returned','actions'):
            d = s.load()
            row = d['rows'][0]
            if key=='changed':
                row[key][0][0] += 2
            elif key=='returned':
                row[key][3][2] += 7
            else:
                row[key][0][-1] += 7
            with self.assertRaises(ValueError):
                s.score(d)
