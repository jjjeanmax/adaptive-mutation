from collections import Counter
import unittest

import receipt142 as s


class Receipts(unittest.TestCase):
    def test_strict_at_each_limit(self):
        for control,ready,end in ((2,2,9),(3,2,2),(s.t.LIMIT+1,s.t.LIMIT,s.t.LIMIT+1)):
            c = Counter()
            s.margins(c,0,1,control,ready,end)
            self.assertEqual((c['timely'],c['equal'],c['strict_0']),(0,1,0))
        c = Counter()
        s.margins(c,5,32,400,200,600)
        self.assertEqual((c['small'],c['strict_100'],c['strict_200']),(1,1,0))

    def test_availability_does_not_imply_correctness(self):
        c = Counter()
        for mask in (1,3,7,63):
            s.margins(c,2,mask,5000,200,3000)
        self.assertEqual((c['available'],c['timely'],c['excluded'],c['ambiguous']),(4,0,2,3))

    def test_trace_and_references(self):
        r = s.read('receipt142')
        self.assertEqual(s.digest(s.HERE/'handoff142.json'),s.TRACE)
        self.assertEqual(s.read('handoff142')['pins'],s.trial.pins())
        self.assertEqual(r['trace'],s.TRACE)
        self.assertEqual(r['counts']['received'],48704)
        self.assertEqual(r['counts']['same_mask'],48704)
        self.assertEqual(r['counts']['same_return']+r['counts']['positive_margin'],6088)
        prior = s.read('score142')['groups']
        for k,row in r['groups'].items():
            size,mode,route,phase = k.split('/')
            base = prior[f'{size}/{mode}/entry/cautious/{phase}']
            for field in ('n','excluded','ambiguous','right'):
                self.assertEqual(row[field],base[field])
            if route=='entry':
                self.assertEqual(row['timely'],base['timely'])
            counts = [row['strict_'+str(extra)] for extra in s.EXTRA_NS]
            self.assertEqual(counts,sorted(counts,reverse=True))
            self.assertEqual(counts[0],row['timely'])
            self.assertLessEqual(row['timely'],row['available'])
