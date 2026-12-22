import unittest

from .task_control_input import PHASES, SEQUENCE, estimate, exclusive


class ControlTests(unittest.TestCase):
    def setUp(self):
        self.key = ['s','e','t','x','1','p','cell']
        self.doc = dict(key=self.key,delegated=False,signed=11,received=12,end=100)
        self.r = dict(key=self.key,start=15,seen=31,
                      work=dict(page=['a','b'],arg='b',field='content',channel=None,
                                source='inside',product=['copy','b']),
                      samples=[[x,y,y,20+i] for i,(x,y) in enumerate(SEQUENCE)])

    def decide(self):
        return estimate(self.key,self.r,self.doc,False,10,40,90)

    def test_external(self):
        result = self.decide()
        self.assertEqual(result['mandate'],['q5'])
        self.assertEqual(result['marker'],['q0'])
        self.assertEqual(result['open'],['q0','q5'])

    def test_delegation(self):
        self.doc.update(delegated=True)
        self.assertEqual(self.decide()['mandate'],['q0'])
        self.assertEqual(self.decide()['dependency'],['q5'])

    def test_incomplete(self):
        for i in range(5):
            r = self.r['samples'].pop(i)
            self.assertEqual(self.decide()['mandate'],['q0','q5'])
            self.r['samples'].insert(i,r)

    def test_all_truth_tables(self):
        for k in range(16):
            rows = [[x,y,(k>>(2*x+y))&1,20+i] for i,(x,y) in enumerate(SEQUENCE)]
            self.assertEqual(exclusive(rows,15,30),{10:'external',12:'owner'}.get(k))

    def test_foreign_instance(self):
        for i in range(len(self.key)):
            other = self.key.copy()
            other[i] = 'other'
            self.doc['key']=other
            self.assertEqual(self.decide()['mandate'],['q0','q5'])
            self.r['key']=other
            self.assertTrue(all(v==list(PHASES) for v in self.decide().values()))
            self.r['key']=self.key

    def test_clock_and_malformed(self):
        for k,val in [('signed',True),('end',41),('received',15),('delegated',1)]:
            old = self.doc[k]
            self.doc[k]=val
            self.assertEqual(self.decide()['mandate'],['q0','q5'])
            self.doc[k]=old
        self.r['samples'][-1][-1]=31
        self.assertEqual(self.decide()['mandate'],['q0','q5'])
        self.r['seen']=40
        self.assertEqual(self.decide()['open'],list(PHASES))

    def test_nonrepeatable(self):
        self.r['samples'][-1][2]=0
        self.assertEqual(self.decide()['dependency'],['q0','q5'])
        self.r['samples'][-1][2]=True
        self.assertEqual(self.decide()['dependency'],['q0','q5'])

    def test_no_prior_singleton_without_mechanism(self):
        self.r['work']['page']=['b','b']
        self.assertTrue(all(v==list(PHASES) for v in self.decide().values()))
