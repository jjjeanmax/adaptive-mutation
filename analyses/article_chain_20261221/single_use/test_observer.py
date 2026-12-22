"""Handwritten controls, no assignment data from measured runs."""
from copy import deepcopy
from itertools import permutations
import unittest

if __package__:
    from . import observer as o
else:
    import observer as o


class Tests(unittest.TestCase):
    def setUp(self):
        self.ids = dict(session='s',tasks=['a','b'],ops=['x','y'],version=1)
        self.views = [dict(task='a',op='x',seen=['t','v'],result=['lookup',77]),
                      dict(task='b',op='y',seen=['v'],result=['retain',21])]
        def call(n,name,**extra):
            return dict(peer=name,reply=dict(self.ids,nonce=name,**extra),sent_ns=n,arrived_ns=n+1)
        self.source = call(1,'source',expected=0,tickets=[['t','u'],['v','w']])
        self.use = call(3,'worker',views=self.views)
        self.audit = call(5,'audit',views=deepcopy(self.views))

    def result(self,tick=7):
        return o.estimate(self.ids,self.source,self.use,self.audit,tick)

    def test_partial(self):
        a,b = self.result()
        self.assertEqual(a['phases']['separate'],['q0','q3'])
        self.assertEqual(a['phases']['joint'],['q0'])
        self.assertEqual(b['phases']['joint'],['q5'])
        self.assertEqual(b['phases']['robust'],['q0','q5'])
        for record in (self.use,self.audit):
            record['reply']['views'][0]['seen'].reverse()
        self.assertEqual(self.result(),[a,b])

    def test_unreliable(self):
        for lane in ([],['v'],['t','v']):
            for record in (self.use,self.audit):
                record['reply']['views'][0]['seen'] = lane
                record['reply']['views'][1]['seen'] = ['t','v'] if len(lane)==2 else ['v']
            self.assertTrue(all(len(x['phases']['joint'])==2 for x in self.result()))

    def test_exhaustive(self):
        groups = [[],['t'],['u'],['v'],['w'],['t','u'],['v','w'],['t','v']]
        ledger = dict(t=0,u=0,v=1,w=1)
        for a in groups:
            for b in groups:
                possible = [(x,y) for x,y in permutations(ledger,2) if x in a and y in b]
                self.assertEqual(o.resolve(ledger,[a,b]),
                                 [sorted({ledger[z[i]] for z in possible}) for i in (0,1)])

    def test_late_and_unbound(self):
        invalid = [o.blank(),o.blank()]
        self.assertEqual(self.result(6),invalid)
        self.assertEqual(self.result(5_000_000_001),invalid)
        self.views[0]['seen'] = ['w']
        self.assertEqual(self.result(),invalid)
        self.audit['reply']['views'] = deepcopy(self.views)
        self.audit['reply']['session'] = 'another'
        self.assertEqual(self.result(),invalid)


if __name__=='__main__':
    unittest.main()
