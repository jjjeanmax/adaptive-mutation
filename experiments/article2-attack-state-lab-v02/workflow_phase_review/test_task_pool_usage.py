import unittest
from itertools import product
from .task_pool_usage import allocation, amendment


class Allocation(unittest.TestCase):
    def setUp(self):
        self.keys=[['o','s','j',str(i),'op','v','r'] for i in range(5)]
        self.units=['A','B']

    def read(self,costs,delta,i=0,stamp=9,rev=2,batch=None):
        keys=self.keys[:len(costs)]
        return allocation(keys[i],keys,costs,self.units,[stamp,dict(attempts=keys if batch is None else batch,
                          revision=rev,delta=delta)],at=10,max_age=5)

    def test_all_subsets(self):
        for n in range(1,6):
            for sizes in product((1,2,3),repeat=n):
                costs=list(sizes)
                for amount in range(sum(costs)+1):
                    witnesses=[w for w in product((0,1),repeat=n)
                               if sum(c for bit,c in zip(w,costs) if bit==0)==amount]
                    for i in range(n):
                        targets={self.units[w[i]] for w in witnesses}
                        item=self.read(costs,[amount,sum(costs)-amount],i)
                        self.assertEqual(item.unit,next(iter(targets)) if len(targets)==1 else None)
                        self.assertEqual(item.valid_until,14 if item.unit else None)
                        if not targets:
                            self.assertEqual(item.status,'impossible')

    def test_binding_and_limits(self):
        for stamp in (5,10,11,True):
            self.assertIsNone(self.read([1,2],[1,2],stamp=stamp).unit)
        for rev in (1,True,2.0):
            self.assertIsNone(self.read([1,2],[1,2],rev=rev).unit)
        for batch in (self.keys[1:3],self.keys[1::-1],self.keys[:1]*2):
            self.assertIsNone(self.read([1,2],[1,2],batch=batch).unit)
        for delta in ([True,2],[2,2],[1,2,3],[1,-1],None):
            self.assertIsNone(self.read([1,2],delta).unit)
        self.assertIsNone(self.read([65536,1],[65536,1]).unit)
        self.assertIsNone(self.read([1,False],[1,0]).unit)
        self.keys[1][3]=self.keys[0][3]
        self.assertIsNone(self.read([1,2],[1,2]).unit)

    def test_explicit_control(self):
        doc=dict(attempt=self.keys[0],old=1,new=2,reverse=True)
        def pick(t=9,**extra):
            return amendment(self.keys[0],self.units,[t,dict(doc,**extra)],at=10,max_age=5).unit
        self.assertEqual(pick(),'B')
        self.assertEqual(pick(reverse=False),'A')
        for r in (pick(t=10),pick(reverse=1),pick(attempt=self.keys[1]),pick(old=True),pick(new=3)):
            self.assertIsNone(r)
