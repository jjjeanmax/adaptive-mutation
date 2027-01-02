import unittest
from itertools import product

from phase_receiver479 import (Request, choices, select, recovery, decide, activate,
                               BOTH, ROUTINE, COLLECT)


def table(n=6):
    return Request(tuple(range(n)),(0,)*n,tuple(i//3 for i in range(n)),
                   tuple(frozenset((i//3,2+i%3)) for i in range(n)))


class TestReceiver(unittest.TestCase):
    def test_incompatible(self):
        for cells in ([], (set(),), (frozenset(),), (frozenset((-1,)),)):
            with self.assertRaises(ValueError):
                Request((1,),(0,),(1,),cells)
        with self.assertRaises(ValueError):
            Request((),(),(),())
        with self.assertRaises(ValueError):
            Request((True,),(2,),(0,),(frozenset((1,)),))
        with self.assertRaises(ValueError):
            select(Request(tuple(range(17)),(0,)*17,(0,)*17,
                           (frozenset((0,1)),)*17),'protected')

    def test_minimum_is_not_safe(self):
        t = table()
        self.assertEqual(select(t,'few'), (0,0,0,1,1,1))
        self.assertEqual(select(t,'protected'), (2,3,4,2,3,4))
        self.assertEqual(decide(t,'phase').phase,COLLECT)
        self.assertTrue(decide(t,'block').stopped)
        self.assertEqual(decide(t,'limit').output,decide(t,'phase').output)

    def test_no_intersection_and_failure_observable(self):
        values = tuple(map(frozenset,((1,2),(2,3),(1,3),(2,))))
        t = Request((7,7,7,8),(0,)*4,(0,0,0,1),values)
        self.assertEqual(choices(t)[2],[[-1],[2]])
        self.assertEqual(select(t,'protected'),(-1,-1,-1,2))
        self.assertTrue(all(recovery(t,select(t,'protected'))))
        self.assertEqual(decide(t,'phase').phase,BOTH)

    def test_missing_stale_refresh(self):
        t = table()
        u = Request((0,1,2)*2,t.prior,t.protected,t.accepts)
        old = decide(u,'phase')
        self.assertEqual(old.phase,ROUTINE)
        self.assertEqual(activate(t,u,old,'phase',True).phase,COLLECT)
        self.assertTrue(activate(t,u,old,'phase',False).stopped)
        self.assertEqual(activate(t,u,old,'stale',True),old)
        self.assertEqual(activate(t,u,old,'cold',True),decide(t,'phase'))

    def test_prior(self):
        t = table()
        u = Request(t.exported,t.protected,t.protected,t.accepts)
        self.assertEqual(decide(u,'phase').phase,ROUTINE)
        self.assertTrue(all(recovery(u,(-1,)*6)))

    def test_brute(self):
        for z in product(range(2),repeat=3):
            for f in product(range(2),repeat=3):
                for sets in product(((0,),(1,),(0,1)),repeat=3):
                    t = Request(f,z,(0,0,1),tuple(map(frozenset,sets)))
                    allowed = []
                    for o in product((-1,0,1),repeat=3):
                        if any(v!=-1 and v not in sets[i] for i,v in enumerate(o)):
                            continue
                        if any((z[i],f[i])==(z[j],f[j]) and o[i]!=o[j]
                               for i,j in ((0,1),(0,2),(1,2))):
                            continue
                        allowed.append((o.count(-1),sum(recovery(t,o)),len(set(o)),o))
                    self.assertEqual(select(t,'protected'),min(allowed)[-1])
