import unittest
from itertools import product
from phase_common_origin import ALL, Claim, Invocation, Insert, possible


class CommonOrigin(unittest.TestCase):
    def setUp(self):
        self.key = Invocation('s','task',2,'call')
        self.event = Insert(self.key,2,('k','body'),'bit',100,110)

    def test_duplicates_are_not_votes(self):
        evidence = Claim(self.key,'same',(2,),10,20)
        for n in range(1,33):
            self.assertEqual(possible(self.event,120,self.key,(evidence,)*n,exercise=True),(0,2,3))
        self.assertEqual(possible(self.event,120,self.key,(evidence,)*2,exercise=True,
                                  changed=True,complete_values=True),(0,3))
        self.assertEqual(possible(self.event,120,self.key,(evidence,),exercise=True,max_bad=0),(0,))

    def test_distinct_roots(self):
        for assignments in product(range(3),repeat=3):
            records = tuple(Claim(self.key,str(i),(r,),10,20) for i,r in enumerate(assignments))
            outcomes = possible(self.event,120,self.key,records,exercise=True)
            dominant = [x for x in range(3) if assignments.count(x)>=2]
            expected = ALL if not dominant else (0,) if dominant==[2] else (2,3)
            self.assertEqual(outcomes,expected)
            self.assertEqual(possible(self.event,120,self.key,records[::-1],exercise=True),expected)

    def test_wrong_owner_and_unavailable(self):
        ok = Claim(self.key,'same',(2,),10,20)
        for c in (ok._replace(arrived=100),ok._replace(destinations=(True,)),
                  ok._replace(key=self.key._replace(serial=1)),ok._replace(origin='')):
            self.assertEqual(possible(self.event,120,self.key,(c,),exercise=True),ALL)
        self.assertEqual(possible(self.event,120,self.key,(ok,)),ALL)
        self.assertEqual(possible(self.event,120,self.key,(),exercise=True),ALL)
        self.assertEqual(possible(self.event,120,self.key._replace(serial=3),(ok,),exercise=True),ALL)
