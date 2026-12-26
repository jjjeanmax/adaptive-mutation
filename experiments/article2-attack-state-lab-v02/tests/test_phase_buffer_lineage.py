import unittest
from itertools import permutations, product

from phase_buffer_lineage import (Binding, Mandate, Transfer, TTL, ALL, Decision,
                                  estimate, partial)


class TestLineage(unittest.TestCase):
    def setUp(self):
        self.key = Binding("one", "two", "three", "buffer", 1)
        self.p = Mandate(self.key, (0, 1), 0)
        self.a = Transfer("origin", self.key, 10, (0, 1), (0, 1))
        self.b = self.a._replace(stage="use")

    def decide(self, p, a, b, t=11):
        return estimate(self.key, p, a, b, start=1, at=t, exercise=True,
                        allow_routine_error=False)

    def test_blind_default_and_hidden_error(self):
        b = self.b._replace(keys=(1, 0))
        result = estimate(self.key, self.p, self.a, b, start=1, at=11)
        self.assertEqual(result, Decision(ALL, ((0, 1), ())))
        self.assertEqual(estimate(self.key, self.p, self.a, b, start=1, at=11,
                                  exercise=True).possible, 9)
        self.assertEqual(self.decide(self.p, self.a, b).possible, 8)
        self.assertEqual(self.decide(self.p, self.a, self.b).possible, 1)

    def test_all_orderings(self):
        for n in (2, 3):
            rows = tuple(permutations(range(n)))
            for p, x, y, a, b in product(rows, repeat=5):
                found = self.decide(self.p._replace(rows=p),
                                    self.a._replace(keys=x, values=y),
                                    self.b._replace(keys=a, values=b))
                expected = tuple(tuple(d for d, wanted in enumerate(p)
                                       if stage.index(wanted) != output[d])
                                 for stage, output in ((x, a), (y, b)))
                self.assertEqual(found.changes, expected)
                legal = {(False, False): 1, (False, True): 32, (True, False): 8}
                mask = legal.get(tuple(map(bool, expected)), ALL) if n==2 else ALL
                self.assertEqual(found.possible, mask)

    def test_underdetermined_with_one_map(self):
        for edge in (self.a, self.b):
            self.assertEqual(partial(self.key, self.p, edge, start=1, at=11,
                                     exercise=True), 41)
            self.assertEqual(partial(self.key, self.p, edge, start=1, at=11), ALL)
        for a,b in [(None,self.b), (self.a,None), (self.b,self.a), (self.b,self.b)]:
            self.assertEqual(self.decide(self.p,a,b), Decision())

    def test_foreign(self):
        for i in range(len(self.key)):
            changed = list(self.key)
            changed[i] = 2 if i==4 else 'other'
            k = Binding(*changed)
            self.assertEqual(self.decide(self.p._replace(binding=k),self.a,self.b), Decision())
            self.assertEqual(self.decide(self.p,self.a._replace(binding=k),self.b), Decision())
            self.assertEqual(self.decide(self.p,self.a,self.b._replace(binding=k)), Decision())

    def test_times(self):
        for t in (0, 1, 9, 1+TTL, False, 'bad'):
            self.assertEqual(self.decide(self.p,self.a,self.b,t), Decision())
        for t in (1, 2, True, 1.5, -1):
            self.assertEqual(self.decide(self.p._replace(registered=t),self.a,self.b), Decision())
        for t in (0, 12, 12.0, False):
            self.assertEqual(self.decide(self.p,self.a,self.b._replace(received=t)), Decision())

    def test_invalid_permutation(self):
        for row in (None, (), (0,), (0, False), (0, 1.), [0,1], (1,1), (1,2), (0,-1)):
            self.assertEqual(self.decide(self.p,self.a._replace(keys=row),self.b), Decision())
            self.assertEqual(self.decide(self.p,self.a,self.b._replace(values=row)), Decision())
            self.assertEqual(self.decide(self.p._replace(rows=row),self.a,self.b), Decision())
