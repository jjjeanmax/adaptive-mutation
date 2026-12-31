import unittest
from itertools import product

from phase_consumer_missing import View, Summary, infer, bind, ALL


class MissingTest(unittest.TestCase):
    def test_exact_images(self):
        for left,right in product([None,frozenset(),frozenset({1}),frozenset({2})],
                                  [None,frozenset(),frozenset({1,6}),frozenset({2,5})]):
            for codes in [(1,2),(2,5),(5,6),(1,5,6),(2,)]:
                v=View((1,2,3),codes,left,right)
                expected=set()
                for code in codes:
                    for L,R in product([set(),{1,2}] if left is None else [left],
                                       [set(),set(codes)] if right is None else [right]):
                        change=0
                        if len(L|{(code+3)//4})>len(L):
                            change+=1
                        if len(R|{code})>len(R):
                            change+=2
                        expected.add(change)
                self.assertEqual(bind(infer(v),v.key),sum(2**j for j in expected))

    def test_opposite_marginals_do_not_imply_mixed_use(self):
        v=View((1,2,3),(1,6),frozenset({1}),frozenset({6}))
        self.assertEqual(infer(v).outcomes,6)

    def test_incomplete_or_wrong_generation(self):
        v=View((1,2,3),(1,6),frozenset(),frozenset())
        for key in [(1,3,3),(1,2,4),(2,2,3),(True,2,3),None]:
            self.assertEqual(bind(infer(v),key),ALL)
        for bad in [v._replace(candidates=()),v._replace(candidates=(True,)),
                    v._replace(classes={1}),v._replace(links=frozenset({0}))]:
            self.assertEqual(bind(infer(bad),v.key),ALL)
        self.assertEqual(bind(Summary(v.key,True),v.key),ALL)
