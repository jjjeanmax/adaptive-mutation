from itertools import product
import unittest

from phase_dispatch_completions import alternatives
from phase_dispatch_language import extend, Learner, ALL


class Fixed:
    def predict(self, history, m):
        return 2, 10000


class Completions(unittest.TestCase):
    def setUp(self):
        learn = Learner(collapse=True)
        for k in range(2):
            learn.add(k, ((1,200),),0,1)
            learn.add(k, ((1,401),),0,2)
            learn.add(k, ((1,401),(1,200)),0,3)
            learn.add(k, ((0,200),),0,1)
        self.table = learn.freeze()
        self.codes = ((200,), (200,401))

    def cursor(self, trail, **kwargs):
        observer = alternatives(self.table,Fixed(),self.codes,**kwargs)()
        for i,(m,s) in enumerate(trail):
            observer.take(i,m)
            observer.returned(i,s)
        return observer

    def test_exact_finite_union(self):
        for order in product((0,1), repeat=4):
            trail = [(m,None) for m in order]
            expected = set()
            for codes in product(*(self.codes[m] for m in order)):
                prefix = ()
                for m,s in zip(order,codes):
                    prefix = extend(prefix,m,s,True)
                expected.add(prefix)
            self.assertEqual(self.cursor(trail).states,expected)

    def test_unknown_status_may_be_novel(self):
        self.assertEqual(self.cursor([(1,None)]).take(1,0).raw,6)
        self.assertEqual(self.cursor([(1,None)],unrestricted=True).take(1,0).raw,ALL)

    def test_protect_routine_case_and_preserve_ambiguity(self):
        for earlier in (401,None):
            result = self.cursor([(1,earlier),(1,200)]).take(2,0)
            self.assertEqual(result.guarded, result.combined | 9)
            self.assertEqual(result.raw,result.combined)
        self.assertEqual(self.cursor([(0,200)]).take(1,0).guarded,3)

    def test_overflow_is_permanent(self):
        observer=self.cursor([(1,None)] + [(0,200)]*18,max_states=1)
        self.assertEqual(observer.states,frozenset())
        result=observer.take(19,1)
        self.assertEqual(result.fallback,4)
        self.assertEqual(result.guarded,ALL)

    def test_fallback_only_for_unsupported_key(self):
        result=self.cursor([]).take(0,0)
        self.assertEqual((result.raw,result.combined),(ALL,4))
        result=self.cursor([(1,None)]).take(1,0)
        self.assertEqual((result.fallback,result.combined),(ALL,6))

    def test_order_and_retirement(self):
        observer=self.cursor([])
        observer.take(0,0)
        with self.assertRaises(ValueError):
            observer.returned(1,200)
        with self.assertRaises(ValueError):
            observer.take(1,1)
        observer=self.cursor([])
        observer.retire()
        with self.assertRaises(ValueError):
            observer.take(0,0)
