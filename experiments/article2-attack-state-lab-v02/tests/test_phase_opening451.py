from itertools import product
from unittest import TestCase

from phase_opening451 import Opening


class TestOpening(TestCase):
    def test_orders(self):
        for history, expected in (("", (1,1,1)), ("CC",(4,4,4)), ("C",(1,1,5)),
                                  ("COC",(4,1,5)), ("CCO",(4,4,4)),
                                  ("OCC",(4,1,1)), ("CC+O",(1,1,1))):
            state = Opening()
            for op in history:
                state.complete("O" if op=="+" else op, 200 if op=="+" else 401)
            self.assertEqual(state.issue("O", 63), (63, *expected))
            self.assertEqual(state.issue("D", 8), (8,)*4)
            self.assertEqual(state.issue("O", 63), (63, *expected))

    def test_marginalization(self):
        obs = (("C",401), ("O",401), ("O",None), (None,200),
               (None,401), ("C",None), (None,None))
        for history in product(obs,repeat=3):
            state = Opening()
            choices = []
            for op,code in history:
                state.complete(op,code)
                choices.append(tuple(product((op,) if op else "GCO",
                                             (code,) if code else (200,401,409))))
            expected = [0]*4
            for values in product(*choices):
                exact = Opening()
                for op,code in values:
                    exact.complete(op,code)
                for i,x in enumerate(exact.issue("O", 2)):
                    expected[i] |= x
            self.assertEqual(state.issue("O", 2),tuple(expected))

    def test_uncertain_old_scope(self):
        a,b = Opening(), Opening()
        for _ in range(2):
            a.complete("C",401)
        a.complete(None,200)
        self.assertEqual(a.issue("O",4)[1:], (5,5,5))
        self.assertEqual(b.issue("O",4)[1:], (1,1,1))
        a.complete("O",200)
        self.assertEqual(a.issue("O",4), b.issue("O",4))

    def test_guard_invalid(self):
        s = Opening()
        for op,code in (("bad",401),("C",True),("O",-1)):
            with self.assertRaises(ValueError):
                s.complete(op,code)
        for mask in (False,0,64):
            with self.assertRaises(ValueError):
                s.issue("O",mask)
