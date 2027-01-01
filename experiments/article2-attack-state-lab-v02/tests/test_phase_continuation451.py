from itertools import permutations, product
from unittest import TestCase

from phase_continuation451 import History, Pending, Rule, PATTERN
from phase_explicit_gap447 import ReturnVotes


def known(k):
    return False, (k,)


def rule(data=()):
    return Rule(ReturnVotes(data, lambda h, op: (1,)*4))


class Continuations(TestCase):
    def test_equal_codes(self):
        for a,b in product("CD", repeat=2):
            for i,j in permutations((0,1)):
                x = Pending()
                x.append(a, 200)
                x.append(b, 200)
                value = True, tuple(sorted({a,b}))
                self.assertEqual(value, x.finish(i, 200))
                self.assertEqual(value, x.finish(j, 200))
                self.assertEqual(x.states, {(None,None)})

    def test_sequential(self):
        x = Pending()
        x.append("C", 401)
        x.append("O", 200)
        self.assertEqual(x.finish(0, 200), known("O"))
        x.append("G", 401)
        self.assertEqual(x.finish(1, 401), known("C"))
        self.assertEqual(x.finish(0, 401), known("G"))

    def test_invalid(self):
        x = Pending()
        self.assertRaises(ValueError, x.finish, 0, 200)
        self.assertRaises(ValueError, x.append, "C", None)
        x.append("O", 401)
        x.append("G", 200)
        self.assertRaises(ValueError, x.append, "C", 200)
        self.assertRaises(ValueError, x.finish, 0, 403)
        self.assertRaises(ValueError, x.finish, False, 200)
        v = History(rule())
        for options in ((False,()),(True,("G","G")),(False,("G","D")),(True,("S",))):
            self.assertRaises(ValueError, v.finish, options, 200)
        self.assertEqual(v.h, ())

    def test_votes(self):
        r = rule([(((k,200),),"O",q) for k,q in
                  (("D",2),("G",0),("G",0),("C",4),("C",4),("C",4))])
        a = History(r)
        a.finish((True, ("D","G")), 200)
        self.assertEqual(a.issue("O")[0:4], (16,1,1,5))
        b = History(r)
        b.finish((True, ("D",)), 200)
        self.assertEqual(b.issue("O")[0:4], (16,1,4,4))
        c = History(r)
        c.finish((True, ("R",)), 200)
        self.assertEqual(c.issue("O")[0:4], (16,1,16,16))

    def test_no_spurious_reset(self):
        a = History(rule())
        for _ in range(2):
            a.finish(known("C"), 401)
        a.finish((True, ("D","G")), 200)
        self.assertEqual(a.issue("O")[1::3], (5,4))
        self.assertEqual(a.issue("O")[-2:], (4,5))
        a.finish((True, ("G","O")), 200)
        self.assertEqual(a.issue("O")[4], 5)

    def test_counter_with_exact_reference(self):
        r = rule()
        options = [((True, ("C","G")),401), ((True, ("O","D")),200),
                   (known("O"),401), (known("C"),401)]
        for sequence in product(options, repeat=4):
            a = History(r)
            for pair in sequence:
                a.finish(*pair)
            target = 0
            for path in product(*(opts[1] for opts, z in sequence)):
                b = History(r)
                for k,(_,z) in zip(path, sequence):
                    b.finish(known(k), z)
                target |= b.issue("O")[1]
            self.assertEqual(a.issue("O")[4], target)

    def test_order_and_audit(self):
        r = rule()
        for seq, expected in (("",1), ("CC",4), ("OCC",1), ("C",5)):
            a = History(r)
            for k in seq:
                a.finish(known(k), 401)
            for k,z in PATTERN:
                a.finish(known(k), z)
            self.assertEqual(a.issue("O")[-2:], (expected,expected|1))
            self.assertEqual(a.issue("D")[-2:], (1,1))
