import unittest

from phase_line_family413 import History, Tracker, choose, variants

A = frozenset({(0,True,1),(1,True,2),(2,True,2)})
B = frozenset({(0,False,1),(1,True,3),(3,True,2)})


def pair():
    left, right = Tracker((A,B)), Tracker((A,B))
    left.finish({(0,200)})
    left.finish({(1,200)})
    right.finish({(1,200)})
    return left,right


class FamilyTest(unittest.TestCase):

    def test_sustained(self):
        fixed, pooled, agree, protect = variants((1,8),(0,8),3,pair())
        self.assertEqual((fixed,pooled,agree,protect),((0,8),(1,8),(0,8),(1,8)))

    def test_status_unknown(self):
        p = History((A,B))
        p.update({(0,None)})
        p.update({(1,200)})
        self.assertTrue(p.supports(2) and p.supports(3))
        self.assertFalse(p.supports(0))

    def test_ambiguous_prior(self):
        p = Tracker((A,B))
        self.assertFalse(p.finish({(0,200),(2,200)}))
        self.assertTrue(p.fixed.supports(1) and p.fixed.supports(2))
        self.assertTrue(p.finish({(1,200),(1,403)}))
        self.assertTrue(p.fixed.supports(2))
        self.assertFalse(p.fixed.supports(3))

    def test_changed_program(self):
        # A client actually changes programs from A to B. The next tentative
        # choice can be wrong before this is detectable from the return.
        x,y = pair()
        self.assertEqual(variants((1,8),(1,8),3,(x,y))[0],(0,8))
        x.finish({(3,200)})
        self.assertFalse(x.fixed.possible)
        self.assertTrue(x.pooled.possible)
        self.assertEqual(variants((1,8),(1,8),2,(x,y))[0],(1,8))
        x.finish({(2,200)})
        self.assertFalse(x.fixed.possible)

    def test_agreement(self):
        self.assertEqual(variants((1,8),(1,0),3,pair())[2],(1,8))

    def test_both_unsupported_or_tie(self):
        p,q = pair()
        for op in (0,2):
            self.assertEqual(choose((1,8),op,[p.fixed,q.fixed]),(1,8))

    def test_one_sided(self):
        self.assertEqual(variants((1,0),(1,0),3,pair()),((1,0),)*4)

    def test_protect(self):
        for x in range(1,64):
            for y in range(1,64):
                p,q = variants((x,y),(x,y),3,pair())[3]
                self.assertEqual((x|y)&1,(p|q)&1)

    def test_independent_membership(self):
        left,right = pair()
        right.finish({(2,200)})
        self.assertEqual(set(left.fixed.possible),{A})
        self.assertEqual(set(right.fixed.possible),{A})

    def test_invalid(self):
        with self.assertRaises(ValueError):
            History(())
        with self.assertRaises(ValueError):
            History((A,)).update(set())
