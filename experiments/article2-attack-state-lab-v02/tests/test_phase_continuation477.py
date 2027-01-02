from unittest import TestCase

from phase_continuation477 import Plan, classify, table_rule, current, decision, allow


def plan(slots):
    return Plan(2,7,1,0,tuple(slots),(7,7,8,9))


class ChoiceTest(TestCase):
    def test_logical_versus_physical(self):
        same=plan([0,1]*8)
        other=plan([2,3]*8)
        mixed=plan([1,2,2,1]*4)
        self.assertEqual([classify(p) for p in (same,other,mixed)],[1,2,3])
        self.assertEqual([table_rule(p) for p in (same,other,mixed)],[1,2,2])
        self.assertEqual(classify(mixed,(0,15)),1)
        self.assertEqual(classify(None),3)

    def test_every_permutation(self):
        for a in range(1,16,2):
            for b in range(16):
                p=Plan(2,7,a,b,(0,)*15+(1,),(7,8))
                self.assertEqual(classify(p),3)
                self.assertEqual(table_rule(p),2)

    def test_handoff(self):
        old=plan([0]*16)
        p=current(old,3)
        self.assertIsNone(p)
        self.assertEqual(decision('stale',p,old,1,2),1)
        self.assertEqual(decision('joint',p,old,1,2),2)
        self.assertEqual(decision('stable',p,old,1,2),3)
        self.assertTrue(allow('stable',3))
        self.assertFalse(allow('protect',3))
        self.assertFalse(allow('active',2))
        self.assertIs(current(old,2),old)

    def test_reject_invalid(self):
        for items in ([],[0]*15,[8]*16,[True]*16):
            with self.assertRaises(ValueError):
                plan(items)
        with self.assertRaises(ValueError):
            Plan(2,7,2,0,(0,)*16,(7,))
        with self.assertRaises(ValueError):
            current(None,True)
        with self.assertRaises(ValueError):
            classify(plan([0]*16),())
        with self.assertRaises(ValueError):
            decision('bad',None,None,1,2)
