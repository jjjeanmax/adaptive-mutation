import unittest

from phase_transition446 import Guard, Training, POLICIES


def answer(h, op):
    return 0, 1, 0, 4 if op == "H" else 8


class TransitionTests(unittest.TestCase):
    def setUp(self):
        self.u = ((("C", False), None),)
        self.v = ((("H", False), None),)
        self.states = ((self.u,self.v,None,None),)
        self.base = [(("C",),"H",0,0)]*100 + [(("H",),"G",2,2)]*30

    def test_change_only_on_complete_prefix(self):
        data = Training([((), "G", None, 2), ((None,), "H", 1, 2),
                         (("C",), "H", 2, 2), (("H",),"C", None, 1)])
        self.assertEqual(dict(data.changes), {})
        self.assertEqual(sum(data.freq.values()), 3)
        with self.assertRaises(ValueError):
            Training([(("H",),"G", 6, 1)])

    def test_preserve_transition_and_union(self):
        data = Training(self.base + [(("H",),"H",1,2), (("H",),"H",2,4)])
        self.assertEqual(data.changes[(("H",),"H")],20)
        rows = dict(zip(POLICIES,Guard(data,answer,self.states).propose("H"),strict=True))
        self.assertEqual(rows["relative"],(4,1))
        self.assertEqual(rows["change"],(4,4))
        self.assertEqual(rows["include"],(4,21))
        self.assertEqual(rows["union"],(4,5))

    def test_support_is_not_change(self):
        data = Training(self.base + [(("H",),"H",1,1)])
        rows = dict(zip(POLICIES,Guard(data,answer,self.states).propose("H"),strict=True))
        self.assertEqual(rows["change"],(4,1))
        self.assertEqual(rows["support"],(4,4))

    def test_disagree_on_preference(self):
        both = self.states + ((self.v,self.u,None,None),)
        self.assertEqual(set(Guard(Training(self.base),answer,both).propose("H")), {(4,4)})

    def test_unknown_order(self):
        guard = Guard(Training(self.base),answer,self.states)
        other = Guard(Training(self.base),answer,[(self.v,self.u,None,None)])
        self.assertEqual(guard.propose("H"),tuple(v[::-1] for v in other.propose("H")))
