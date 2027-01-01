import unittest

from phase_pair_evidence446 import PairEvidence, Admission


class PairTest(unittest.TestCase):
    def setUp(self):
        self.u, self.v = ("C",), ("G",)
        self.model = PairEvidence([(self.u,"H")]*4 + [(self.v,"C")]*3 + [((None,), "O")]*10)
        self.versions = [(self.u, self.v)]

    def test_conflict(self):
        self.assertEqual(self.model.direction(self.versions*2,"H","C"), (1,True))
        self.assertEqual(self.model.direction(self.versions+[(self.v,self.u)],"H","C"), (0,False))
        self.assertEqual(self.model.direction(self.versions+[((),())],"H","C"), (0,False))

    def test_reversal(self):
        self.assertEqual(self.model.direction(self.versions,"C","H"),(-1,True))
        self.assertEqual(self.model.direction(self.versions,"G","H"),(-1,False))
        self.assertEqual(self.model.direction(self.versions,"H","H"),(0,False))

    def test_history(self):
        self.assertEqual(sum(self.model.freq.values()),7)
        with self.assertRaises(ValueError):
            PairEvidence([(("U",),"C")])

    def test_admission(self):
        def answer(h,op):
            return 0,1,0,4 if op=="H" else 8
        u,v = ((("C",False),None),), ((("G",False),None),)
        state = [(u,v,None,None)]
        data = Admission(self.model,answer,state)
        self.assertEqual(data.paired("H","C"),data.paired("C","H"))
        self.assertEqual(data.paired("H","C"),((1,1),(4,8),(4,8),(5,9)))
        self.assertEqual(data.first("H"),(4,4))
        self.assertEqual(data.first("C"),(8,8))
        swapped = Admission(self.model,answer,[(v,u,None,None)])
        self.assertEqual(swapped.paired("H","C"),tuple(x[::-1] for x in data.paired("H","C")))
        with self.assertRaises(ValueError):
            Admission(self.model,answer,[(u,v,None,"C")])

    def test_unknown_other_is_not_an_empty_vote(self):
        def answer(h,op):
            return 0, 1, 0, 2 if op == "G" else 4
        data = Admission(PairEvidence([]),answer,[((),(),None,None)])
        self.assertEqual(data.first("G"),(3,3))
