import unittest

from phase_marginal447 import Counts, maximum


class MarginalTests(unittest.TestCase):
    def setUp(self):
        self.u, self.v = ("C",), ("H",)
        self.model = Counts([(self.u,200,"H",2)] + [(self.u,401,"R",3)]*4
                            + [(self.v,200,"H",0)]*10 + [(self.v,200,"R",1)])
        self.histories = frozenset(((self.u,self.v),))

    def test_single_and_second(self):
        self.assertEqual(self.model.scores(self.u,self.v,"H",None,None,None),(4,8))
        self.assertEqual(self.model.scores(self.u,self.v,"H","R",None,None),(4,8))
        self.assertEqual(self.model.scores(self.u,self.v,"R","H",None,None),(8,8))
        self.assertEqual(self.model.scores(self.u,self.v,"H","H",None,None),(4,4))

    def test_previous_completion_or_unseen_code(self):
        self.assertEqual(self.model.scores(self.u,self.v,"H",None,200,200),(4,4))
        self.assertEqual(self.model.scores(self.u,self.v,"H",None,404,200),(4,8))
        self.assertEqual(self.model.scores(self.u,self.v,"H",None,401,200),(0,8))

    def test_exchange_lines_and_fallback(self):
        def run(h):
            return self.model.estimate(h,"H",None,(None,None),(63,63),(63,63))
        x = run(self.histories)
        self.assertEqual(run(frozenset(((self.v,self.u),))), tuple(t[::-1] for t in x))
        self.assertEqual(run(frozenset(((self.v,()),))), ((63,63),(63,63)))
        self.assertEqual(run(frozenset(((self.u,self.v),(self.v,self.u)))),((5,5),(9,9)))

    def test_no_invented_answer(self):
        self.assertEqual(maximum([0]*6),0)
        self.assertEqual(maximum([0,5,0,0,5,0]),18)
        self.assertEqual(Counts([((None,),None,"C",1)]).table,{})
        with self.assertRaises(ValueError):
            Counts([((),200,"C",2)])
        with self.assertRaises(ValueError):
            Counts([(("C",),None,"C",2)])
        with self.assertRaises(ValueError):
            Counts([(("C",),200,"C",True)])
