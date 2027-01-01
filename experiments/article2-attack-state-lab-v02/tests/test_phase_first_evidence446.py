import unittest

from phase_completion_context445 import Context
from phase_first_evidence446 import Cache, Online, First, summarize
from phase_pair_evidence446 import PairEvidence
from phase_short_memory424 import ShortMemory
from phase_retirement442b import ConsistentRetirement


class FirstTests(unittest.TestCase):
    def setUp(self):
        self.ref = ConsistentRetirement(ShortMemory(3,{}),())
        self.model = PairEvidence([(("C",),"H")]*100+[ (("H",),"G") ]*3)
        self.params = self.ref, Context().freeze(self.ref)
        self.cache = Cache(self.model, self.params[1])

    def test_vote(self):
        self.assertEqual(summarize((1,2),(4,4)),(3,3,3))
        self.assertEqual(summarize((3,4),(2,1)),(3,4,7))
        self.assertEqual(summarize((3,4),(0,0)),(7,4,63))

    def test_no_current_data(self):
        obs = Online(self.params, self.cache)
        values = obs.issue("C")
        with self.assertRaises(ValueError):
            obs.returned(0)
        obs.registered(False)
        obs.issue("H")
        obs.registered(False)
        obs.returned(0)
        obs.returned(1)
        obs.check_end()
        single = Online(self.params,self.cache)
        self.assertEqual(values,single.issue("C"))
        single.registered(True)
        single.returned(1)
        single.check_end()

    def test_most_likely_alternative(self):
        def answer(h,op):
            return 0,1,0,4 if op=="H" else 8
        u,v = ((("C",False),None),), ((("H",False),None),)
        data = First(self.model,answer,[(u,v,None,None)])
        x = data.propose("H")
        self.assertEqual(x[0],(4,4))
        self.assertEqual(x[2],(4,1))
        self.assertEqual(x[4],(4,4))
        self.assertEqual(data.propose("G")[2],(1,8))

    def test_multiple_histories(self):
        def answer(h,op):
            return 0,1,0,4
        u,v = ((("C",False),None),), ((("H",False),None),)
        data = First(self.model,answer,[(u,v,None,None),(v,u,None,None)])
        self.assertEqual(data.propose("G")[2],(4,4))

    def test_closing(self):
        obs = Online(self.params,self.cache)
        obs.issue("D")
        with self.assertRaises(ValueError):
            obs.issue("H")
        obs.registered(True)
        with self.assertRaises(ValueError):
            obs.check_end()
        obs.returned(0)
        with self.assertRaises(ValueError):
            obs.returned(0)
