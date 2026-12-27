import unittest

from phase_request_set_expansion import ALL, Expansion, combine, ExpandedPhase
from phase_request_order_bands import LENGTH


class ExpansionTests(unittest.TestCase):
    def test_partial_votes_do_not_assign_normal_activity(self):
        for s,both in [((1,1,16),(1,17)),((1,16,63),(17,17)),
                       ((3,2,4),(2,7)),((3,6,5),(7,7)),
                       ((63,63,63),(63,63)),((4,63,63),(4,4))]:
            self.assertEqual(combine(s),both)

    def test_only_expand_never_shrink(self):
        m = Expansion([[1,1,16,16],[1,1,4,0],[4,2,1,8]])
        self.assertEqual(m.apply((1,1,16)),17)
        self.assertEqual(m.apply((1,1,4)),1)
        self.assertEqual(m.apply((1,1,2)),3)
        self.assertEqual(m.apply((4,2,1)),15)
        for x in [None,(),(1,1,True),(1,0,1),(1,65,4),(1,1,[])]:
            self.assertEqual(m.apply(x),ALL)

    def test_reject_corrupt_expansion(self):
        for x in ([[1,1,16,1]],[[1,1,4,0]]*2,[[1,0,2,0]],[[1,2,4]],[[1,2,4,64]]):
            with self.assertRaises(ValueError):
                Expansion(x)

    def test_integrated_output_on_unknown_and_conflict(self):
        def model(q):
            return dict(phase=[[-1]+[1000000*int(q==k) for k in range(6)]],
                        owner=[[-1,500000,500000]],threshold=80,length=LENGTH,
                        cuts=[80]*6,lookup=[63]*7)
        m = ExpandedPhase(model(0),{k:dict(model(q),mode=k) for k,q in
                          (('ordered',0),('bag',4))},[[1,1,16,16]])
        self.assertEqual(m.infer(None,'GET',1,1),ALL)
        self.assertEqual(m.infer((),'GET',1,0),ALL)
        self.assertEqual(m.infer((),'GET',1,3),17)
        self.assertEqual(m.begin(0,'GET',1,3),17)
        self.assertEqual(m.begin(1,'GET',1,3),ALL)


if __name__=='__main__':
    unittest.main()
