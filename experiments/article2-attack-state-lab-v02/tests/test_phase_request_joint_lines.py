from unittest import TestCase

from phase_request_joint_lines import ALL, SCALE, PairPhase, canonical, credible, describe


class PairedTests(TestCase):
    def setUp(self):
        self.x = describe((),'GET',1)
        self.y = describe((),'POST',2)
        self.one = [0,SCALE,0,0,0,0]
        self.zero = [SCALE,0,0,0,0,0]
        self.nodes = [[0,1,1,2],[-1,*self.zero],[-1,*self.one]]
        self.prior = dict(phase=self.nodes,owner=[[-1,0,SCALE]])
        self.forest = [self.nodes]*12
        self.model = PairPhase(self.prior,self.forest)
        self.cuts = [[900000]*6]*2

    def test_canonical_permutation(self):
        self.assertEqual(canonical(self.x,self.y),canonical(self.y,self.x))
        self.assertEqual(canonical(None,self.y),canonical(self.y,None))
        self.assertNotEqual(canonical(None,self.y),canonical(self.x,self.y))
        self.assertRaises(ValueError,canonical,None,None)

    def test_old_mix_tie_and_joint_equivariance(self):
        for pair in [(self.x,self.y),(self.y,self.x)]:
            self.assertEqual(self.model.compare({pair},self.cuts),(ALL,3,1,1))

    def test_set_union(self):
        opts = {(self.x,self.x),(self.y,self.y)}
        self.assertEqual(self.model.compare(opts,self.cuts),(3,3,3,3))
        self.assertEqual(self.model.compare(set(),self.cuts),(ALL,)*4)

    def test_zero_cutoff_preserved(self):
        self.assertEqual(credible([self.zero],[1]*5+[0]),33)
        self.assertEqual(credible([[400000,600000,0,0,0,0]],[400000]+[SCALE]*5),3)

    def test_bad_parameters(self):
        self.assertRaises(ValueError,PairPhase,self.prior,self.forest[:-1])
        self.assertRaises(ValueError,self.model.compare,{(self.x,self.y)},[[1]*5]*2)

    def test_no_following_return_needed(self):
        self.assertEqual(self.model.begin(1,'GET',5,self.cuts),(1,)*4)
        self.assertTrue(self.model.tracker.closed(None))
        self.assertTrue(self.model.tracker.returned(2,0,200))
        self.assertEqual(self.model.begin(3,'POST',5,self.cuts),(2,)*4)
