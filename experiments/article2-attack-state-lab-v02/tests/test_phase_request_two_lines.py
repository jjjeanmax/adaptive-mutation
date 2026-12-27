from unittest import TestCase
from phase_request_two_lines import (ALL, GAP, SCALE, Alternatives, Joint,
                                     describe, tree, winner, apply)


class AssignmentTests(TestCase):
    def setUp(self):
        self.obs = Alternatives()

    def test_matched_return_narrows_history(self):
        a = self.obs
        self.assertEqual(len(a.begin(0,'GET',5)),1)
        self.assertTrue(a.closed(200))
        self.assertEqual(len(a.states),2)
        self.assertTrue(a.returned(2,1,200))
        self.assertEqual(len(a.states),1)
        pair, = a.begin(3,'GET',5)
        self.assertEqual(pair[0],describe((),'GET',5))
        self.assertNotEqual(pair[1],pair[0])

    def test_overlap_two_hypotheses(self):
        a = self.obs
        a.begin(1,'GET',0)
        a.closed(200)
        xs = a.begin(2,'POST',1)
        self.assertEqual(len(xs),2)
        self.assertTrue(all((u is None)!=(v is None) for u,v in xs))
        a.closed(200)
        self.assertTrue(a.returned(3,0,200))
        self.assertTrue(a.returned(4,1,200))
        self.assertEqual(len(a.states),2)
        self.assertEqual(len(a.begin(5,'POST',1)),2)

    def test_missing_status_stays_missing(self):
        a = self.obs
        a.begin(1,'GET',0)
        a.closed(None)
        a.returned(2,0,200)
        pair, = a.begin(3,'GET',0)
        self.assertEqual(pair[0],describe(((0,0,0),),'GET',0))
        self.assertNotEqual(pair[0],describe(((0,1,0),),'GET',0))

    def test_deferred_collision(self):
        a = self.obs
        a.begin(0,'GET',5)
        a.closed(401)
        a.begin(1,'GET',3)
        a.closed(200)
        self.assertTrue(a.returned(2,0,200))
        self.assertEqual(len(a.states),1)
        pair, = a.begin(3,'GET',3)
        self.assertIsNone(pair[1])
        self.assertEqual(pair[0],describe(((0,1,3),),'GET',3))

    def test_no_stale_state_after_gap(self):
        for delta in (GAP,GAP+1):
            a = Alternatives()
            a.begin(0,'GET',5)
            a.closed(200)
            a.returned(1,0,200)
            pair, = a.begin(delta,'GET',5)
            self.assertEqual(pair[0]==pair[1],delta>GAP)

    def test_incomplete_overlap_overflow_and_order(self):
        for invalid in (False,True):
            a = Alternatives()
            a.begin(1,'GET',2)
            a.closed(200)
            self.assertFalse(a.returned(2 if invalid else 1,0,400 if invalid else 200))
            self.assertFalse(a.begin(3,'GET',2))
        a = Alternatives(1)
        a.begin(0,'GET',1)
        self.assertFalse(a.closed(200))
        self.assertEqual(a.reason,'capacity')
        self.assertFalse(a.begin(2,'GET',1))
        a = Alternatives()
        for i in range(2):
            a.begin(i,'GET',0)
            a.closed(200)
        self.assertFalse(a.begin(2,'GET',0))
        self.assertEqual(a.reason,'overlap')


class EstimateTests(TestCase):
    def setUp(self):
        self.model = Joint([[0,1,1,2],[-1,SCALE,0,0,0,0,0],[-1,0,0,0,0,SCALE,0]],
                           [[0,1,1,2],[-1,950000,50000],[-1,50000,950000]])
        self.a = describe((),'GET',1)
        self.b = describe((),'POST',2)

    def test_exchange(self):
        p,q = self.model.compare([(self.a,self.b)]),self.model.compare([(self.b,self.a)])
        self.assertEqual(p[:3],q[:3])
        self.assertEqual((p[3],q[3]),(2,1))
        self.assertEqual(p[0][0],17)
        self.assertEqual(p[2],(16,950000))
        self.assertEqual(apply(p[2],96),ALL)
        self.assertEqual(apply(p[2],95),16)

    def test_history_alternatives_never_vote_one_another_away(self):
        p = self.model.compare([(self.a,None),(None,self.b)])
        self.assertEqual([x[0] for x in p[:3]],[17,17,17])
        self.assertEqual(p[3],3)
        self.assertEqual(winner((1,1)),(ALL,0))

    def test_definite_answer_does_not_prune_old_lines(self):
        a = self.model
        out,owners = a.begin(1,'GET',0,(50,50,50))
        self.assertEqual((out,owners),((1,1,1),3))
        self.assertTrue(a.tracker.closed(200))
        self.assertEqual(len(a.tracker.states),2)
        self.assertEqual(a.begin(1,'GET',0,(50,50,50)),((ALL,ALL,ALL),3))

    def test_no_incorrect_authority(self):
        self.assertRaises(ValueError,tree,[[0,0,0,0]],6,1)
        self.assertRaises(ValueError,tree,[[-1,0,0]],2,1)
        self.assertRaises(ValueError,tree,[[-1,0,SCALE+1]],2,1)
        self.assertEqual(apply((1,SCALE),101),ALL)
