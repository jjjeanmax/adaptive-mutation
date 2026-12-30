import unittest

from phase_request_renewal import Renewal, Decision, rate, choose
from phase_request_prefix_odds import PrefixOdds
from test_phase_request_anonymous import Model
from test_phase_request_prefix_odds import source


def fixture():
    return Renewal(Model(), [source(),source()])


def advance(s, t, lane, op='G', code=200):
    answers = s.issue_at(t,'GET',op)
    s.observe(code)
    s.returned_at(t+1,lane,code)
    return answers


class RenewalTest(unittest.TestCase):
    def test_radius_support_and_scale(self):
        self.assertIsNone(rate(list(range(1,8)),3))
        self.assertIsNone(rate([3]*8,3))
        self.assertIsNone(rate(list(range(1,10)),0))
        self.assertEqual(rate(list(range(1,9)), 4),(5,24))
        self.assertEqual(rate([x*7 for x in range(1,9)], 28),(5,168))
        self.assertEqual(rate(list(range(1,9)),1),(4,36))

    def test_both_populations_required(self):
        sources = [[(1,5),(1,5)],[(1,100),(9,10)]]
        self.assertIsNone(choose([(21,1),(1,1)],sources))
        self.assertEqual(choose([(2000,1),(1,1)],sources),0)

    def test_no_current_status_or_owner(self):
        a,b = fixture(),fixture()
        self.assertEqual(advance(a,10,0),advance(b,10,1,code=409))
        self.assertEqual(a.last,[11,None])
        self.assertEqual(b.last,[None,11])
        self.assertEqual(list(a.samples[0]),[])

    def test_no_ambiguous_gap(self):
        a = fixture()
        advance(a,1,0)
        advance(a,3,1)
        a.issue_at(6,'GET','C')
        a.observe(200)
        a.issue_at(7,'GET','D')
        a.observe(200)
        a.returned_at(9,0,200)
        a.returned_at(10,1,200)
        self.assertFalse(any(a.samples))
        self.assertEqual(a.last_op,[None,None])
        advance(a,15,0)
        self.assertEqual(list(a.samples[0]),[(9,15,None)])

    def test_order_and_invalid_results(self):
        a = fixture()
        advance(a,5,0)
        self.assertRaises(ValueError,a.issue_at,3,'GET','D')
        self.assertRaises(ValueError,a.issue_at,6,'GET','D',units=(0,))
        self.assertRaises(ValueError,a.issue,'GET','D')
        self.assertRaises(ValueError,a.returned,0,200)
        self.assertRaises(ValueError,a.returned_at,7,0,200)
        self.assertFalse(any(a.returns))
        advance(a,8,1)

    def test_overlap_before_block_close(self):
        a = fixture()
        a.issue_at(5,'GET','G')
        a.observe(200)
        a.issue_at(6,'GET','C')
        a.observe(409)
        a.returned_at(8,0,409)
        decisions = a.issue_at(9,'GET','D')
        self.assertEqual(len(set(decisions)),1)
        a.observe(201)
        a.returned_at(10,0,201)
        a.returned_at(11,1,200)
        self.assertEqual(list(a.samples[0]),[(8,9,('C',False))])
        self.assertEqual(a.last,[10,11])

    def test_baseline_and_rescaling(self):
        a,b = fixture(),fixture()
        base = PrefixOdds(Model(), [source(),source()])
        for i in range(42):
            lane = int(i%4==2)
            op = ('G','D','C')[i%3]
            t = (i+2)**2
            x = a.issue_at(t,'GET',op,units=(1,10000000))
            y = b.issue_at(7*t,'GET',op)
            self.assertEqual(x[:4],y)
            self.assertEqual(x[4:],(x[0],)*3)
            z = base.issue('GET',op)
            self.assertEqual(x[0],Decision(z.strict,z.strict_lane))
            base.observe(200)
            base.returned(lane,200)
            for s,k in [(a,1),(b,7)]:
                s.observe(200)
                s.returned_at(k*(t+1),lane,200)

    def test_clock_seeded_from_prior_resolved_records_only(self):
        a = fixture()
        for i in range(40):
            advance(a,10*(i+1),i%2)
        self.assertEqual([len(x) for x in a.samples],[19,19])
        self.assertEqual(list(a.samples[0])[-1],(371,390,('G',True)))
        a.issue_at(430,'GET','G')
        self.assertEqual([len(x) for x in a.samples],[19,19])
