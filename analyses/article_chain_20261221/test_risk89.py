import unittest

from risk89 import (reference,paired,reliability,macro_f1,transition_items,
                    anchors,ns)


def sample():
    return dict(cuts=[ns(x) for x in (.2,.25,.3,.35,.4)],
                arrivals=[ns(x) for x in (.21,.26,.31,.36,.41)],
                calls=[0,1,6,2,2],original=[6,0,1,2,2],
                labels=[0,1,1,2,2],segments=[(0,0,ns(.21)),(ns(.21),1,ns(.3)),
                                               (ns(.3),2,ns(.4))],
                stops=[ns(x) for x in (.21,.3,.3,.4,.4)],
                received=[ns(.22),ns(.32)],occurred=[ns(.18),ns(.32)],
                service=[10_000_000]*5,waits=[0]*5)


class TestRiskReview(unittest.TestCase):
    def test_receipt_boundary_and_censoring(self):
        r = sample()
        self.assertEqual(list(reference(r)),[1,1,2,2,None])
        self.assertEqual(list(reference(anchors(r))),[1,None])
        self.assertEqual(anchors(r)['original'],[6,2])
        result = paired([r])
        self.assertEqual(result['cut'][2][3],1)
        self.assertEqual(result['at_use'][2][1],1)
        self.assertEqual(result['at_use'][1][0],1)
        self.assertEqual(sum(map(sum,result['at_use'])),4)

    def test_delayed_old_message_is_not_new_evidence(self):
        r = sample()
        items = list(transition_items(r))
        self.assertEqual([i[:4] for i in items],[(0,1,1,False),(1,2,2,True)])
        r['received'][1] = ns(.35)
        self.assertFalse(list(transition_items(r))[1][3])

    def test_calibration(self):
        t = reliability([(.5,False),(.5,True),(1.,True)])
        self.assertEqual(t['ece'],0.)
        self.assertAlmostEqual(t['brier'],1/6)
        self.assertEqual(t['bins'][9],[1,1,1.])
        self.assertIsNone(reliability([])['brier'])

    def test_unknown_counts_in_f1(self):
        cm = [[int(i==j or j==6) for j in range(7)] for i in range(6)]
        self.assertAlmostEqual(macro_f1(cm),2/3)
