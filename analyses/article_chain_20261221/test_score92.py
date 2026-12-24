import unittest

from score92 import transition_detail
from bound92 import available


def trial():
    return dict(cuts=[200000000,250000000,300000000,350000000,400000000],
                arrivals=[201000000,251000000,301000000,351000000,401000000],
                leaders=[0,None,None,None,1], labels=[0,1,1,1,1],calls=[0,6,6,6,0],
                stops=[200000000,500000000,500000000,500000000,500000000],
                segments=[(0,0,200000000),(200000000,1,500000000)],
                occurred=[199000000,200000000],received=[300000000,400000000])


class BoundaryTests(unittest.TestCase):
    def test_strict_receipt_and_inclusive_freshness(self):
        events = [dict(received_s=.15 + 1e-8,occurred_s=.09),
                  dict(received_s=.30,occurred_s=.2)]
        self.assertEqual(list(available(events))[:3],[False,True,False])
        self.assertEqual(len(list(available([]))),120)
        at_cut = [dict(received_s=.15,occurred_s=.12)]
        self.assertEqual(at_cut[0]['received_s']+.05,.2)
        self.assertFalse(next(available(at_cut)))

    def test_stale_record_cannot_displace_newer_observation(self):
        events = [dict(received_s=.33,occurred_s=.02),
                  dict(received_s=.25,occurred_s=.24)]
        self.assertEqual(list(available(events))[:3],[False,True,False])

    def test_exact_cut_and_stale_arrival(self):
        r=trial()
        d=transition_detail([r])
        self.assertNotIn('q0_first',d)
        self.assertEqual(d['q0']['late'],1)
        self.assertEqual(d['q0']['max_timely'],0)
        self.assertEqual(d['q1_from_0']['repeat'],1)
        self.assertEqual(d['q1_first_unseen']['as_0'],1)
        r['received'][1]-=1
        self.assertEqual(transition_detail([r])['q1_first_seen']['wrong'],1)

    def test_unavailable_never_increases_upper_bound(self):
        r=trial()
        r['calls'][-1]=6
        r['leaders'][-1]=None
        d=transition_detail([r])['q1']
        self.assertEqual((d['n'],d['unavailable'],d['max_timely'],d['unknown']),(1,1,0,1))

    def test_bad_reference(self):
        r=trial()
        r['labels'][-1]=0
        with self.assertRaises(ValueError):
            transition_detail([r])


if __name__=='__main__':
    unittest.main()
