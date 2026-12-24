"""Fictional boundary tests. No network, archive or model required."""
from decimal import Decimal
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import signals118 as x
from signals118 import MS


def http(t=100,method='GET',status=200,service=1,delay=1):
    return dict(occurred_s=t/1000,received_s=(t+delay)/1000,source='http',
                method=method,status=status,local_ref=[service,2])


def visible(events=(),returns=()):
    return x.features((5,98*MS,99*MS,100*MS,105*MS),
                      [http(98,service=0),http(),*events],
                      [(155*MS,105*MS,0,200),*returns],200*MS)


class Signals(unittest.TestCase):
    def test_silence_even_with_delayed_old_packet(self):
        self.assertIn('silence',visible([http(104,delay=60)]))

    def test_available_change_and_other_lane(self):
        tags=visible([http(150,'POST',401,service=2)],[(171*MS,121*MS,1,401)])
        self.assertTrue({'changed_method','changed_status','outside_pair','other_lane','no_same_lane'}<=tags)
        self.assertNotIn('same_lane_changed_status',tags)

    def test_same_lane(self):
        tags=visible(returns=[(170*MS,120*MS,0,401)])
        self.assertTrue({'same_lane_changed_status','same_lane','post'}<=tags)
        self.assertNotIn('other_lane',tags)

    def test_exact_arrival_forbidden(self):
        with self.assertRaises(ValueError):
            visible([http(150,delay=50)])
        with self.assertRaises(ValueError):
            visible(returns=[(200*MS,150*MS,0,200)])

    def test_phase_edges_and_half_open_delivery(self):
        m=x.marks([(10,11,'direct_legit',None),(9,12,'direct_agent',None),
                   (14,20,'client_agent',13),(20,21,'auth',None)],10,20,22)
        self.assertTrue({'routine_no_agent','raw_agent','prior_arrival'}<=m)
        self.assertFalse({'agent','raw_auth','none'}&m)

    def test_lost_and_late(self):
        m=x.marks([(10,None,'auth',None),(13,20,'flow',None)],10,20,21)
        self.assertTrue({'none','both_missing','arrived_while_processing','raw_flow','raw_auth'}<=m)
        self.assertNotIn('any',m)

    def test_fractional_left(self):
        m=x.marks([(10,12,'auth',None)],Decimal('10.5'),15,16)
        self.assertTrue({'none_in_archive','prior_only'}<=m)

    def test_background_records_are_not_assigned(self):
        m=x.marks([(12,13,k,None) for k in ('auth','flow','internal','direct_ambiguous')],10,15,16)
        self.assertTrue({'any','no_agent','unattributed_only'}<=m)
        self.assertFalse({'none_even_if_ambiguous','routine_no_agent'}&m)

    def test_return_may_come_from_older_phase(self):
        m=x.marks([(11,12,'client_agent',8)],10,15,16)
        self.assertTrue({'agent','possibly_previous_return'}<=m)

    def test_cut_has_left_limit(self):
        ref=([0,10,20],[0,4,0])
        self.assertEqual(x.outcome(ref,10,11,20,20,4),(1,1,2,4))
        self.assertEqual(x.outcome(ref,10,11,21,22,4),(1,2,2,0))

    def test_reentry_does_not_pass_for_unchanged_interval(self):
        with self.assertRaises(ValueError):
            x.outcome(([0,10,20],[5,0,5]),5,8,21,22,5)

    def test_grouping_by_observable_features_only(self):
        groups={(4,frozenset()):x.Counter(right=1,wrong=3),
                (5,frozenset()):x.Counter(wrong=1),
                (5,frozenset({'post'})):x.Counter(right=4)}
        c=x.collisions(groups)
        self.assertEqual((c['wrong_mixed'],c['removable_if_keep_all_right'],
                          c['min_unweighted_mistakes']),(3,1,1))

if __name__=='__main__':
    unittest.main()
