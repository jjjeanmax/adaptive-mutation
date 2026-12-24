"""Fictional boundary tests, no labels supplied to the model."""
from decimal import Decimal
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
from edges115 import inspect, journal, availability, s

MS=1_000_000


def audit(t,events=(),at=310):
    return inspect(([0,t*MS],[3,4]),events,(200*MS,at*MS,3,2,3))


class Edges(unittest.TestCase):
    def test_exact_issue_edge(self):
        name,window,c=audit(300,[(300*MS,301*MS,'auth')])
        self.assertEqual((name,window),('wrong','after_cut'))
        self.assertEqual((c['used_equal_boundary'],c['cut_none'],c['receipt_none']),(1,1,0))

    def test_fractional_transition_before_issue(self):
        name,window,c=audit(Decimal('299.9999999'))
        self.assertEqual((name,window),('wrong','by_cut'))
        self.assertEqual(c['left_not_yet_observable'],0)

    def test_transition_exactly_at_receipt(self):
        name,window,c=audit(310,[(300*MS,305*MS,'auth'),(310*MS,310*MS,'flow')])
        self.assertEqual((name,window),('wrong','after_cut'))
        self.assertEqual((c['receipt_equal_boundary'],c['receipt_none']),(1,1))

    def test_request_left_limit(self):
        _,window,c=audit(200)
        self.assertEqual((window,c['correct_at_request']),('by_cut',1))
        _,window,c=audit(199)
        self.assertEqual((window,c['already_wrong']),('stable',1))

    def test_correct_stable_vs_censored(self):
        name,window,c=audit(311,[(300*MS,310*MS,'direct')])
        self.assertEqual((name,window,c['receipt_none']),('gain','stable',1))
        with self.assertRaises(ValueError):
            audit(311,at=24_000)

    def test_reentry_does_not_restore_original_interval(self):
        ref=([0,250*MS,305*MS],[3,4,3])
        name,window,c=inspect(ref,[(270*MS,280*MS,'auth')],(200*MS,310*MS,3,2,3))
        self.assertEqual((name,window),('gain','both'))
        self.assertEqual((c['multiple'],c['own_cut_none'],c['cut_none']),(1,0,1))

    def test_interval_and_receipt_boundaries(self):
        events=[(20,21,'direct'),(30,40,'flow'),(31,35,'auth'),(36,39,'peer')]
        self.assertEqual(availability(events,30,36,40),{'auth'})
        self.assertEqual(availability(events,30,36,41),{'flow','auth'})

    def test_internal_service_record(self):
        _,_,c=audit(240,[(241*MS,250*MS,'peer'),(255*MS,300*MS,'direct')])
        self.assertEqual((c['cut_none'],c['cut_no_primary'],c['receipt_no_primary']),(0,1,0))
        self.assertEqual((c['arrived_during_processing'],c['first_primary_during_processing']),(0,1))

    def test_event_assigned_to_wrong_batch_is_rejected(self):
        e=dict(occurred_s=.18,received_s=.2,source='http',target='peer')
        with self.assertRaises(ValueError):
            journal([e],[[e]])
        self.assertEqual(journal([e],[[],[e]]),[(180*MS,200*MS,'peer')])

    def test_bad_clock(self):
        with self.assertRaises(ValueError):
            audit(220,at=299)
