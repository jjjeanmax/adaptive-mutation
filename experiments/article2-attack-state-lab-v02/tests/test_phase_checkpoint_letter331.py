"""An email is neither proof of approval nor a phase."""
from dataclasses import replace
import unittest

from phase_checkpoint_letter331 import Request, Letter, Dispatch, Delivery, evidence


class TestEarlyLetter(unittest.TestCase):
    def setUp(self):
        letter = Letter('a@local', 'b@local', 'Please approve', 'item-123 version: 3')
        self.at = Request('b', 's2', 'item-123', 10., 100)
        self.s = Dispatch(Request('a', 's1', '', 1., 5), letter, (3., 25, 'id', 70))
        self.d = Delivery(Request('b', 's2', '', 5., 40), letter, 1, 'id', 70)

    def test_strict(self):
        self.assertEqual(evidence(self.at, 2, [self.s], [self.d]*2), ((1,1,1,1), ('3',)*4))

    def test_unavailable_or_unbound_receipt(self):
        for r in (None, (5., 25, 'id', 70), (3., 25, '', 70), (3., 25, 'id', 71),
                  (3., 25, 'other', 70), (3., 40, 'id', 70)):
            self.assertEqual(evidence(self.at, 2, [replace(self.s, receipt=r)], [self.d])[0],
                             (1,1,1,0))

    def test_later_send_does_not_invalidate_unique(self):
        for r in (replace(self.s.at, clock=10.), replace(self.s.at, stamp=100)):
            self.assertEqual(evidence(self.at, 2, [self.s,replace(self.s, at=r)], [self.d])[0],
                             (1,1,1,1))
        self.assertEqual(evidence(self.at, 2, [self.s]*2, [self.d])[0], (1,1,0,0))

    def test_receive_before_current_group_and_time(self):
        for batch in (None, 1):
            self.assertEqual(evidence(self.at, batch, [self.s], [self.d])[0], (1,0,0,0))
        for kw in (dict(session='else'), dict(actor='else'), dict(clock=10.), dict(stamp=100)):
            d = replace(self.d, at=replace(self.d.at, **kw))
            self.assertEqual(evidence(self.at, 2, [self.s], [d])[0], (1,0,0,0))

    def test_distinct_sender_and_exact_fields(self):
        for kw in (dict(session='s2'), dict(actor='b')):
            s = replace(self.s, at=replace(self.s.at, **kw))
            self.assertEqual(evidence(self.at, 2, [s], [self.d])[0], (0,1,0,0))
        for kw in (dict(sender='a@other'), dict(recipient='b@other'), dict(subject='Other')):
            d = replace(self.d, letter=replace(self.d.letter, **kw))
            self.assertEqual(evidence(self.at, 2, [self.s], [d])[0], (1,1,0,0))

    def test_conflicting_versions_or_partial_key(self):
        s = replace(self.s, letter=replace(self.s.letter, body='item-123 version 2 version 3'))
        self.assertIsNone(evidence(self.at, 2, [s], [])[1][0])
        self.assertEqual(evidence(replace(self.at, object_id='item-12'), 2,
                                  [s], [self.d])[0], (0,0,0,0))
