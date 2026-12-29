from unittest import TestCase

from phase_snapshot_refresh import DUE, STEP, Revisions

ALL = list(range(6))


def sample(t, now=0, prev=0, *, reason=None, occurrence=None, received=None,
           key='t', missing=False, final=False):
    first = t % 4 == 0
    reason = reason or ('immediate' if first else 'between_requests')
    request = (t-1 if reason in ('refreshed','uncertain') else t)*STEP
    events = [] if occurrence is None else [
        dict(source='flow', occurred_s=occurrence,
             received_s=(t-.5)/20 if received is None else received)]
    row = dict(session='s', task=key, tick=t, final=final,
               events=events, sources=dict(http=True, auth=not missing, flow=True))
    reply = dict(session='s', task=key, tick=t, cut_ns=t*STEP, request_ns=request,
                 deadline_ns=request+DUE, reason=reason, current=now, interval=prev,
                 possible=[now] if reason in ('immediate','refreshed') else ALL)
    return row, reply


class TestRevisions(TestCase):
    def setUp(self):
        self.model = Revisions()
        self.put = self.model.update

    def test_strict_expiry_including_delay(self):
        self.put(*sample(4))
        s = self.put(*sample(5, 3, 3, occurrence=.2))
        self.assertEqual(s.use(449_999_999), (0, 6, 3, 3, 3))
        self.assertEqual(s.use(450_000_000), (6,)*5)
        self.assertRaises(ValueError, s.use, s.cut-1)

    def test_no_evidence_no_revision(self):
        self.put(*sample(4))
        self.assertEqual(self.put(*sample(5, 4, 4)).calls, (0,)*5)

    def test_late_event_and_exact_boundary(self):
        self.put(*sample(4))
        self.assertEqual(self.put(*sample(5, 3, 3, occurrence=.195, received=.2)).calls,
                         (0, 6, 3, 3, 0))
        self.assertEqual(self.put(*sample(6, 5, 3, occurrence=.2)).calls, (0, 6, 5, 6, 6))
        self.assertEqual(self.put(*sample(7, 5, 5, occurrence=.31)).calls, (0, 6, 5, 5, 5))
        self.assertEqual(self.put(*sample(8, 1, 1)).calls, (1,)*5)

    def test_pending_boundary_is_later(self):
        self.assertEqual(self.put(*sample(4, 0, 6, reason='pending')).calls, (6,)*5)
        self.assertEqual(self.put(*sample(5, 2, 6, reason='refreshed')).calls, (2,)*5)
        self.assertEqual(self.put(*sample(6, 3, 3, occurrence=.24)).calls, (2, 6, 3, 3, 2))

    def test_uncertain_can_recover(self):
        self.put(*sample(4, 0, 6, reason='pending'))
        self.put(*sample(5, 6, 6, reason='uncertain'))
        self.assertEqual(self.put(*sample(6, 4, 4, occurrence=.26)).calls, (6, 6, 4, 4, 4))

    def test_missing_source_disables_cycle(self):
        self.put(*sample(4))
        self.assertEqual(self.put(*sample(5, reason='missing_source', missing=True)).calls, (6,)*5)
        self.assertEqual(self.put(*sample(6, occurrence=.26)).calls, (6,)*5)

    def test_scope_and_order_and_close(self):
        self.put(*sample(4))
        self.assertRaises(ValueError, self.put, *sample(5, key='x'))
        self.assertRaises(ValueError, self.put, *sample(6))
        self.assertRaises(ValueError, self.put, *sample(4))
        self.put(*sample(5, final=True))
        self.assertRaises(ValueError, self.put, *sample(6))

    def test_future_or_invalid_time(self):
        self.put(*sample(4))
        for a,b in [(.21,.25), (.23,.22), (.1,.19), (.2,float('nan'))]:
            self.assertRaises(ValueError, self.put, *sample(5, occurrence=a, received=b))

    def test_mismatch_and_no_followup(self):
        row, answer = sample(4)
        for override in [dict(task='q'),dict(request_ns=1),dict(possible=ALL),
                         dict(reason='pending'),dict(current=True),dict(deadline_ns=1)]:
            self.assertRaises(ValueError, self.put, row, {**answer, **override})
        self.assertEqual(self.put(*sample(4, 6, 6, reason='no_followup', final=True)).calls,
                         (6,)*5)
