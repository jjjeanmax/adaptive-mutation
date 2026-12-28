import unittest

from phase_request_arrival import Call, Result, Seen
from phase_request_completion_set import CompletionModel
from phase_request_continuation import ContinuationHistory
from phase_request_handler_history import COUNT, FORWARD, OPEN
from phase_request_prepared_history import PreparedHistory
from phase_request_two_lines import ALL, SCALE


def create(cls):
    tree = dict(phase=[[-1,0,0,0,0,SCALE,0]], owner=[[-1,SCALE,0]],
                threshold=50, cuts=[50]*6, lookup=[ALL]*COUNT)
    return cls(CompletionModel(tree), {})


class TestPreview(unittest.TestCase):
    def setUp(self):
        self.obs = create(PreparedHistory)
        self.call = Call('one','a','POST',0,FORWARD)
        self.result = Result('one','a',200,True)

    def test_not_visible_until_later_tick(self):
        o = self.obs
        o.continuation(1,self.call)
        o.close(self.result)
        self.assertIsNotNone(o._ready)
        self.assertFalse(o.tracker.live)
        self.assertFalse(o._slots[0])
        self.assertEqual(o.kept.last,-1)
        o.continuation(3,Call('two','a','POST',0,0),(Seen('one','a',2),))
        self.assertFalse(o.broken)
        self.assertEqual(o.reused,1)
        self.assertEqual(o.kept.last,1)
        self.assertEqual(o._slots[0][0].token,'one')

    def test_tied_successor_invalidates_singleton(self):
        def replay(o):
            values = []
            for n in range(4):
                name = str(n+1)
                values.append(o.continuation(1,self.call._replace(token=name)))
                o.close(self.result._replace(token=name))
            values.append(o.continuation(4,Call('last','a','POST',0,0),(Seen('1','a',2),)))
            self.assertFalse(o.broken)
            return values, o.tracker.past, o.kept.trails, o._slots, o._fields
        self.assertEqual(replay(self.obs),replay(create(ContinuationHistory)))
        self.assertEqual((self.obs.reused,self.obs.discarded),(0,1))

    def test_invalid_prior_never_reused(self):
        o = self.obs
        o.continuation(5,self.call)
        o.close(self.result)
        self.assertEqual(o.continuation(4,self.call._replace(token='two')).joint,ALL)
        self.assertTrue(o.broken)
        self.assertIsNone(o._ready)

    def test_rotated_alias_at_same_tick(self):
        def tied(o):
            o.continuation(1,self.call._replace(kind=OPEN))
            proof = o.close(Result('one','b',200,False),True,access_source=True)
            self.assertNotIn('a',o.tracker.retired)
            value = o.continuation(1,Call('two','b','GET',0,0),proof=proof)
            o.close(Result('two','b',200,False))
            o.continuation(3,Call('three','b','GET',0,0),(Seen('one','b',2),))
            self.assertFalse(o.broken)
            self.assertIn('a',o.tracker.retired)
            return value, o.tracker.past, o._registrations
        self.assertEqual(tied(self.obs),tied(create(ContinuationHistory)))
