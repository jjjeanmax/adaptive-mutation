"""Missing client rows on a harmless two-line local fixture."""
import unittest

from phase_request_arrival import Call, Result, Seen
from phase_request_completion_set import CompletionModel
from phase_request_handler_history import COUNT
from phase_request_next_exchange import NextExchange, Note
from phase_request_two_lines import ALL, GAP, SCALE


class ExchangeTests(unittest.TestCase):
    def setUp(self):
        tree = dict(phase=[[-1,0,0,0,0,SCALE,0]], owner=[[-1,SCALE,0]],
                    threshold=50, cuts=[50]*6, lookup=[ALL]*COUNT)
        self.obs = NextExchange(CompletionModel(tree), {})
        self.row = Seen('two', 'a', 21)
        self.note = Note('two', 'a', 'a', 21, 21, True)
        self.one(10, 'one')

    def one(self, at, token, name='a', after=None, status=200, rows=(), notes=()):
        call = Call(token, name, 'GET', 0, 0)
        out = self.obs.continuation(at, call, rows, notes=notes)
        self.obs.close(Result(token, after or name, status, False))
        self.assertFalse(self.obs.broken)
        return out

    def decide(self, at=30, **kw):
        self.one(at, 'three', **dict(dict(rows=(self.row,), notes=(self.note,)), **kw))
        return self.obs.recovered

    def test_single_use_and_no_fake_opening(self):
        self.one(20, 'two')
        self.assertTrue(self.decide())
        self.assertFalse(self.obs.tracker.live['a'][3])
        self.assertEqual(self.one(30, 'another').joint, ALL)
        self.assertFalse(self.obs.recovered)
        self.one(40, 'four')
        self.assertFalse(self.obs.recovered)

    def test_real_receipt_takes_precedence(self):
        self.one(20, 'two')
        self.assertFalse(self.decide(rows=(self.row, Seen('one', 'a', 12))))
        self.assertTrue(self.obs.tracker.live['a'][3])

    def test_requires_two_matching_projections(self):
        cases = [((), (self.note,)), ((self.row,), ()), ((self.row,)*2, (self.note,)),
                 ((self.row,), (self.note,)*2),
                 ((self.row,), (self.note, self.note._replace(ok=False))),
                 ((self.row._replace(after='b'),), (self.note,))]
        for rows, notes in cases:
            with self.subTest(rows=rows, notes=notes):
                self.setUp()
                self.one(20, 'two')
                self.assertFalse(self.decide(rows=rows, notes=notes))

    def test_wrong_report(self):
        for delta in [dict(token='alien'), dict(before='b'), dict(after='b'),
                      dict(returned=22), dict(received=30), dict(received=20),
                      dict(returned=True), dict(ok=False), dict(ok=1)]:
            with self.subTest(delta=delta):
                self.setUp()
                self.one(20, 'two')
                self.assertFalse(self.decide(notes=(self.note._replace(**delta),)))

    def test_expiry(self):
        for step in (GAP, GAP+1):
            self.setUp()
            self.one(20, 'two')
            self.assertEqual(self.decide(at=20+step), step==GAP)

    def test_different_line_does_not_consume(self):
        self.one(20, 'two')
        self.one(30, 'other', 'b', rows=(self.row,), notes=(self.note,))
        self.assertFalse(self.obs.recovered)
        self.assertTrue(self.decide(rows=(), notes=()))

    def test_delayed_duplicate(self):
        self.one(20, 'two')
        self.one(25, 'other', 'b', rows=(self.row,), notes=(self.note,))
        self.assertFalse(self.decide())

    def test_no_replay_after_wrong_link(self):
        self.one(20, 'two')
        self.one(25, 'other', 'b', rows=(self.row,), notes=(self.note._replace(before='b'),))
        self.assertFalse(self.decide())

    def test_no_reuse_across_change(self):
        self.one(20, 'two')
        self.one(25, 'move', after='b')
        self.assertFalse(self.decide(name='b'))

    def test_service_success_required(self):
        for value in (None, 401):
            self.setUp()
            self.one(20, 'two', status=value)
            self.assertFalse(self.decide())

    def test_parallel_same_line_not_ordered(self):
        self.one(20, 'other')
        self.one(20, 'two')
        self.assertFalse(self.decide())

    def test_tied_opening_cannot_start_chain(self):
        self.one(10, 'two')
        self.assertFalse(self.decide())

    def test_strictly_earlier_client_row(self):
        self.one(20, 'two')
        self.assertFalse(self.decide(notes=(self.note._replace(received=30),)))

    def test_lost_client_feed_keeps_reply(self):
        for j in range(2, 10):
            self.assertEqual(self.one(10*j, str(j)).joint, ALL)
            self.assertFalse(self.obs.recovered)
