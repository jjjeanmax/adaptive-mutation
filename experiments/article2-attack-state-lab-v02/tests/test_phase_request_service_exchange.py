"""Neutral service receipts and delayed client rows."""
import unittest
from phase_request_arrival import Call, Result, Seen
from phase_request_completion_set import CompletionModel
from phase_request_handler_history import CATALOG, COUNT, OPEN
from phase_request_next_exchange import Note
from phase_request_service_exchange import ServiceExchange
from phase_request_two_lines import ALL, GAP, SCALE


class ServiceTests(unittest.TestCase):
    def setUp(self):
        tree = dict(phase=[[-1,0,0,0,0,SCALE,0]], owner=[[-1,SCALE,0]],
                    threshold=50, cuts=[50]*6, lookup=[ALL]*COUNT)
        self.obs = ServiceExchange(CompletionModel(tree), {})

    def start(self, checked=True, witness=True, status=200, kind=OPEN):
        self.obs.continuation(10, Call('open', 'a', 'POST', 0, kind))
        self.obs.close(Result('open', 'b', status, False), witness, access_source=checked)

    def read(self, token='read', at=20, site=0, client=None, status=200, notes=()):
        rows = ()
        if client:
            rows = (Seen(client, 'b', at-1),)
            notes = (Note(client, 'b', 'b', at-1, at-1, True),)
        self.obs.continuation(at, Call(token, 'b', 'GET', site, CATALOG), rows, notes=notes)
        self.obs.close(Result(token, 'b', status, False))
        self.assertFalse(self.obs.broken)
        return self.obs.recovered

    def test_only_first_without_client(self):
        self.start()
        self.assertTrue(self.read())
        self.assertFalse(self.obs.tracker.live['b'][3])
        self.assertFalse(self.read('more', 30))
        self.assertFalse(self.read('last', 40, client='more'))

    def test_each_step_needs_evidence(self):
        self.start()
        self.assertTrue(self.read())
        self.assertTrue(self.read('more', 30, client='read'))
        self.assertFalse(self.read('last', 40, client='read'))

    def test_no_synthetic_status_or_authority(self):
        for opts in (dict(checked=False), dict(witness=None), dict(status=None), dict(kind=0)):
            self.setUp()
            self.start(**opts)
            self.assertFalse(self.read())

    def test_change_of_service(self):
        self.start()
        self.assertFalse(self.read(site=1))

    def test_same_tick(self):
        self.start()
        self.assertFalse(self.read(at=10))

    def test_expired(self):
        self.start()
        self.assertFalse(self.read(at=11+GAP))

    def test_same_tick_repeat(self):
        self.start()
        self.assertTrue(self.read())
        self.assertFalse(self.read('second', 20))
        self.assertFalse(self.read('third', 30, client='second'))

    def test_reject_ambiguous_opening(self):
        self.start()
        self.assertFalse(self.read(notes=(Note('open','a','c',12,12,False),)))

    def test_earlier_failure(self):
        self.start()
        self.assertTrue(self.read(status=409))
        self.assertFalse(self.read('next',30,client='read'))
