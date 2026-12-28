"""One-use admission must not depend on inferred handlers or service IDs."""
import unittest
from phase_request_arrival import Call, Result, Seen
from phase_request_changed_exchange import ChangedExchange, changed
from phase_request_completion_set import CompletionModel
from phase_request_handler_history import CATALOG, COUNT, DESCRIBE, UNMAPPED
from phase_request_next_exchange import Note
from phase_request_two_lines import ALL, SCALE


class ChangedTests(unittest.TestCase):
    def setUp(self):
        self.prev = Call('two', 'key', 'GET', 0, CATALOG)
        self.next = self.prev._replace(token='three')

    def test_equal_or_missing(self):
        for j in (0, CATALOG, UNMAPPED):
            current = self.next._replace(service=1, kind=j)
            self.assertFalse(changed(self.prev, current))
            self.assertFalse(changed(current, self.prev))

    def test_known_other(self):
        self.assertTrue(changed(self.prev, self.next._replace(kind=DESCRIBE)))

    def test_verb_survives_unknown_kinds(self):
        self.assertTrue(changed(self.prev._replace(kind=0),
                                self.next._replace(method='POST', kind=0)))

    def run_pair(self, prev, current, *, inferred=False):
        tree = dict(phase=[[-1,0,0,0,0,SCALE,0]], owner=[[-1,SCALE,0]],
                    threshold=50, cuts=[50]*6, lookup=[ALL]*COUNT)
        obs = ChangedExchange(CompletionModel(tree),
                              {('GET', 10):(True, CATALOG)} if inferred else {})
        obs.continuation(10, prev._replace(token='one'))
        obs.close(Result('one', 'key', 200, False))
        obs.continuation(20, prev)
        obs.close(Result('two', 'key', None if inferred else 200, False), size=10)
        obs.continuation(30, current, (Seen('two', 'key', 22),),
                         notes=(Note('two', 'key', 'key', 22, 23, True),))
        self.assertFalse(obs.broken)
        return obs.recovered

    def test_change_only(self):
        self.assertTrue(self.run_pair(self.prev, self.next._replace(kind=DESCRIBE)))
        self.assertFalse(self.run_pair(self.prev, self.next))

    def test_unknown_stays_unknown(self):
        self.assertFalse(self.run_pair(self.prev._replace(kind=0),self.next))
        self.assertFalse(self.run_pair(self.prev._replace(kind=0),
                                       self.next._replace(kind=DESCRIBE), inferred=True))
