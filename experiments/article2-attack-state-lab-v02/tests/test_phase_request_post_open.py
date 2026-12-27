"""Passive post-open evidence, with synthetic histories and no archived labels."""
import unittest

from phase_request_handler_history import CATALOG, FORWARD, OPEN, UNKNOWN
from phase_request_post_open import (
    Access, Attempt, DEPTH, Evidence, GAP, develop, profiles, record,
)


OPENED = ('POST', Access(1, OPEN, 0), 200)
A, B = Access(1, CATALOG, 10), Access(1, CATALOG, 20)
START = record(None, *OPENED)
READ = record(START, 'GET', A, 200)
KEYS = profiles(READ, 'GET', B)


def samples(n=10, families=3, validation=2):
    return ([('train', i % families, KEYS, 3) for i in range(n)]
            + [('validation', 10+i, KEYS, 3) for i in range(validation)])


class PostOpen(unittest.TestCase):
    def test_strict_prefix_and_tied_closure(self):
        line = Attempt()
        line.closed(1, [OPENED])
        self.assertIsNone(line.before(1))
        prefix = line.before(2)
        line.closed(2, [('GET', A, 200)])
        self.assertEqual(prefix, START)
        self.assertIsNone(line.before(2))
        self.assertEqual(line.before(3), READ)
        line.closed(3, [('GET', A, 403), ('GET', B, 200)])
        self.assertIsNone(line.before(4))
        with self.assertRaises(ValueError):
            line.closed(3, [OPENED])

    def test_gap_and_depth_include_the_open(self):
        line = Attempt()
        line.closed(0, [OPENED])
        self.assertEqual(line.before(GAP), START)
        self.assertIsNone(line.before(GAP+1))
        line.closed(GAP+1, [('GET', A, 200)])
        self.assertIsNone(line.before(GAP+2))
        trail = START
        for _ in range(DEPTH-1):
            trail = record(trail, 'GET', A, 200)
        self.assertIsNotNone(trail)
        self.assertIsNone(record(trail, 'GET', A, 200))

    def test_reopening_and_incomplete_history(self):
        self.assertEqual(record(READ, *OPENED), START)
        for event, status in [(OPENED[1], 403), (OPENED[1], None),
                              (Access(1, UNKNOWN, None), 200)]:
            self.assertIsNone(record(READ, 'POST', event, status))
        lost = record(READ, 'GET', Access(1, UNKNOWN, None), None)
        self.assertEqual(profiles(lost, 'GET', B), ((CATALOG, 1, 0, 0, 1, 1, 0), None))
        self.assertEqual(profiles(READ, 'GET', Access(1, UNKNOWN, None)), (None, None))

    def test_renaming_and_last_result(self):
        def profile(site, x, y):
            t = record(None, 'POST', Access(site, OPEN, 0), 200)
            for item, status in [(x, 200), (y, 200), (x, 404)]:
                t = record(t, 'GET', Access(site, CATALOG, item), status)
            return profiles(t, 'GET', Access(site, CATALOG, x))
        coarse, fine = profile(1, 10, 20)
        self.assertEqual(profile(9, 75, 4), (coarse, fine))
        self.assertEqual(fine, coarse+(2, 2, 2, 1))

    def test_support_is_unanimous_and_families_disjoint(self):
        self.assertEqual(develop(samples()), [[list(k), 8, 10, 3, 2] for k in KEYS])
        for rows in (samples(n=9), samples(families=2), samples(validation=1),
                     samples()+[('validation', 12, KEYS, 0)]):
            self.assertEqual(develop(rows), [])
        with self.assertRaises(ValueError):
            develop(samples()+[('validation', 0, KEYS, 3)])

    def test_unknown_or_disagreeing_line_keeps_base(self):
        other = profiles(START, 'GET', A)
        model = Evidence(develop(samples())+[[k, 1, 10, 3, 2] for k in other])
        for paths in ([], [KEYS, (None, None)], [KEYS, other], [other, KEYS]):
            self.assertEqual(model.compare(25, paths), (25,)*4)
        self.assertEqual(model.compare(25, [KEYS, (KEYS[0], None)]), (25, 8, 25, 25))
        self.assertEqual(model.compare(8, [other]), (8,)*4)
        self.assertEqual(model.compare(17, [other]), (17,)*4)

    def test_limits_of_transfer_and_agreement(self):
        # A failed transfer still records an attempt. No success can be inferred.
        event = Access(1, FORWARD, 7)
        self.assertEqual(record(READ, 'POST', event, 403), record(READ, 'POST', event, 200))
        # A routine second object read can match both learned profiles for q3.
        model = Evidence(develop(samples()))
        self.assertEqual(model.compare(25, [KEYS]), (25, 8, 8, 8))
