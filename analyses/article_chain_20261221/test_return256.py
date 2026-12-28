"""Cross-check chronology and calibration without using scenario labels."""
import json
import unittest

import capture256 as c
from phase_request_return_rank import History, Phase, options, rank


class PrefixTest(unittest.TestCase):
    def setUp(self):
        self.model = Phase(json.loads(c.MODEL.read_bytes()),
                           json.loads(c.fit.OUT.read_bytes())['owner'])

    def test_equal_or_later_returns_do_not_enter(self):
        events = [(1, ('a', 's', (1, '/'), 'GET'), ('s', 200)),
                  (5, ('b', 's', (1, '/'), 'GET'), ('s', 200)),
                  (5, ('c', 's', (1, '/'), 'GET'), ('s', 200)),
                  (8, ('d', 's', (1, '/'), 'GET'), ('s', 200))]
        new = list(c.hidden(events, [(5, 'a'), (5, 'b'), (6, 'c')], 0, 'clean'))
        self.assertEqual(new[:3], list(c.hidden(events[:3], [], 0, 'clean')))
        self.assertEqual(new[1], new[2])
        self.assertEqual(new[3][0][0][0].received, 6)
        self.assertEqual(len(new[3][0][0][0].history), 3)
        edited = events[:1] + [(5, ('r', 'new', (1, '/'), 'GET'), ('z', 403))]
        self.assertEqual(new[:2], list(c.hidden(edited, [], 0, 'clean')))

    def test_no_future_return(self):
        ev = [(1, 0, ('GET', 1, 2), 200), (2, None, 1, 200),
              (3, 1, ('POST', 0, 3), 201), (4, None, 0, 201)]
        first = list(c.fit.frames(ev, 0, 'clean'))
        alt = list(c.fit.frames(ev[:2]+[(3, 1, ('POST', 0, 3), 403)], 0, 'clean'))
        self.assertEqual(first, alt)
        opposite = list(c.fit.frames([(t, j, x if j is not None else 1-x, y)
                                      for t, j, x, y in ev], 0, 'clean'))
        for (_, left), (_, right) in zip(first, opposite, strict=True):
            self.assertEqual(self.model.scores(options(*left), left[-1]),
                             self.model.scores(options(*right), right[-1]))

    def test_higher_resolution_only_changes_ranks(self):
        s = History((), 15, 0, 21, (2, 4))
        r = History((), 20, 0, 24, (5, 6))
        self.assertNotEqual(rank(s, r, 25, 1), rank(s, r, 25, 10))
        self.assertEqual(rank(s, r, 25, 1), rank(s._replace(
            last=150, received=210, pauses=(20, 40)),
            r._replace(last=200, received=240), 250, 1))
