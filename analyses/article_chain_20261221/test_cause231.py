"""Tests for attribution and time cuts in the post-hoc 230D audit."""
import json
from pathlib import Path
import unittest

import cause231 as c


def relay(ns):
    return dict(method='POST', path='/relay', status=200, received_s=ns / 1e9)


class CauseTests(unittest.TestCase):
    def test_strict_order_and_inclusive_gap(self):
        self.assertTrue(c.eligible(0, 1, c.GAP, 2, True))
        self.assertFalse(c.eligible(0, 1, c.GAP+1, 2, True))
        self.assertFalse(c.eligible(1, 1, 10, 2, True))
        self.assertFalse(c.eligible(1, 2, 10, 10, True))
        self.assertFalse(c.eligible(1, 2, 10, 11, True))
        self.assertFalse(c.eligible(1, 2, 10, 5, False))

    def test_alternative_assignments_and_visibility(self):
        events = [relay(3), relay(5)]
        returns = [[6], [7]]
        def classify(options, lost=frozenset()):
            return c.actual(options, events, returns, 0, 8, 10, lost)
        self.assertEqual(classify([(0, 0, None)]), ('own', 'own'))
        self.assertEqual(classify([(0, None, 1)]), ('other', 'other'))
        self.assertEqual(classify([(0, 0, 1)], {0}), ('both', 'other'))
        self.assertEqual(classify([(0, None, None)]), ('neither', 'neither'))
        self.assertEqual(classify([(0, 0, None), (0, None, 0)], {0}),
                         ('ambiguous', 'neither'))
        events[1]['status'] = 409
        self.assertEqual(classify([(0, None, 1)]), ('neither', 'neither'))

    def test_pending_return_and_role_flip(self):
        events = [relay(1), relay(3)]
        self.assertEqual(c.actual([(1, 0, 1)], events, [[7], [10]], 1, 5, 10, set()),
                         ('other', 'other'))
        self.assertEqual(c.actual([(1, 0, 1)], events, [[10], [7]], 1, 5, 10, set()),
                         ('own', 'own'))

    def test_coupled_block_preserves_prior_alternatives(self):
        events = [dict(relay(i), source='http', target='local') for i in [1, 2, 6]]
        actors = c.a.REF.ACTORS
        clients = [dict(time_s=t/1e9, actor=actors[lane], status=200)
                   for t, lane in [(3, 0), (4, 1), (7, 0)]]
        roles = c.prior_options(dict(events=events, clients=clients), {2})
        self.assertEqual(roles[2], {(0, 0, 1), (0, 1, 0)})

    def test_measured_archive(self):
        data = json.loads(c.OUT.read_bytes())
        self.assertEqual(data['source'], c.a.c.digest(c.h.SEAL))
        self.assertEqual(data['previous'], c.a.c.digest(c.HERE/'score230d.json'))
        self.assertEqual(data['script'], c.a.c.digest(Path(c.__file__)))
        self.assertEqual(data['gap_ns'], 250_000_000)
        self.assertIsNone(data['corporate'])
        self.assertIsNone(data['delivery'])
        for mode, counts, runs in [('clean', (14, 2, 69), 50),
                                   ('both_bursts', (13, 2, 59), 48)]:
            parts = [data['parts'][f'{name}/{mode}'] for name in ('test', 'r04', 'r06')]
            self.assertEqual(tuple(p['new_errors'] for p in parts), counts)
            total = data['total'][mode]
            self.assertEqual(total['runs'], runs)
            for k in ('new_errors', 'line/0', 'prior/other', 'visible/other', 'free/both',
                      'joint/other/other/other', 'changed/other', 'chosen/other',
                      'singleton_q4', 'union_keeps_q0'):
                self.assertEqual(total[k], sum(counts))
                self.assertEqual(total[k], sum(p[k] for p in parts))
