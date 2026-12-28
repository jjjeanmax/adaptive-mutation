"""Audit first-event and matched-pair evidence without the private archive."""
import json
import unittest

import early257 as e


def event(source, when, key='a', target='outer'):
    return dict(source=source, occurred_s=when, received_s=when, request_id=key,
                target_scope_id=target, target=target)


def sample(*extra):
    http = event('http', 1)
    http['occurred_s'] = 0.9
    return dict(events=[*extra, http], public_session_rotations=[], observation_end_s=2)


class Early(unittest.TestCase):
    def test_strict_order_and_causal_clock(self):
        for stamp in (0.99, 1, 1.01):
            auth = event('auth', stamp)
            auth['occurred_s'] = 0.85
            row = list(e.records(sample(auth)))[0][1]
            self.assertEqual(row['received_before'], int(stamp < 1))
            self.assertEqual(row['http_occurred_before'], 1)
            self.assertEqual(row['linked'], 1)

    def test_rotation_is_not_delivery(self):
        doc = sample()
        doc['public_session_rotations'] = [dict(request_id='a', time_s=0.25,
                                                target_scope_id='outer')]
        row = list(e.records(doc))[0][1]
        self.assertEqual(row['including_rotation_stamp'], 1)
        self.assertEqual(row['received_before'], 0)
        second = list(e.records(sample(event('flow', 0.75))))[0][1]
        stats = e.paired(row, second)
        self.assertEqual(stats['received_before_both'], 0)
        self.assertEqual(stats['received_before_either'], 1)
        self.assertEqual(stats['including_rotation_stamp_both'], 1)

    def test_related_and_late_keys_are_not_direct(self):
        aux = event('flow', 0.1, 'b', 'peer')
        aux['downstream_request_id'] = 'a'
        doc = sample(aux, event('http', 0.3, 'b', 'peer'), event('http', 2, 'c'))
        rows = list(e.records(doc))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][1]['linked'], 0)

    def test_conflicts_are_rejected(self):
        for extra in ((event('http', 1),), (event('flow', 0.5, 'other'),),
                      (event('auth', 0.1, target='other'),),
                      (event('auth', 0.1), event('auth', 0.2))):
            with self.assertRaises(ValueError):
                list(e.records(sample(*extra)))

    def test_public_totals(self):
        result = json.loads(e.DEST.read_bytes())
        self.assertEqual(result['script'], e.a.c.digest(e.HERE/'early257.py'))
        cells = result['cells']
        for field in ('n', 'linked', 'received_before', 'including_rotation_stamp'):
            for group, prefix in [('all', ''), ('first', 'first_')]:
                self.assertEqual(cells[group][field],
                                 sum(cells[f'{prefix}q{q}'][field] for q in range(6)))
        self.assertEqual(cells['all']['n'], 6088)
        self.assertEqual(cells['all']['received_before'], 4)
        self.assertEqual(cells['all']['including_rotation_stamp'], 5)
        self.assertEqual(cells['first']['n'], 93)
        self.assertEqual(cells['first']['including_rotation_stamp'], 0)
        self.assertEqual(result['pairs']['q3']['n'], 3)
        self.assertEqual(result['pairs']['q3']['linked_either'], 0)
        self.assertEqual(sum(m['received_before_either'] for m in result['pairs'].values()), 0)
