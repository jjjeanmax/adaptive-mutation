from collections import Counter
from copy import deepcopy
import json
from unittest import TestCase

from source_conflict53 import DATA, bounds, feature, restriction


def samples():
    root = DATA / 'internal'
    grid = json.loads((root / 'grid.json').read_bytes())
    wanted = {'issuer_error', 'copies_consistent', 'clean', 'bad_planning', 'no_request'}
    with (root / 'events.jsonl').open('rb') as events, (root / 'received.jsonl').open('rb') as receipts:
        for i, (e, r) in enumerate(zip(events, receipts)):
            name = grid[i // 4][1]
            if name in wanted:
                row = json.loads(e)
                yield name, (row['obs'], row['result'], json.loads(r))
                wanted.remove(name)
                if not wanted:
                    break


class Conflict(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = dict(samples())

    def test_conflict_does_not_identify_which_source_failed(self):
        for name in ('issuer_error', 'copies_consistent', 'bad_planning'):
            row = self.rows[name]
            before = deepcopy(row)
            self.assertEqual(restriction(*row), 'conflict')
            _, part, agreement, requested, planned = feature(*row)
            self.assertEqual((part, agreement, requested != planned), (1, False, True))
            self.assertEqual(row, before)

    def test_agreement_and_fallback_are_separate(self):
        self.assertEqual(restriction(*self.rows['clean']), 'agreement')
        self.assertEqual(restriction(*self.rows['no_request']), 'fallback')

    def test_no_reinstatement_or_future_read(self):
        obs, result, rcpt = deepcopy(self.rows['clean'])
        self.assertEqual(restriction(obs, result, dict(rcpt, accepted=False)), 'prior_veto')
        rcpt['final_authority']['at'] = rcpt['use']
        self.assertEqual(restriction(obs, result, rcpt), 'invalid')

    def test_wrong_binding(self):
        obs, result, rcpt = deepcopy(self.rows['clean'])
        rcpt['final_authority']['request']['part'] += 1
        self.assertEqual(restriction(obs, result, rcpt), 'invalid')

    def test_ceiling(self):
        grouped = {1: Counter(['q0', 'q1', 'q0']), 2: Counter(['q2'])}
        self.assertEqual(bounds(grouped), dict(groups=2, total=4, ceiling=3, mixed=1))
