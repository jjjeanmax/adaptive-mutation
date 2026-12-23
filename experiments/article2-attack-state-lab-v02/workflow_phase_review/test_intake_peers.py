"""Synthetic scope records for two tasks on a common registration clock."""
from itertools import product
from types import SimpleNamespace
from unittest import TestCase

from .evaluate import binding_fields
from .task_assignment import digest
from .task_delegation import signature
from .task_intake import Intake, live
from .task_stream import Registration
from .test_task_intake import KEY, OTHER, PHASES, POLICY, SOURCES, apply, pair, sample


def controls(phase, role, key=OTHER, *, shared=True):
    mechanism = 'q3' if phase == 'q0' else phase
    own = pair(mechanism, phase == 'q0')
    _, peer = pair(mechanism, phase != 'q0', key)[role]
    body = peer['body']
    body['tx'] = 'another-tx'
    if 'ticket' in body:
        body['ticket'] = 'another-ticket'
    if shared:
        body['operation_id'] = own[0][1]['body']['operation_id']
    peer['evidence_id'] = digest([peer['source_id'], body])
    return own, peer


class IntakePeerTests(TestCase):
    def assert_conflict(self, row, peer):
        self.assertEqual(row['phases'], list(PHASES))
        self.assertEqual(row['conflicts'], ['shared_operation_token'])
        self.assertIn(peer['evidence_id'], row['evidence_ids'])
        self.assertIsNone(row['valid_until_ns'])
        self.assertFalse(row.get('scope_consistent', False))
        self.assertFalse(row['automatic_defender_action_authorized'])

    def test_equal_arrival_peer_before_or_after_target(self):
        for phase, role in product(PHASES, (0, 1)):
            with self.subTest(phase=phase, role=role):
                own, peer = controls(phase, role)
                same_time = [own[1]] + [(9, e) for e in sample(phase)]
                answers = []
                for batch in ([(9, peer)] + same_time, same_time + [(9, peer)]):
                    guard = Intake([KEY, OTHER], SOURCES, POLICY)
                    row = apply([], [own[0]] + batch, guard=guard)
                    self.assert_conflict(row, peer)
                    answers.append(row)
                self.assertEqual(*answers)

    def test_arrival_at_cut_only_vetoes_subsequent_cuts(self):
        roster = [dict(binding_fields(key), origin_ns=9, period_ns=1, tick_count=3)
                  for key in (KEY, OTHER)]
        for phase, role in product(PHASES, (0, 1)):
            with self.subTest(phase=phase, role=role):
                own, peer = controls(phase, role)
                stream = Registration(SimpleNamespace(domain=KEY[4], now_ns=lambda: 13))
                batch = own + [(9, e) for e in sample(phase)] + [(10, peer)]
                stream.pending.extend((t, signature(e)) for t, e in batch)
                first, second, third = (r for r in live(roster, SOURCES, stream, POLICY)
                                        if r['task_id'] == KEY[-1])
                self.assertEqual(first['phases'], [phase])
                self.assertNotIn(peer['evidence_id'], first['evidence_ids'])
                self.assertEqual(first['valid_until_ns'], 21)
                self.assert_conflict(second, peer)
                self.assert_conflict(third, peer)

    def test_distinct_token_or_distinct_epoch_is_unrelated(self):
        other_epoch = (*OTHER[:2], 'another-epoch', *OTHER[3:])
        for phase, role, shared in product(PHASES, (0, 1), (False, True)):
            key = other_epoch if shared else OTHER
            with self.subTest(phase=phase, role=role, key=key):
                own, peer = controls(phase, role, key, shared=shared)
                guard = Intake([KEY, key], SOURCES, POLICY)
                row = apply(sample(phase), own + [(9, peer)], guard=guard)
                self.assertEqual(row['phases'], [phase])
                self.assertEqual(row['conflicts'], [])
                self.assertTrue(row['scope_consistent'])
                self.assertNotIn(peer['evidence_id'], row['evidence_ids'])
                self.assertEqual(row['valid_until_ns'], 21)
