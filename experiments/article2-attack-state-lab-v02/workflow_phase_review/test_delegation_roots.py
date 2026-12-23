"""Synthetic tests of execution exclusivity, independent of grant validity."""
from itertools import product
import json
import unittest

from . import task_delegation as d
from .test_task_cohort import ALL, KEY, OTHER, SOURCES, paired, peer_call, sample
from .test_task_command import capture, create
from .test_task_delegation import POLICY, apply, controller, evidence


def peer_records(key=OTHER):
    grant, use = evidence(key=key)
    # Keep both the operation and its single-use permission distinct.
    grant['body']['leaf'] = use['body']['leaf'] = 'peer-leaf'
    grant['body']['chain'][-1]['id'] = 'peer-leaf'
    use['body']['tx'] = peer_call(key)
    return grant, use


class DelegationRoots(unittest.TestCase):
    def test_partial_peer_without_primary_records(self):
        for phase, (idx, field), first in product(
                ALL, ((0, 'root'), (1, 'root'), (1, 'process')), (True, False)):
            with self.subTest(phase=phase, idx=idx, field=field, first=first):
                peer = peer_records()[idx]
                peer['body'][field] = evidence()[idx]['body'][field]
                records = sample(phase) + (evidence() if phase == 'q0' else [])
                events = [peer] + records if first else records + [peer]
                row = apply(events, [])
                self.assertEqual(row['phases'], ALL)
                self.assertEqual(row['reason'], 'conflicting_delegation')
                self.assertIsNone(row['valid_until_ns'])
                self.assertIn(peer['evidence_id'], row['evidence_ids'])
                self.assertFalse(row['automatic_defender_action_authorized'])

    def test_own_record_points_outside_confirmed_incident(self):
        for phase, (idx, field) in product(ALL[1:], ((0, 'root'), (1, 'root'), (1, 'process'))):
            with self.subTest(phase=phase, idx=idx, field=field):
                bad = evidence()[idx]
                bad['body'][field] = 'foreign'
                bad['evidence_id'] = 'mismatch'
                for guard, extra, reason in ((controller(), [], 'conflicting_delegation'),
                                             (create(), [capture()], 'conflicting_control_identity')):
                    row = apply(sample(phase), [bad] + extra, guard=guard)
                    self.assertEqual(row['phases'], ALL)
                    self.assertEqual(row['reason'], reason)
                    self.assertIn('mismatch', row['evidence_ids'])
                    self.assertEqual(apply([], evidence(), 11, guard)['reason'], reason)

    def test_disjoint_concurrent_tasks(self):
        for phase in ALL:
            controls = evidence() if phase == 'q0' else []
            batch = sample(phase) + controls + paired('q0') + list(peer_records())
            guard = controller()
            rows = guard.cut(10, [KEY, OTHER], guard.events((9, json.dumps(e)) for e in batch))
            self.assertEqual([r['phases'] for r in rows], [[phase], ['q0']])

    def test_incident_use_cannot_change_call_during_delivery(self):
        for phase, field in product(ALL[1:], ('tx', 'client', 'endpoint')):
            with self.subTest(phase=phase, field=field):
                obs = sample(phase)
                good = evidence('items' if phase == 'q1' else 'lookup')[1]
                bad = dict(good, evidence_id='other-call', body={**good['body'], field: 'other'})
                for guard, extra, reason in ((controller(), [], 'conflicting_delegation'),
                                             (create(), [capture()], 'conflicting_control_identity')):
                    first = apply(obs, extra, guard=guard)
                    self.assertEqual(first['phases'], [phase])
                    row = apply([], [bad], 11, guard)
                    self.assertEqual(row['phases'], ALL)
                    self.assertEqual(row['reason'], reason)
                    self.assertIn('other-call', row['evidence_ids'])
                    self.assertEqual(apply([], [good], 12, guard)['reason'], reason)

    def test_observed_use_time(self):
        for phase in ALL[1:]:
            # Registration at 2, service cut at 7. First downstream use at 5
            # only for the two file-based incident profiles.
            last = 5 if phase in ('q3', 'q5') else 7
            for when in (1, 2, last, last+1):
                with self.subTest(phase=phase, observed_ns=when):
                    use = evidence('items' if phase == 'q1' else 'lookup')[1]
                    use['body'].update(observed_ns=when, asof_ns=8)
                    for guard, extra in ((controller(), []), (create(), [capture()])):
                        row = apply(sample(phase), [use] + extra, guard=guard)
                        self.assertEqual(row['phases'], [phase] if 2 <= when <= last else ALL)

    def test_refresh_may_change_cut_but_not_binding_time(self):
        use = evidence()[1]
        for when in (4, 5):
            newer = dict(use, evidence_id='refresh', body=dict(use['body'], observed_ns=when, asof_ns=8))
            for pair in ([use, newer], [newer, use]):
                row = apply(sample('q3'), pair)
                self.assertEqual(row['phases'], ['q3'] if when == 4 else ALL)
                if when != 4:
                    self.assertTrue({'refresh', use['evidence_id']} <= set(row['evidence_ids']))

    def test_process_namespace_and_global_root(self):
        for position in range(4):
            key = list(OTHER)
            key[position] += '-other'
            key = tuple(key)
            for idx, field in ((0, 'root'), (1, 'process')):
                peer = peer_records(key)[idx]
                peer['body'][field] = evidence()[idx]['body'][field]
                guard = d.DelegatedCohort([KEY, key], SOURCES, POLICY)
                row = apply(sample('q3'), [peer], guard=guard)
                expected = ALL if field == 'root' or position == 3 else ['q3']
                self.assertEqual(row['phases'], expected)

    def test_late_claim_and_command_reason(self):
        for guard, extra, reason in ((controller(), [], 'conflicting_delegation'),
                                     (create(), [capture()], 'conflicting_service_witness')):
            before = apply(sample('q5'), extra, guard=guard)
            peer = peer_records()[1]
            peer['body']['process'] = evidence()[1]['body']['process']
            after = apply([], [peer], 11, guard)
            self.assertEqual(before['phases'], ['q5'])
            self.assertNotIn(peer['evidence_id'], before['evidence_ids'])
            self.assertEqual(after['reason'], reason)
            self.assertEqual(after['phases'], ALL)
            self.assertEqual(apply([], [], 12, guard)['reason'], reason)
