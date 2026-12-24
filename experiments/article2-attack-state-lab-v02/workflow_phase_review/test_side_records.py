"""Falsification tests for the five extra sources of task identity."""
from itertools import product
from unittest import TestCase

from . import test_task_command as command
from . import test_task_delegation as delegation
from . import test_task_intake as intake
from .evaluate import binding_fields
from .test_intake_peers import controls

PROFILES = [('intake', 2), ('delegation', 2), ('command', 3)]
TOKEN = command.capture()['body']['operation_id']


def trial(profile, phase, role):
    if profile == 'intake':
        guard = intake.ti.Intake([intake.KEY, intake.OTHER], intake.SOURCES, intake.POLICY)
        own, peer = controls(phase, role, shared=False)
        start = intake.apply(intake.sample(phase), own, guard=guard)
        return start, peer, lambda e: intake.apply([], [(10, e)], 11, guard)

    own = delegation.evidence() if phase == 'q0' else []
    if profile == 'command':
        guard = command.create()
        own.append(command.capture())
    else:
        guard = delegation.controller()
    if role == 2:
        peer = command.capture(command.OTHER, ref='peer-command')
    else:
        peer = delegation.evidence(key=command.OTHER)[role]
        peer['body']['leaf'] = 'another-leaf'
        if role == 0:
            peer['body']['chain'][-1]['id'] = 'another-leaf'
    if 'tx' in peer['body']:
        peer['body']['tx'] = 'another-tx'  # isolate the token/version checks
    start = delegation.apply(delegation.sample(phase), own, guard=guard)
    return start, peer, lambda e: delegation.apply([], [e], 11, guard)


class SideRecords(TestCase):
    def test_one_concrete_call_one_owner_even_without_peer_tick(self):
        for case in self.cases():
            with self.subTest(case=case):
                start, peer, next_cut = trial(*case)
                self.assertEqual(start['phases'], [case[1]])
                if 'tx' not in peer['body']:
                    continue
                peer['body']['tx'] = command.capture()['body']['tx']
                result = next_cut(peer)
                if peer['body']['kind'] == intake.ti.REQUEST:
                    self.assertEqual(result['phases'], [case[1]])
                else:
                    self.check_veto(result, peer, 'shared_service_call')

    def cases(self):
        for profile, count in PROFILES:
            for phase, role in product(command.ALL, range(count)):
                yield profile, phase, role

    def check_veto(self, row, peer, reason):
        self.assertEqual(row['phases'], command.ALL)
        self.assertEqual(row['reason'], 'conflicting_invocation')
        self.assertEqual(row['conflicts'], [reason])
        self.assertIn(peer['evidence_id'], row['evidence_ids'])
        self.assertIsNone(row['valid_until_ns'])
        self.assertFalse(row['automatic_defender_action_authorized'])

    def test_external_origin_claims_only_veto_matching_tokens(self):
        for case, shared in product(self.cases(), (True, False)):
            with self.subTest(case=case, shared=shared):
                start, peer, next_cut = trial(*case)
                self.assertEqual(start['phases'], [case[1]])
                self.assertNotIn(peer['evidence_id'], start['evidence_ids'])
                if shared:
                    peer['body']['operation_id'] = TOKEN
                result = next_cut(peer)
                if shared:
                    self.check_veto(result, peer, 'shared_operation_token')
                else:
                    self.assertEqual(result['phases'], [case[1]])
                self.assertEqual(start['phases'], [case[1]])

    def test_same_task_requires_one_to_one_token_version(self):
        for case, change in product(self.cases(), ('token', 'version', 'both')):
            with self.subTest(case=case, change=change):
                start, peer, next_cut = trial(*case)
                self.assertEqual(start['phases'], [case[1]])
                b = peer['body']
                b.update(binding_fields(command.KEY))
                if change == 'version':
                    b['operation_id'] = TOKEN
                if change != 'token':
                    b['operation_version'] = 2
                result = next_cut(peer)
                if change == 'both':
                    self.assertEqual(result['phases'], [case[1]])
                else:
                    self.check_veto(result, peer, 'conflicting_operation_version')
