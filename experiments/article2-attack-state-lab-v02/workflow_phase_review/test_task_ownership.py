"""Synthetic owner-side collision checks. No external incident data."""
from concurrent.futures import ThreadPoolExecutor
from threading import Event
import unittest

from .change_trial import assignment, run
from .evaluate import binding_fields
from .task_assignment import make_registration
from .task_ownership import OperationOwners
from .task_receiver import decision_digest
from .task_refresh import TaskRefresh
from .task_replay import TaskPhaseObserver


class Clock:
    def __init__(self, domain):
        self.domain = domain
        self.time = 1

    def now_ns(self):
        return self.time


class OwnershipTests(unittest.TestCase):
    key = ('entity', 'session', 'epoch', 'resource', 'clock', 'first')

    def setUp(self):
        self.registry = OperationOwners()

    def owner(self, key, clock):
        cfg = dict(binding_fields(key), sources=assignment.SOURCES, origin_ns=0, period_ns=10, tick_count=3)
        return TaskRefresh(cfg, clock, operation_owners=self.registry)

    def deliver(self, key, token='op'):
        clock = Clock(key[4])
        owner = self.owner(key, clock)
        identity = binding_fields(key)
        events = run.events(identity, 'exercise', 'healthy', 1, 1, token)
        registration = make_registration(identity, token, 1, 1, events)
        events.append(registration)
        owner.advance([e['evidence_id'] for e in events], operation_id=token)
        owner.bind_assignment(registration['body'], registration['evidence_id'])
        observer = TaskPhaseObserver(key, assignment.SOURCES, measured_work=True)
        for event in events:
            observer.receive(event['evidence_id'], event['source_id'], event['body'], 2)
        row = dict(observer.decide(10), type='decision', issued_ns=11, observer_profile=run.WORK_VERSION)
        clock.time = 12
        owner.accept(row, dict(identity, receiver_clock_domain=clock.domain, tick_ns=10, received_ns=12,
                               observed_phase_sets=dict(context=row['context_only_phases'], combined=row['phases']),
                               decision_sha256=decision_digest(row)))
        proof = dict(identity, kind='first', operation_id=token, received_ns=11, sha256='b' * 64)
        owner.acknowledge(proof, route='exercise', expected_sha256=proof['sha256'])
        return owner, clock

    def blocked(self, owner, status='operation_conflict'):
        result = owner.inspect()
        self.assertEqual(result['status'], status)
        for field in ('stream_phase', 'owner_phase', 'required_phase', 'confirmed_phase', 'unbound_owner_phase'):
            self.assertIsNone(result[field])
        self.assertFalse(result['automatic_defender_action_authorized'])

    def test_conflict_invalidates_both_deliveries_and_survives_peer_exit(self):
        for index in (3, 4, 5):
            with self.subTest(field=index):
                other = list(self.key)
                other[index] = 'different'
                token = f'op-{index}'
                first, _ = self.deliver(self.key, token)
                self.assertEqual(first.inspect()['confirmed_phase'], 'q3')
                second, _ = self.deliver(tuple(other), token)
                self.blocked(first)
                self.blocked(second)
                second.finish()
                self.blocked(first)

    def test_namespaces_and_distinct_tokens(self):
        first, _ = self.deliver(self.key)
        for index in (0, 1, 2, 5):
            key = list(self.key)
            key[index] = 'different'
            other, _ = self.deliver(tuple(key), 'next' if index == 5 else 'op')
            self.assertEqual(other.inspect()['owner_phase'], 'q3')
            self.assertEqual(first.inspect()['owner_phase'], 'q3')

    def test_missing_operation_token_suppresses_previously_accepted_phase(self):
        first, _ = self.deliver(self.key)
        first.advance(['next'])
        self.blocked(first, 'missing_operation_id')

    def test_parallel_registration_precedes_inspection_clock_sample(self):
        first, clock = self.deliver(self.key)
        registering, inspecting = Event(), Event()

        def registration_time():
            registering.set()
            self.assertTrue(inspecting.wait(3))
            clock.time = 13
            return 500

        class PeerClock:
            domain = 'other'
            now_ns = staticmethod(registration_time)

        peer = self.owner((*self.key[:4], 'other', 'second'), PeerClock())
        check = self.registry.check

        def signal_check(*args):
            inspecting.set()
            return check(*args)

        self.registry.check = signal_check
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(peer.advance, ['parallel'], operation_id='op')
            self.assertTrue(registering.wait(3))
            result = first.inspect()
            self.assertEqual(pending.result(), (500, 1))
        self.assertEqual((result['status'], result['checked_ns']), ('operation_conflict', 13))
        self.blocked(peer)
