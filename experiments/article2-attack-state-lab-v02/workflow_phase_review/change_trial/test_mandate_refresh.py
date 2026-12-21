"""Use-time checks on independent owner copies of simulated scope observations."""
from copy import deepcopy
from types import SimpleNamespace
import unittest

from . import eve_serial as s
from ..lab03_bridge import diagnose_task
from ..task_mandate import CHECK, GRANT, REVIEW
from ..task_receiver import decision_digest
from ..task_refresh import TaskRefresh, required_references
from ..task_replay import TaskPhaseObserver
from ..task_stream import WORK_VERSION


class MandateRefreshTests(unittest.TestCase):
    key = ('actor', 'session', 'epoch', 'resource', 'clock', 'task')

    def enroll(self, *, phase='q0', omit=None, at_start=False, at_tick=False, skip_ref=None,
               ticket='ticket', resource='directory', queue_token='op', serial_only=False, reviews=False,
               renew=False, registry=None):
        self.identity = s.run.binding_fields(self.key)
        sources = dict(s.SERIAL, mandate=dict(kinds=[GRANT, CHECK], max_age_ns=21))
        if reviews:
            sources['mandate'] = dict(kinds=[GRANT, CHECK, REVIEW], max_age_ns=55)
        if renew:
            sources['mandate']['renew_each_tick'] = True
            sources['mandate']['max_age_ns'] = 80
        self.cfg = dict(self.identity, origin_ns=0, period_ns=20, tick_count=3, sources=sources)
        clock = SimpleNamespace(domain='clock', now_ns=lambda: self.now)
        self.owner = TaskRefresh(self.cfg, clock, operation_owners=registry)
        observer = TaskPhaseObserver(self.key, s.SERIAL if serial_only else sources, measured_work=True)
        self.observer = observer
        events = s.assertions(self.key, 'op', 1, 10, phase, 'healthy')
        registration = events[-1]
        reply = dict(operation='op', version=1, nonce='queue', resource=s.resource(phase), parts=0)
        queue = s.census(self.key, dict(reply=reply, sent_ns=10))
        self.execution = s.current(self.key, dict(reply=dict(reply, nonce='service-ref'), sent_ns=11))
        self.proofs = []

        def mandate(ref, kind, when, **extra):
            body = dict(self.identity, source_id='mandate', kind=kind, asof_ns=when,
                        operation_version=1, ticket='ticket', resource_kind='directory', **extra)
            return dict(evidence_id=ref, source_id='mandate', body=body)

        def observe(event):
            if event['evidence_id'] != omit:
                self.owner.observe_scope(**event)
                self.proofs.append(dict(event, available_ns=self.now))

        grant = mandate('grant', GRANT, 5)
        check = mandate('lookup', CHECK, 13, operation_id='op')
        self.now = 10 if at_start else 6
        observe(grant)
        if not serial_only:
            s.feed(observer, grant, 6)
        self.now = 10
        refs = [e['evidence_id'] for e in [grant, check, *events, queue, self.execution]]
        if reviews:
            refs.extend(['review', 'other-review', 'queue-2', 'queue-3'])
        if skip_ref:
            refs.remove(skip_ref)
        self.owner.advance(refs, operation_id='op')
        self.owner.bind_assignment(registration['body'], registration['evidence_id'])
        self.now = 12
        self.owner.observe_execution(**self.execution)
        for event in [*events, queue, self.execution]:
            s.feed(observer, event, 12)
        local_queue = deepcopy(queue)
        local_queue['body']['items'][0]['operation_id'] = queue_token
        observe(local_queue)
        self.now = 20 if at_tick else 14
        if not serial_only:
            s.feed(observer, check, 14)
        local_check = deepcopy(check)
        local_check['body'].update(ticket=ticket, resource_kind=resource)
        observe(local_check)
        self.row = dict(observer.decide(20), type='decision', issued_ns=21, observer_profile=WORK_VERSION)
        self.assertEqual(self.row['phases'], [phase])
        self.now = 22

    def receipt(self):
        return dict(self.identity, tick_ns=self.row['tick_ns'], received_ns=self.row['tick_ns'] + 2,
                    receiver_clock_domain='clock',
                    observed_phase_sets=dict(context=self.row['context_only_phases'], combined=self.row['phases']),
                    decision_sha256=decision_digest(self.row))

    def blocked(self):
        result = self.owner.inspect()
        self.assertNotEqual(result['status'], 'current')
        self.assertNotIn('unbound_owner_phase', result)
        for field in ('stream_phase', 'owner_phase', 'required_phase', 'confirmed_phase'):
            self.assertIsNone(result[field], (field, result))
        self.assertFalse(result['automatic_defender_action_authorized'])

    def test_complete_reproduction_and_exclusive_lifetime(self):
        self.enroll()
        self.assertEqual(required_references(self.row), set(self.row['evidence_ids']))
        self.assertTrue({'grant', 'queue', 'lookup', 'service-ref'} <= required_references(self.row))
        self.owner.accept(self.row, self.receipt())
        self.proofs[0]['body']['ticket'] = 'edited'
        self.now = 25
        result = self.owner.inspect()
        self.assertNotIn('unbound_owner_phase', result)
        self.assertEqual((result['status'], result['owner_phase'], result['required_phase']),
                         ('current', 'q0', 'q0'))
        self.now = 26
        self.blocked()

    def test_all_three_observations_and_their_exact_references_are_required(self):
        for options in (dict(omit='grant'), dict(omit='lookup'), dict(omit='queue'), dict(skip_ref='grant'),
                        dict(ticket='other'), dict(resource='file'), dict(queue_token='parallel'),
                        dict(at_start=True), dict(at_tick=True), dict(serial_only=True)):
            with self.subTest(options=options):
                self.enroll(**options)
                self.owner.accept(self.row, self.receipt())
                self.blocked()

    def test_forged_decision_fields_are_not_local_observations(self):
        for change in (dict(valid_until_ns=27), dict(mandate_status='outside_mandate'),
                       dict(mandate_evidence_ids=['other', 'lookup']), dict(mandate_code='B'),
                       dict(snapshot_ns=11), dict(evidence_ids=['grant', 'queue', 'lookup'])):
            with self.subTest(change=change):
                self.enroll()
                self.row.update(change)
                self.owner.accept(self.row, self.receipt())
                self.blocked()

    def test_bridge_needs_registered_scope_and_exact_independent_bodies(self):
        self.enroll()

        def inspect(proofs, enrollment):
            return diagnose_task(self.row, enrollment=enrollment, receipt=self.receipt(), now_ns=self.now,
                                 execution=dict(self.execution, available_ns=12), scope_proofs=proofs)

        self.assertEqual(inspect(self.proofs, self.cfg)['diagnostic_states'], ['q0'])
        self.assertIn('missing_mandate_registration',
                      inspect(self.proofs, dict(self.cfg, sources=s.SERIAL))['blocking'])
        self.assertIn('unverified_mandate', inspect(None, self.cfg)['blocking'])
        self.proofs[1]['body']['task_id'] = 'neighbor'
        self.assertIn('unverified_mandate', inspect(self.proofs, self.cfg)['blocking'])

    def test_later_conflict_and_operation_retirement_revoke_the_original_answer(self):
        for case in ('change', 'finish', 'conflict'):
            self.enroll()
            self.owner.accept(self.row, self.receipt())
            self.assertEqual(self.owner.inspect()['status'], 'current')
            if case == 'change':
                self.owner.advance(['other-ref'], operation_id='next')
            elif case == 'finish':
                self.owner.finish()
            else:
                lookup = dict(self.proofs[-1])
                del lookup['available_ns']
                self.assertEqual(self.owner.observe_scope(**lookup)['available_ns'], 14)
                lookup['body']['ticket'] = 'conflict'
                with self.assertRaisesRegex(ValueError, 'conflicting scope'):
                    self.owner.observe_scope(**lookup)
            self.blocked()

    def test_no_mandate_is_required_to_report_a_nonroutine_phase(self):
        self.enroll(phase='q3', omit='grant')
        self.owner.accept(self.row, self.receipt())
        result = self.owner.inspect()
        self.assertNotIn('unbound_owner_phase', result)
        self.assertEqual((result['status'], result['owner_phase']), ('current', 'q3'))

    def test_unregistered_or_malformed_update_cannot_leave_live_routine_decision(self):
        for change in (dict(evidence_id='extra'), dict(source_id='execution'), dict(body={})):
            self.enroll()
            self.owner.accept(self.row, self.receipt())
            self.assertEqual(self.owner.inspect()['status'], 'current')
            queue = dict(self.proofs[1], **change)
            del queue['available_ns']
            with self.assertRaises(ValueError):
                self.owner.observe_scope(**queue)
            self.blocked()

    def test_next_version_needs_fresh_ticket(self):
        self.enroll()
        self.owner.accept(self.row, self.receipt())
        grant = self.proofs[0]
        with self.assertRaisesRegex(ValueError, 'conflicting scope'):
            self.owner.observe_scope('grant-2', 'mandate', dict(grant['body'], operation_version=2, asof_ns=22))
        self.blocked()

    def review(self, *, revoked=False, stamp=24, **extra):
        body = dict(self.identity, source_id='mandate', kind=REVIEW, asof_ns=stamp, revoked=revoked,
                    operation_version=1, ticket='ticket', resource_kind='directory', operation_id='op')
        body.update(extra)
        return dict(body=body, source_id='mandate', evidence_id='review')

    def initial(self):
        self.enroll(reviews=True)
        self.assertEqual(self.row['mandate_evidence_ids'], ['grant', 'lookup'])
        self.owner.accept(self.row, self.receipt())
        self.assertEqual(self.owner.inspect()['owner_phase'], 'q0')

    def update_queue(self, index=2, stamp=22):
        reply = dict(operation='op', version=1, nonce=f'queue-{index}', resource='directory', parts=index - 1)
        queue = s.census(self.key, dict(reply=reply, sent_ns=stamp))
        self.now = stamp + 1
        self.owner.observe_scope(**queue)
        s.feed(self.observer, queue, self.now)
        self.blocked()

    def deliver_second(self):
        self.row = dict(self.observer.decide(40), type='decision', issued_ns=41, observer_profile=WORK_VERSION)
        self.now = 42
        self.owner.accept(self.row, self.receipt())

    def test_updated_snapshot_needs_separate_current_review(self):
        self.initial()
        self.update_queue()
        self.now = 25
        review = self.review()
        self.owner.observe_scope(**review)
        s.feed(self.observer, review, self.now)
        self.blocked()
        self.deliver_second()
        self.assertEqual(self.row['mandate_evidence_ids'], ['grant', 'lookup', 'review'])
        self.assertEqual(self.owner.inspect()['owner_phase'], 'q0')
        self.assertEqual(self.owner.observe_scope(**review)['available_ns'], 25)
        self.assertEqual(self.owner.inspect()['owner_phase'], 'q0')
        self.update_queue(3, 43)

    def test_strict_receiver_rejects_reuse_even_if_first_tick_missing(self):
        self.enroll(reviews=True, renew=True)
        # A stale observer can deliver an otherwise well-formed earlier prefix.
        self.row.update(tick_ns=40, issued_ns=41)
        self.now = 42
        outcome = diagnose_task(self.row, enrollment=self.cfg, receipt=self.receipt(), now_ns=self.now,
                                execution=dict(self.execution, available_ns=12), scope_proofs=self.proofs)
        self.assertIn('unverified_mandate', outcome['blocking'])
        self.owner.accept(self.row, self.receipt())
        self.blocked()

    def test_strict_receiver_can_renew_twice(self):
        self.enroll(reviews=True, renew=True)
        self.owner.accept(self.row, self.receipt())
        self.assertEqual(self.owner.inspect()['owner_phase'], 'q0')
        for i, ref in ((2, 'review'), (3, 'other-review')):
            tick = i*20
            self.update_queue(i, tick-18)
            self.now = tick-15
            item = dict(self.review(stamp=tick-16), evidence_id=ref)
            self.owner.observe_scope(**item)
            s.feed(self.observer, item, self.now)
            self.row = dict(self.observer.decide(tick), type='decision', issued_ns=tick+1,
                            observer_profile=WORK_VERSION)
            self.now = tick+2
            self.assertEqual(self.row['phases'], ['q0'])
            self.owner.accept(self.row, self.receipt())
            self.assertEqual(self.owner.inspect()['owner_phase'], 'q0')

    def test_revocation_retires_q0_before_tick_without_new_snapshot(self):
        self.initial()
        self.now = 25
        self.owner.observe_scope(**self.review(revoked=True))
        self.blocked()
        # A stale observer may still issue q0, without the local review.
        self.deliver_second()
        self.assertEqual(self.row['phases'], ['q0'])
        self.blocked()

    def test_valid_observer_review_cannot_replace_missing_late_or_revoked_local_fact(self):
        for case in ('missing', 'late', 'revoked', 'stale', 'ticket'):
            with self.subTest(case=case):
                self.initial()
                self.update_queue()
                s.feed(self.observer, self.review(), 25)
                self.now = 40 if case == 'late' else 25
                if case != 'missing':
                    self.owner.observe_scope(**self.review(revoked=case == 'revoked',
                                            stamp=21 if case == 'stale' else 24,
                                            ticket='other' if case == 'ticket' else 'ticket'))
                self.deliver_second()
                self.assertEqual(self.row['phases'], ['q0'])
                self.blocked()

    def test_freshness_rule_for_a_row_with_only_the_initial_lookup(self):
        self.initial()
        self.update_queue()
        # Reproduce what the original (immutable) contract would have sent.
        self.row.update(snapshot_ns=22, tick_ns=40, issued_ns=41, work_evidence_ids=['queue-2'])
        self.row['evidence_ids'] = sorted((set(self.row['evidence_ids']) - {'queue'}) | {'queue-2'})
        self.now = 42
        self.owner.accept(self.row, self.receipt())
        self.blocked()

    def test_review_cannot_be_substituted_reissued_or_added_to_legacy_sources(self):
        for case in ('token', 'issuer', 'version', 'repeat', 'reissue', 'unregistered'):
            with self.subTest(case=case):
                if case == 'unregistered':
                    self.enroll()
                    self.owner.accept(self.row, self.receipt())
                else:
                    self.initial()
                self.now = 25
                review = self.review()
                if case in ('repeat', 'reissue'):
                    self.owner.observe_scope(**review)
                    if case == 'repeat':
                        review['body']['revoked'] = True
                    else:
                        review['evidence_id'] = 'other-review'
                if case == 'token':
                    review['body']['operation_id'] = 'neighbor'
                if case == 'issuer':
                    review['source_id'] = 'service'
                if case == 'version':
                    review['body']['operation_version'] = 2
                with self.assertRaises(ValueError):
                    self.owner.observe_scope(**review)
                self.blocked()
