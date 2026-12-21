"""Regression tests for application against authoritative task state, on the ordinary /2 output."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from tempfile import TemporaryFile
from threading import Barrier, Event, Lock
import unittest

from workflow_phase_review.relation import PHASE_REQUIREMENTS
from workflow_phase_review.task_replay import COMPLETION, INVENTORY, NATIVE, TaskPhaseObserver
from workflow_phase_review.task_stream import WORK_VERSION
from .conditional_use import ConditionalUse
from .conditional_use_trial import audit, report


KEY = ('entity', 'sid', 'epoch-1', 'scope', 'local-test-clock', 'task-A')


def live_row(tick=100, *, refreshed=0):
    mechanism = PHASE_REQUIREMENTS['q5'][0]
    sources = {'context': {'kinds': ['incident_exclusive_task', mechanism, INVENTORY], 'max_age_ns': 200},
               'work': {'kinds': [NATIVE], 'operation_code_map': {'read': 'B'}, 'max_age_ns': 200}}
    observer = TaskPhaseObserver(KEY, sources, measured_work=True)
    records = [('context', 'case', 'incident_exclusive_task', {}),
               ('context', 'goal', mechanism, {'operation_id':'op'}),
               ('context', 'inventory', INVENTORY, {'member_ids': ['goal']}),
               ('work', 'active', NATIVE, {'complete': True, 'items':[{'operation_id':'op',
                                                                        'operation_type':'read'}]})]
    for i, (source, ref, kind, body) in enumerate(records, start=refreshed+1):
        observer.receive(ref, source, dict(binding=list(KEY[:5]), task_id=KEY[5], kind=kind,
                                          source_id=source, asof_ns=i, **body), i)
    return dict(observer.decide(tick), type='decision', issued_ns=tick+1, observer_profile=WORK_VERSION)


class ConditionalUseTests(unittest.TestCase):
    def owner(self, now, key=KEY):
        return ConditionalUse(key[:5], key[5], origin_ns=0, period_ns=100, tick_count=3, now_ns=now)

    def test_apply_and_finish_each_linearizes_and_retry_does_not_duplicate_marker(self):
        row = live_row()
        clock = iter((0, 110, 125, 130, 170))
        owner = self.owner(clock.__next__)
        first = owner.apply(row)
        self.assertEqual((first['applied'], first['phase'], first['use_ns']), (True,'q5',110))
        self.assertEqual(owner.apply(row)['status'], 'duplicate_or_superseded')
        first['phase'] = 'q1'
        owner.markers[0]['phase'] = 'q4'
        self.assertEqual(owner.markers[0]['phase'], 'q5')
        self.assertEqual(owner.finish(), 130)
        self.assertEqual(owner.finish(), 130)
        self.assertEqual(owner.apply(row)['status'], 'task_finished')
        self.assertEqual(len(owner.markers), 1)

    def test_finish_before_arrival_and_delayed_close_notice(self):
        clock = iter((0, 105, 110))
        owner = self.owner(clock.__next__)
        owner.finish()
        result = owner.apply(live_row())
        self.assertEqual((result['status'], result['applied'], owner.markers), ('task_finished', False, ()))

    def test_application_waiting_during_file_close_sees_terminal_state(self):
        row = live_row()
        owner = self.owner(iter((0, 105, 110)).__next__)
        close_started, waiting_for_lock, allow_close = Event(), Event(), Event()
        class ObservedLock:
            """Signal actual contention while retaining the ordinary lock semantics."""
            def __init__(self):
                self.lock = Lock()

            def __enter__(self):
                if not self.lock.acquire(blocking=False):
                    waiting_for_lock.set()
                    self.lock.acquire()

            def __exit__(self, *exc):
                self.lock.release()

        owner._lock = ObservedLock()
        with TemporaryFile() as file, ThreadPoolExecutor(max_workers=2) as pool:
            def close():
                close_started.set()
                self.assertTrue(allow_close.wait(timeout=5))
                file.close()

            closing = pool.submit(owner.finish, close=close)
            try:
                self.assertTrue(close_started.wait(timeout=5))
                applying = pool.submit(owner.apply, row)
                self.assertTrue(waiting_for_lock.wait(timeout=5))
                self.assertFalse(applying.done())
                self.assertFalse(file.closed)
            finally:
                allow_close.set()
            self.assertEqual(closing.result(timeout=5), 105)
            self.assertTrue(file.closed)
            self.assertEqual(applying.result(timeout=5)['status'], 'task_finished')
        self.assertFalse(owner.markers)

    def test_resource_close_failure_seals_use_and_is_not_repeated(self):
        owner = self.owner(iter((0, 105, 110)).__next__)
        def fail_close():
            raise OSError('injected file close failure')

        with self.assertRaisesRegex(OSError, 'injected file close failure'):
            owner.finish(close=fail_close)
        self.assertEqual(owner.finish(close=lambda: self.fail('unexpected second close')), 105)
        self.assertEqual(owner.apply(live_row())['status'], 'task_finished')
        self.assertFalse(owner.markers)

    def test_native_q0_and_completion_with_exact_positive_reason(self):
        source = {'context': {'kinds': ['benign_exclusive_task', COMPLETION], 'max_age_ns': 300}}
        observer = TaskPhaseObserver(KEY, source, measured_work=True)
        def observe(kind, stamp):
            observer.receive(kind, 'context', dict(binding=list(KEY[:5]), task_id=KEY[5], kind=kind,
                                                   source_id='context', asof_ns=stamp), stamp)
        def decide(tick):
            return dict(observer.decide(tick), type='decision', issued_ns=tick+1, observer_profile=WORK_VERSION)
        def owner():
            return ConditionalUse(KEY[:5], KEY[5], origin_ns=0, period_ns=100, tick_count=3,
                                  now_ns=iter((0, 110, 210)).__next__, eligible_phases=('q0',))
        observe('benign_exclusive_task', 10)
        row = decide(100)
        service = owner()
        self.assertEqual((row['phases'], row['reason'], row['task_applicability']),
                         (['q0'], 'independently_authorized_exclusive_task', 'unverified'))
        self.assertTrue(service.apply(row)['applied'])
        self.assertEqual(owner().apply(dict(row, reason='closed_task_mechanisms'))['status'], 'ineligible_estimate')
        self.assertEqual(self.owner(iter((0,110)).__next__).apply(row)['status'], 'ineligible_estimate')
        observe(COMPLETION, 150)
        closed = decide(200)
        self.assertEqual(closed['task_applicability'], 'closed')
        self.assertEqual(service.apply(closed)['status'], 'ineligible_estimate')
        self.assertEqual(len(service.markers), 1)

    def test_all_binding_fields_and_task_instance_are_required(self):
        owner = self.owner(iter([0] + [120]*7).__next__)
        original = live_row()
        for index in range(6):
            with self.subTest(index=index):
                foreign = list(KEY)
                foreign[index] += '-other'
                result = owner.apply(dict(original, binding=foreign[:5], task_id=foreign[5]))
                self.assertEqual(result['status'], 'foreign_task')
        self.assertTrue(owner.apply(original)['applied'])

    def test_expired_or_future_or_off_grid_or_retrospective_decision(self):
        row = live_row()
        for changed, use_ns, reason in [
                ({'issued_ns':None}, 150, 'invalid_issue_time'),
                ({'issued_ns':160}, 150, 'invalid_issue_time'),
                ({'issued_ns':99}, 150, 'invalid_issue_time'),
                ({'tick_ns':101}, 150, 'off_grid'),
                ({'tick_ns':400, 'issued_ns':401}, 405, 'off_grid'),
                ({'issued_ns':200}, 200, 'expired'),
                ({}, 200, 'expired'),
                ({'observer_profile':'Lab02-context-task-replay/3'}, 150, 'invalid_decision')]:
            with self.subTest(changed=changed, use_ns=use_ns):
                owner = self.owner(iter((0,use_ns)).__next__)
                self.assertEqual(owner.apply(dict(row, **changed))['status'], reason)
                self.assertFalse(owner.markers)

    def test_active_owner_cannot_supply_a_missing_or_ambiguous_phase(self):
        row = live_row()
        for change in ({'phases':['q3','q5']}, {'phases':['q1']}, {'input_error':'lost'},
                       {'reason':'incident_task_mechanism_open'}, {'task_applicability':'closed'}):
            with self.subTest(change=change):
                owner = self.owner(iter((0,110,112)).__next__)
                self.assertEqual(owner.apply(dict(row, **change))['status'], 'ineligible_estimate')
                self.assertEqual(owner.apply(row)['status'], 'duplicate_or_superseded')
                self.assertFalse(owner.markers)

    def test_new_tick_and_other_live_task_are_separate(self):
        clock = iter((0,110,210,220))
        owner = self.owner(clock.__next__)
        other = self.owner(iter((0,120)).__next__, (*KEY[:5], 'task-B'))
        first, next_row = live_row(), live_row(tick=200, refreshed=100)
        self.assertTrue(owner.apply(first)['applied'])
        self.assertTrue(owner.apply(next_row)['applied'])
        self.assertEqual(owner.apply(first)['status'], 'duplicate_or_superseded')
        self.assertFalse(other.apply(first)['applied'])
        self.assertEqual(len(owner.markers), 2)
        self.assertFalse(other.markers)

    def test_expired_evidence_is_not_extended_by_an_active_owner_or_by_the_grid(self):
        row = live_row(tick=200)
        self.assertEqual(row['valid_until_ns'], row['issued_ns'])
        for expiry, status in ((201, 'expired_evidence'), (210, 'expired_evidence'),
                               (None, 'unverified_evidence_lifetime'), (True, 'unverified_evidence_lifetime'),
                               (211, 'applied')):
            with self.subTest(expiry=expiry):
                owner = self.owner(iter((0, 210, 211)).__next__)
                receipt = owner.apply(dict(row, valid_until_ns=expiry))
                self.assertEqual(receipt['status'], status)
                self.assertEqual(len(owner.markers), int(status == 'applied'))
                self.assertEqual(owner.apply(row)['status'], 'duplicate_or_superseded')
        legacy = live_row()
        del legacy['valid_until_ns']
        self.assertFalse(self.owner(iter((0,110)).__next__).apply(legacy)['applied'])

    def test_competing_finish_and_application_yield_only_service_linearizations(self):
        row = live_row()
        with ThreadPoolExecutor(max_workers=2) as pool:
            for _ in range(32):
                owner = self.owner(iter((0,110,111)).__next__)
                start = Barrier(3)
                def apply():
                    start.wait(timeout=5)
                    return owner.apply(row)
                def finish():
                    start.wait(timeout=5)
                    return owner.finish()
                result, end = pool.submit(apply), pool.submit(finish)
                start.wait(timeout=5)
                decision, finished = result.result(timeout=5), end.result(timeout=5)
                self.assertEqual(decision['applied'], decision['use_ns'] < finished)
                self.assertEqual(len(owner.markers), int(decision['applied']))
                self.assertIn(decision['status'], ('applied', 'task_finished'))


class ConditionalUseAuditTests(unittest.TestCase):
    folder = Path(__file__).with_name('conditional_use_measured')

    def pair(self, condition):
        # Decode fresh in-memory copies for each mutation. Never run the collector.
        decisions, refs = [(self.folder / name).read_bytes().splitlines()
                           for name in ('decisions.jsonl', 'file_intervals.jsonl')]
        for line, reference in zip(decisions, refs):
            pred = json.loads(line)
            if pred['condition'] == condition:
                ref = json.loads(reference)
                audit(pred, ref)
                return pred, ref
        self.fail('missing condition ' + condition)

    def test_measured_archive_reproduces_without_recollection(self):
        self.assertEqual(report(self.folder), json.loads((self.folder / 'result.json').read_bytes()))

    def test_closure_reservation_cannot_precede_check_when_file_closes_after_use(self):
        pred, ref = self.pair('active')
        pred['service_finish'] = pred['check_lo'] - 1
        with self.assertRaisesRegex(ValueError, 'service closure'):
            audit(pred, ref)

    def test_child_cannot_issue_during_read_after_exit(self):
        pred, ref = self.pair('active')
        pred['decision']['issued_ns'] = pred['receive_lo'] + 1
        self.assertLessEqual(pred['decision']['issued_ns'], pred['receive_hi'])
        with self.assertRaisesRegex(ValueError, 'inconsistent clocks'):
            audit(pred, ref)

    def test_ambiguity_cannot_claim_positive_authorization(self):
        pred, ref = self.pair('no_authorization')
        pred['decision']['reason'] = 'independently_authorized_exclusive_task'
        with self.assertRaisesRegex(ValueError, 'unsupported ambiguity'):
            audit(pred, ref)

    def test_context_and_work_must_match_only_registered_input(self):
        for field, altered in [('context_only_phases', ['q5']), ('context_only_evidence_ids', []),
                               ('work_evidence_used', True), ('work_evidence_ids', ['foreign']),
                               ('queue_status', 'received'), ('snapshot_ns', 1)]:
            with self.subTest(field=field):
                pred, ref = self.pair('active')
                pred['decision'][field] = altered
                with self.assertRaisesRegex(ValueError, 'inconsistent source evidence'):
                    audit(pred, ref)

    def test_swapping_withheld_statuses_preserves_totals_but_invalidates_both_receipts(self):
        first, second = self.pair('no_authorization'), self.pair('receive_after_close')
        left, right = first[0]['receipt'], second[0]['receipt']
        left['status'], right['status'] = right['status'], left['status']
        for pred, ref in [first, second]:
            with self.subTest(condition=pred['condition']), self.assertRaisesRegex(ValueError, 'invalid use receipt'):
                audit(pred, ref)

    def test_active_timely_authorized_marker_cannot_be_withheld_as_expired_or_invalid(self):
        for status in ('expired', 'invalid_issue_time', 'ineligible_estimate', 'task_finished'):
            with self.subTest(status=status):
                pred, ref = self.pair('active')
                pred['receipt'].update(status=status, applied=False, phase=None)
                pred['conditional_markers'] = []
                with self.assertRaisesRegex(ValueError, 'invalid use receipt'):
                    audit(pred, ref)

    def test_clock_tie_is_reported_as_boundary(self):
        pred, ref = self.pair('close_after_check')
        ref['close_hi'] = pred['cached_lo']
        outcome = audit(pred, ref)
        self.assertFalse(outcome['order_ok'])
        self.assertEqual(outcome['states']['cached'], 'boundary')


if __name__ == '__main__':
    unittest.main()
