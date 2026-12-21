"""Synthetic comparison of the original /5 decision and evidence at delivery."""
from copy import deepcopy
from unittest import TestCase

from . import external_gate as gate, test_primary_records as fixtures
from .evaluate import load_archive, roster_index
from .receipt_work import receipt_work_report
from .task_replay import COMPLETION, NATIVE, QUEUE


class ReceiptWorkTests(TestCase):
    def prepare(self, *, phase='q5', arrival=1, extend=True):
        test = fixtures.PrimaryRecordTests()
        self.addCleanup(test.doCleanups)
        test.prepare()
        self.fixture, self.case = test, test.case
        self.phase = phase
        self.initial = self.fixture.read('work-' + phase + '.json')
        self.item, = self.initial['items']
        self.key = {k: self.initial[k] for k in ('binding', 'task_id')}
        self.row, = (r for r in self.case.rows if r['phases'] == [phase])
        self.tick = self.row['tick_ns']
        self.case.sources['sensor']['kinds'].append(COMPLETION)
        # The input writer only covers the open prefix before the final
        # registered tick. The last, unsampled tick has no reference label.
        enrolled, = (r for r in self.case.roster if r['task_id'] == self.key['task_id'])
        if extend:
            enrolled['tick_count'] += 1
        else:
            enrolled['end_ns'] = self.tick + 5
        for item in (self.case.assertions['context_review']['context_review-' + phase],
                     self.case.assertions['phase_review']['phase_review-' + phase],
                     next(entry for entry in self.case.intervals if entry['phase'] == phase)):
            item['end_ns'] = self.tick + 2
        receipt, = (r for r in self.case.receipts if r['observed_phase_sets']['combined'] == [phase])
        if arrival is None:
            self.case.receipts.remove(receipt)
        else:
            receipt['received_ns'] = self.tick + arrival

    def update(self, *, stamp=0, delivery=0, items=None, complete=True, closed=False, key=None, native=False):
        identity = key or self.key
        ref = 'update-' + str(len(self.case.online))
        source = 'sensor' if closed else 'queue'
        body = dict(identity, source_id=source, asof_ns=self.tick + stamp, kind=COMPLETION if closed else QUEUE)
        if native:
            source = 'runtime'
            body.update(source_id=source, kind=NATIVE)
        if not closed:
            body.update(items=[self.item] if items is None else items, complete=complete)
        payload = self.case.put(ref + '.json', body)
        receipt = dict(identity, profile='Lab02-task-observation-receipt/1', source_id=source, evidence_id=ref,
                       available_ns=self.tick + delivery, observation_sha256=payload)
        self.case.online[ref] = dict(file=ref, observation_file=ref + '.json', source_id=source,
                                     sha256=self.case.put(ref, receipt))
        rid = 'raw-' + ref
        self.fixture.index['records'][rid] = dict(identity, source_id=source, file=ref + '.json', sha256=payload)
        self.fixture.index['links'][ref] = [rid]

    def report(self, *, without_observations=False, delay=1):
        self.case.score_cohort(profile=gate.LINEAGE_PROFILE, delay=10)
        owner = self.fixture.read('cohort_attestation.json')
        self.fixture.owner = owner
        self.fixture.index['plan_sha256'] = owner['plan_sha256']
        _, roster, rows, truth, timing = load_archive(self.case.root, owner['manifest_sha256'],
                                                      verify_document_index=True)
        receiver = self.fixture.read('receiver.json')
        policy = dict(self.fixture.read('delivery_policy.json'), deadline_ns=delay)
        inputs = {} if without_observations else truth['online_evidence']
        original = deepcopy(rows)
        result = receipt_work_report(self.case.root, roster_index(roster, task_bound=True), self.case.sources,
                                     inputs, rows, receiver, policy, truth, timing)
        self.assertEqual(original, rows)
        self.assertFalse(result['automatic_defender_action_authorized'])
        self.assertFalse(result['use_time_execution_verified'])
        stats = result['per_phase'][self.phase]
        self.assertEqual(stats['issued'], 1)
        self.assertEqual(sum(stats['outcomes'].values()), stats['issued'])
        return stats

    def test_empty_snapshot_at_original_cutoff_changes_only_the_diagnostic(self):
        self.prepare()
        self.update(stamp=-1, items=[])
        stats = self.report()
        self.assertEqual((stats['supported_at_tick'], stats['observed_disagreements']), (1, 1))
        self.assertEqual(stats['outcomes'], {'operation_absent': 1})
        # The original forecast still refers to t and the current /5 verdict
        # does not gain a criterion selected after observing this example.
        result = self.fixture.score()
        self.assertEqual(result['status'], 'observed_cohort_meets_criteria')
        self.assertEqual(result['incident_transitions']['all']['combined']['confirmed'], 3)
        self.assertEqual(result['per_phase']['q5']['combined']['current_correct_count_bounds'], [1, 1])
        self.assertEqual(result['receipt_work']['per_phase']['q5'], stats)

    def test_new_post_tick_observation_needed_for_both_phases(self):
        for phase in ('q3', 'q5'):
            with self.subTest(phase=phase):
                self.prepare(phase=phase)
                self.assertEqual(self.report()['outcomes'], {'no_post_tick_snapshot': 1})
                self.update()
                stats = self.report()
                self.assertEqual((stats['supported_at_tick'], stats['renewed_by_receipt']), (1, 1))
                self.assertEqual(stats['outcomes'], {'renewed': 1})

    def test_receipt_is_an_exclusive_input_cutoff(self):
        for stamp, delivery in ((-1, 0), (0, 1), (0, 2)):
            with self.subTest(stamp=stamp, delivery=delivery):
                self.prepare()
                self.update(stamp=stamp, delivery=delivery)
                self.assertEqual(self.report()['outcomes'], {'no_post_tick_snapshot': 1})
        self.prepare()
        self.update()
        self.update(stamp=1, delivery=1, closed=True)
        self.assertEqual(self.report()['outcomes'], {'renewed': 1})

    def test_change_conflict_malformed_partial_and_completion_prevent_renewal(self):
        self.prepare()
        for changes, expected in ((dict(items=[dict(self.item, operation_id='other')]), 'operation_changed'),
                                  (dict(items=[dict(self.item, remaining_units=2)]), 'conflicting_work'),
                                  (dict(items=[dict(self.item, resource_kind='directory')]), 'conflicting_work'),
                                  (dict(items=[self.item, dict(self.item, operation_id='parallel')]), 'ambiguous_snapshot'),
                                  (dict(items=[{}]), 'invalid_input'),
                                  (dict(complete=False), 'unverified_snapshot'),
                                  (dict(closed=True), 'task_closed')):
            with self.subTest(expected=expected, changes=changes):
                self.prepare()
                self.update(**changes)
                self.assertEqual(self.report()['outcomes'], {expected: 1})

    def test_retired_operation_cannot_reappear_despite_a_different_arrival_order(self):
        self.prepare()
        self.update()
        self.update(stamp=-1, items=[])
        self.assertEqual(self.report()['outcomes'], {'conflicting_work': 1})

    def test_completion_cancels_even_a_fresh_snapshot(self):
        self.prepare()
        self.update()
        self.update(closed=True)
        self.assertEqual(self.report()['outcomes'], {'task_closed': 1})

    def test_paired_snapshot_needs_both_supporting_instants_and_the_same_operation(self):
        for stamp, active, status in ((-1, True, 'no_post_tick_snapshot'),
                                      (0, False, 'conflicting_work'), (0, True, 'renewed')):
            with self.subTest(stamp=stamp, active=active):
                self.prepare()
                self.case.sources['runtime'] = dict(kinds=[NATIVE], max_age_ns=10, corroborates_queue='queue',
                                                    operation_code_map={'readFile': 'B'})
                items = [dict(operation_id=self.item['operation_id'], operation_type='readFile')] if active else []
                self.update()
                self.update(native=True, stamp=stamp, items=items)
                self.assertEqual(self.report()['outcomes'], {status: 1})

    def test_missing_receipt_absent_input_and_last_capture_are_not_confirmations(self):
        self.prepare(arrival=None)
        self.update()
        report = self.report()
        self.assertEqual(report['received'], 0)
        self.assertEqual(report['outcomes'], {'missing_receipt': 1})
        self.prepare()
        self.assertEqual(self.report(without_observations=True)['outcomes'], {'unsupported_tick': 1})
        self.prepare(extend=False)
        self.update()
        self.assertEqual(self.report()['outcomes'], {'outside_capture': 1})

    def test_original_lifetime_is_exclusive_even_with_a_new_observation(self):
        self.prepare(arrival=2)
        self.assertEqual(self.row['valid_until_ns'], self.tick + 2)
        self.update()
        self.assertEqual(self.report(delay=2)['outcomes'], {'expired_delivery': 1})

    def test_receipt_must_be_for_this_decision(self):
        self.prepare()
        self.update()
        self.case.receipts[0]['decision_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'receipt decision digest'):
            self.report()

    def test_another_session_cannot_lend_work(self):
        self.prepare()
        neighbor = {k: self.case.roster[0][k] for k in ('binding', 'task_id')}
        self.update(key=neighbor)
        self.assertEqual(self.report()['outcomes'], {'no_post_tick_snapshot': 1})

    def test_same_session_collision_and_future_receipt_are_distinct(self):
        for when, status in ((0, 'ambiguous_owner'), (1, 'renewed')):
            with self.subTest(when=when):
                self.prepare()
                neighbor = dict(self.key, task_id='sibling')
                self.case.roster.append(dict(neighbor, origin_ns=0, period_ns=10, tick_count=3))
                self.update()
                self.update(key=neighbor, delivery=when)
                self.assertEqual(self.report()['outcomes'], {status: 1})
