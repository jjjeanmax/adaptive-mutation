"""Archive and causality checks for task-bound queue work, including all 512 evidence subsets."""
from itertools import permutations, product
import unittest

from . import test_task_revision as fixtures
from .evaluate import pred_index, roster_index
from .relation import ABSENT, ACTIVE, CODES, PHASE_REQUIREMENTS, PHASES, UNKNOWN
from .task_replay import INVENTORY, KINDS, NATIVE, QUEUE, WORK_INPUT, TaskPhaseObserver, validate_sources


OPEN = list(PHASES[1:])
K3, K5 = PHASE_REQUIREMENTS['q3'][0], PHASE_REQUIREMENTS['q5'][0]


def item(token='op', resource='directory', admitted=3, remaining=1):
    return {'operation_id': token, 'resource_kind': resource, 'admitted_units': admitted, 'remaining_units': remaining}


class ArchiveWorkTests(unittest.TestCase):
    # Reuse the primary, content-pinned receipt builder used by the legacy tests.
    put = fixtures.TaskRevisionTests.put
    record = fixtures.TaskRevisionTests.record
    inventory = fixtures.TaskRevisionTests.inventory
    rows = fixtures.TaskRevisionTests.rows

    def setUp(self):
        fixtures.TaskRevisionTests.setUp(self)
        self.sources['sensor']['kinds'].extend([K3, K5, PHASE_REQUIREMENTS['q1'][0]])
        self.sources['queue'] = {'kinds': [QUEUE], 'max_age_ns': 20}

    def queue(self, ref='snapshot', asof=7, received=8, *, items=None, complete=True, **kw):
        self.record(ref, QUEUE, asof, received, source='queue', complete=complete,
                    items=[item()] if items is None else items, **kw)

    def case(self, kind=K3, token='op'):
        self.record('target', kind, 2, 3, operation_id=token)
        self.inventory('inventory', ['target'])

    def test_six_individual_phases_reachable_through_sealed_archive_without_reading_truth(self):
        for phase in PHASES:
            with self.subTest(phase=phase):
                self.index.clear()
                case = fixtures.BENIGN if phase == 'q0' else fixtures.INCIDENT
                self.record('context', case, 1, 2, source='context')
                if phase != 'q0':
                    kind, code = PHASE_REQUIREMENTS[phase]
                    extra = {'operation_id': 'op'} if code else {}
                    self.record('target', kind, 2, 3, **extra)
                    self.inventory('inventory', ['target'])
                    if code:
                        self.queue(items=[item(resource='directory' if code == 'A' else 'file')])
                decisions = self.rows(WORK_INPUT)
                index, _ = pred_index(decisions, roster_index(self.roster, task_bound=True), 'retrospective',
                                      task_bound=True)
                row = decisions[0]
                self.assertEqual(row['phases'], [phase])
                self.assertEqual(index[(*self.binding, 'a'), 10][0], (phase,))
                self.assertEqual(row['work_evidence_used'], phase in ('q3', 'q5'))
                self.assertEqual(row['context_only_phases'], OPEN if row['work_evidence_used'] else [phase])
                self.assertNotIn('snapshot', row['context_only_evidence_ids'])
                self.assertIsNone(row['issued_ns'])
                self.assertFalse((self.root / 'truth.json').exists())

    def test_exact_task_and_token_and_time_are_required(self):
        self.case()
        self.queue(asof=1, received=2)
        self.assertEqual(self.rows(WORK_INPUT)[0]['phases'], OPEN)
        self.queue(items=[item(token='other')])
        self.assertEqual(self.rows(WORK_INPUT)[0]['phases'], OPEN)
        self.queue(items=[item(resource='file')])
        self.assertEqual(self.rows(WORK_INPUT)[0]['phases'], OPEN)
        self.roster.append(dict(self.roster[0], task_id='sibling'))
        self.queue(task='sibling')
        rows = [r for r in self.rows(WORK_INPUT) if r['tick_ns'] == 10]
        self.assertEqual([r['phases'] for r in rows], [OPEN, list(PHASES)])
        self.assertEqual(rows[1]['work_at_snapshot']['A'], ACTIVE)
        self.assertNotIn('snapshot', rows[0]['evidence_ids'])

    def test_missing_admission_and_wrong_original_size_do_not_certify_a_three_unit_job(self):
        self.case()
        for depth, status in ((None, UNKNOWN), (4, ABSENT), (1, ABSENT)):
            with self.subTest(depth=depth):
                self.queue(items=[item(admitted=depth)])
                row = self.rows(WORK_INPUT)[0]
                self.assertEqual(row['work_at_snapshot']['A'], status)
                self.assertEqual(row['phases'], OPEN)
        self.queue(items=[item(admitted=None, remaining=4)])
        self.assertEqual(self.rows(WORK_INPUT)[0]['work_at_snapshot']['A'], ABSENT)

    def test_equal_cutoff_expiry_and_incomplete_new_snapshot(self):
        self.case()
        self.queue(asof=6, received=10)
        before, after, expired, *_ = self.rows(WORK_INPUT)
        self.assertNotIn('snapshot', before['evidence_ids'])
        self.assertEqual([r['phases'] for r in (before, after, expired)], [OPEN, ['q3'], OPEN])
        self.queue('next', asof=16, received=17, items=[], complete=False)
        self.queue('late-old', asof=5, received=25)
        before, after, third, *_ = self.rows(WORK_INPUT)
        self.assertEqual([r['phases'] for r in (before, after, third)], [OPEN, OPEN, OPEN])
        self.assertEqual(after['queue_status'], 'incomplete_census')
        self.assertIsNone(third['snapshot_ns'])

    def test_no_previous_activity_after_empty_census_and_no_reuse_of_retired_operation_id(self):
        self.case()
        self.queue()
        self.queue('empty', asof=12, received=13, items=[])
        self.queue('new', asof=22, received=23)
        first, second, third, *_ = self.rows(WORK_INPUT)
        self.assertEqual(first['phases'], ['q3'])
        self.assertEqual(second['work_at_snapshot'], dict.fromkeys(CODES, ABSENT))
        self.assertEqual(third['queue_status'], 'conflicting_census')
        self.assertEqual(third['phases'], OPEN)

    def test_expired_late_empty_snapshot_reveals_reuse_only_after_its_receipt(self):
        self.case()
        self.sources['issuer']['max_age_ns'] = 100
        self.queue('first', asof=7, received=8)
        self.queue('again', asof=25, received=26)
        for arrived in (13, 30, 35):
            with self.subTest(arrived=arrived):
                self.queue('gap', asof=12, received=arrived, items=[])
                rows = self.rows(WORK_INPUT)
                self.assertEqual(rows[0]['phases'], ['q3'])
                if arrived >= 30:
                    self.assertEqual(rows[2]['phases'], ['q3'])
                    self.assertNotIn('gap', rows[2]['evidence_ids'])
                self.assertEqual(rows[3]['phases'], OPEN)
                self.assertEqual(rows[3]['queue_status'], 'conflicting_census')
                self.assertEqual(rows[3]['work_evidence_ids'], ['again', 'first', 'gap'])

    def test_late_consistent_history_does_not_replace_current_snapshot_or_refresh_its_age(self):
        self.case()
        self.queue('newest', asof=17, received=18, items=[item(remaining=1)])
        self.queue('old', asof=7, received=24, items=[item(remaining=2)])
        self.queue('partial', asof=12, received=25, items=[], complete=False)
        latest = self.rows(WORK_INPUT)
        self.assertEqual((latest[2]['phases'], latest[2]['snapshot_ns']), (['q3'], 17))
        self.assertEqual(latest[2]['work_evidence_ids'], ['newest'])
        self.assertEqual(latest[3]['queue_status'], 'expired_census')

    def test_late_snapshot_contradicts_queue_depth_or_an_earlier_same_time_measurement(self):
        self.case()
        self.queue('first', asof=7, received=8, items=[item(remaining=2)])
        self.queue('newest', asof=17, received=18, items=[item(remaining=2)])
        for asof, related in ((7, 'first'), (12, 'newest')):
            with self.subTest(asof=asof):
                self.queue('delayed', asof=asof, received=24, items=[item(remaining=1)])
                rows = self.rows(WORK_INPUT)
                self.assertEqual(rows[1]['phases'], ['q3'])
                self.assertEqual(rows[2]['queue_status'], 'conflicting_census')
                self.assertIn('delayed', rows[2]['evidence_ids'])
                self.assertIn(related, rows[2]['work_evidence_ids'])

    def test_simultaneous_directory_and_file_mechanisms_and_work_form_a_pair(self):
        self.case()
        self.record('collection', K5, 2, 3, operation_id='second')
        self.inventory('inventory', ['target', 'collection'])
        self.queue(items=[item(), item('second', 'file')])
        self.assertEqual(self.rows(WORK_INPUT)[0]['phases'], ['q3', 'q5'])
        self.queue(items=[item(), item('unrelated', 'file')])
        self.assertEqual(self.rows(WORK_INPUT)[0]['phases'], OPEN)
        self.inventory('inventory', ['target', 'collection', 'not-received'])
        self.queue(items=[item(), item('second', 'file')])
        self.assertEqual(self.rows(WORK_INPUT)[0]['phases'], OPEN)

    def test_current_phase_expires_at_the_first_required_source_deadline(self):
        self.case()
        self.queue()
        for source, asof in dict(queue=7, issuer=5, context=1, sensor=2).items():
            previous = self.sources[source]['max_age_ns']
            self.sources[source]['max_age_ns'] = 12 - asof
            with self.subTest(source=source):
                first, second, *_ = self.rows(WORK_INPUT)
                self.assertEqual((first['phases'], first['valid_until_ns']), (['q3'], 12))
                self.assertIsNone(second['valid_until_ns'])
            self.sources[source]['max_age_ns'] = previous

    def test_admission_cannot_be_smaller_than_earliest_residual_even_after_progress(self):
        self.case()
        self.sources['issuer']['max_age_ns'] = 100
        self.queue('progress', 15, 16, items=[item(admitted=None, remaining=2)])
        self.queue('admission', 25, 26, items=[item(remaining=2)])
        for complete, arrival in product((False, True), (6, 30)):
            with self.subTest(complete=complete, arrival=arrival):
                self.queue('first', 5, arrival, items=[item(admitted=None, remaining=4)], complete=complete)
                rows = self.rows(WORK_INPUT)
                if arrival == 30:
                    self.assertEqual(rows[2]['phases'], ['q3'])
                self.assertEqual(rows[3]['phases'], OPEN)
                self.assertEqual(rows[3]['queue_status'], 'conflicting_census')
                self.assertEqual(rows[3]['work_evidence_ids'], ['admission', 'first'])

    def test_partial_positive_cannot_change_identity_or_prove_retirement_by_omission(self):
        self.case()
        self.queue('first', 5, 6)
        self.queue('newest', 25, 26)
        for received in (16, 29):
            for token, status in (('op', 'conflicting_census'), ('other', 'complete_census')):
                with self.subTest(token=token, received=received):
                    self.queue('partial', 15, received, items=[item(token, 'file')], complete=False)
                    row = self.rows(WORK_INPUT)[2]
                    self.assertEqual(row['queue_status'], status)
                    self.assertEqual(row['phases'], OPEN if token == 'op' else ['q3'])

    def test_scoped_transition_requires_new_mechanism_context_and_work(self):
        self.sources['sensor']['max_age_ns'] = 10
        self.case()
        self.queue()
        self.record('collection', K5, 12, 13, operation_id='second')
        self.inventory('next', ['collection'], asof=14, arrived=15)
        self.queue('changed-queue', asof=17, received=18, items=[item('second', 'file')])
        first, second, third, *_ = self.rows(WORK_INPUT)
        self.assertEqual([r['phases'] for r in (first, second, third)], [['q3'], ['q5'], OPEN])
        self.assertNotIn('snapshot', second['evidence_ids'])
        self.assertNotIn('target', second['evidence_ids'])

    def test_conflicting_snapshots_and_malformed_items(self):
        self.case()
        self.queue()
        self.queue('alternate', asof=7, received=9, items=[])
        self.assertEqual(self.rows(WORK_INPUT)[0]['queue_status'], 'conflicting_census')
        del self.index['alternate']
        for bad in ([item(), item()], [item(admitted=True)], [item(remaining=0)],
                    [dict(item(), phase='q3')], [item(resource='q5')]):
            with self.subTest(bad=bad):
                self.queue(items=bad)
                with self.assertRaises(ValueError):
                    self.rows(WORK_INPUT)
        self.queue()
        self.record('target', K3, 2, 3)
        with self.assertRaises(ValueError):
            self.rows(WORK_INPUT)

    def test_unregistered_alias_or_merged_source_prevents_admission(self):
        for issuer in ('queue2', 'sensor'):
            with self.subTest(issuer=issuer):
                registry = dict(self.sources)
                registry[issuer] = {'kinds': ([K3, QUEUE] if issuer == 'sensor' else [QUEUE]), 'max_age_ns': 20}
                with self.assertRaises(ValueError):
                    validate_sources(registry, measured_work=True)


def reachability():
    """Replay 512 task bindings from one sealed archive; both arms share each causal cutoff."""
    kinds = sorted(KINDS)
    if len(kinds) != 9:
        raise ValueError('original nine-kind universe changed')
    counts = {arm: dict.fromkeys([*PHASES, 'ambiguous'], 0) for arm in ('context_only', 'with_work')}
    mechanisms = {kind for kind, _ in PHASE_REQUIREMENTS.values()}
    fixture = fixtures.TaskRevisionTests()
    try:
        fixture.setUp()
        fixture.roster.clear()
        fixture.index.clear()
        fixture.sources = {'queue': {'kinds': [QUEUE], 'max_age_ns': 100},
                           'operator': {'kinds': kinds, 'max_age_ns': 100}}
        for number, mask in enumerate(product((False, True), repeat=len(kinds))):
            task = str(number)
            fixture.roster.append(dict(binding=fixture.binding, task_id=task, origin_ns=0, period_ns=10, tick_count=1))
            enabled = [k for k, keep in zip(kinds, mask) if keep]
            for k in enabled:
                extra = {}
                if k in (K3, K5):
                    extra['operation_id'] = 'dir' if k == K3 else 'file'
                if k == INVENTORY:
                    # An inventory without a received mechanism cannot certify any phase.
                    extra['member_ids'] = sorted(task+'-'+m for m in mechanisms.intersection(enabled)) or ['unreceived']
                fixture.record(task+'-'+k, k, 2 if k == INVENTORY else 1, 3, source='operator', task=task, **extra)
            fixture.record(task+'-read', QUEUE, 4, 5, source='queue', task=task, complete=True,
                           items=[item('dir'), item('file', 'file')])
        decisions = fixture.rows(WORK_INPUT)
        index, _ = pred_index(decisions, roster_index(fixture.roster, task_bound=True), 'retrospective',
                              task_bound=True)
        if len(index) != 2 ** len(kinds):
            raise ValueError('archive replay grid incomplete')
        for row in decisions:
            for arm, field in (('context_only', 'context_only_phases'), ('with_work', 'phases')):
                result = row[field]
                counts[arm][result[0] if len(result) == 1 else 'ambiguous'] += 1
        return counts
    finally:
        fixture.doCleanups()


class ReachabilityTests(unittest.TestCase):
    def test_all_nine_assertions_across_both_inputs(self):
        counts = reachability()
        self.assertEqual(sum(counts['with_work'].values()), 512)
        self.assertEqual(sum(counts['context_only'].values()), 512)
        self.assertEqual(counts['context_only']['q3'], 0)
        self.assertEqual(counts['context_only']['q5'], 0)
        self.assertTrue(all(counts['with_work'][p] > 0 for p in PHASES))


class NativeWorkTests(unittest.TestCase):
    put = fixtures.TaskRevisionTests.put
    record = fixtures.TaskRevisionTests.record
    inventory = fixtures.TaskRevisionTests.inventory
    rows = fixtures.TaskRevisionTests.rows

    def setUp(self):
        fixtures.TaskRevisionTests.setUp(self)
        self.sources['sensor']['kinds'].extend([K3, K5])
        self.sources['service'] = {'kinds': [NATIVE], 'max_age_ns': 12,
                                   'operation_code_map': {'listDirectory': 'A', 'readFile': 'B'}}
        self.record('target', K3, 2, 3, operation_id='requested')
        self.inventory('inventory', ['target'])

    def snapshot(self, ref='snapshot', asof=7, received=8, *, token='requested',
                 op_type='listDirectory', complete=True, items=None, **kw):
        observed = [{'operation_id': token, 'operation_type': op_type}] if items is None else items
        self.record(ref, NATIVE, asof, received, source='service', complete=complete, items=observed, **kw)

    def test_partial_native_type_conflict_survives_complete_refresh_and_late_delivery(self):
        self.snapshot('first', 5, 6)
        self.snapshot('newest', 25, 26)
        for arrival in (16, 29):
            self.snapshot('partial', 15, arrival, op_type='readFile', complete=False)
            row = self.rows(WORK_INPUT)[2]
            self.assertEqual(row['queue_status'], 'conflicting_census')
            self.assertEqual(row['phases'], OPEN)
            self.assertIn('partial', row['work_evidence_ids'])

    def test_scoped_native_source_enables_q3_q5_without_any_depth(self):
        for kind, op_type, phase in ((K3, 'listDirectory', 'q3'), (K5, 'readFile', 'q5')):
            with self.subTest(kind=kind):
                self.record('target', kind, 2, 3, operation_id='requested')
                self.snapshot(op_type=op_type)
                decisions = self.rows(WORK_INPUT)
                index, _ = pred_index(decisions, roster_index(self.roster, task_bound=True), 'retrospective',
                                      task_bound=True)
                self.assertEqual(index[(*self.binding, 'a'), 10][0], (phase,))
                self.assertEqual(decisions[0]['context_only_phases'], OPEN)
                self.assertEqual(decisions[1]['phases'], OPEN)
                self.assertIsNone(decisions[1]['snapshot_ns'])

    def test_consistent_snapshot_of_another_task_or_token_cannot_confirm_work(self):
        self.roster.append(dict(self.roster[0], task_id='sibling'))
        self.snapshot(task='sibling')
        self.snapshot('neighbor', token='concurrent-op')
        rows = [r for r in self.rows(WORK_INPUT) if r['tick_ns'] == 10]
        self.assertEqual([r['phases'] for r in rows], [OPEN, list(PHASES)])

    def test_unknown_type_incomplete_or_empty_census_cannot_indicate_requested_work(self):
        self.snapshot(op_type='other-operation')
        row = self.rows(WORK_INPUT)[0]
        self.assertEqual(row['phases'], OPEN)
        self.assertEqual(row['work_at_snapshot'], dict.fromkeys(CODES, UNKNOWN))
        self.snapshot()
        self.snapshot('new', asof=8, received=9, complete=False)
        self.assertEqual(self.rows(WORK_INPUT)[0]['phases'], OPEN)
        self.snapshot('new', asof=8, received=9, items=[])
        row = self.rows(WORK_INPUT)[0]
        self.assertEqual(row['phases'], OPEN)
        self.assertEqual(row['work_at_snapshot'], dict.fromkeys(CODES, ABSENT))

    def test_conflicting_native_census_and_operation_reuse(self):
        self.snapshot()
        self.snapshot('conflict', asof=7, received=9, op_type='readFile')
        self.assertEqual(self.rows(WORK_INPUT)[0]['queue_status'], 'conflicting_census')
        self.snapshot('conflict', asof=9, received=9, op_type='readFile')
        self.assertEqual(self.rows(WORK_INPUT)[0]['queue_status'], 'conflicting_census')

    def test_native_late_gap_and_late_type_change_invalidate_file_phase(self):
        self.record('target', K5, 2, 3, operation_id='requested')
        self.sources['service']['max_age_ns'] = 20
        self.snapshot('first', asof=7, received=8, op_type='readFile')
        self.snapshot('newest', asof=17, received=18, op_type='readFile')
        for items in ([], [{'operation_id':'requested','operation_type':'listDirectory'}]):
            with self.subTest(items=items):
                self.snapshot('delayed', asof=12, received=24, items=items)
                rows = self.rows(WORK_INPUT)
                self.assertEqual(rows[1]['phases'], ['q5'])
                self.assertEqual(rows[2]['phases'], OPEN)
                self.assertEqual(rows[2]['queue_status'], 'conflicting_census')
                self.assertIn('delayed', rows[2]['work_evidence_ids'])

    def test_no_phase_labels_and_no_shared_work_and_purpose_issuer(self):
        for mapping in ({}, {'q5': 'B'}, {'readFile': 'q5'}, {'readFile': 3}):
            with self.subTest(mapping=mapping):
                registry = dict(self.sources)
                registry['service'] = {**registry['service'], 'operation_code_map': mapping}
                with self.assertRaises(ValueError):
                    validate_sources(registry, measured_work=True)
        for kinds in ([NATIVE, K3], [NATIVE, QUEUE]):
            registry = dict(self.sources)
            registry['service'] = {**registry['service'], 'kinds': kinds}
            with self.assertRaises(ValueError):
                validate_sources(registry, measured_work=True)
        self.snapshot(op_type='q3')
        with self.assertRaises(ValueError):
            self.rows(WORK_INPUT)
        self.snapshot(received=10)
        rows = self.rows(WORK_INPUT)
        self.assertNotIn('snapshot', rows[0]['evidence_ids'])
        self.assertEqual(rows[0]['phases'], OPEN)


class ArrivalOrderTests(unittest.TestCase):
    def test_four_complete_snapshots_in_all_delivery_orders(self):
        key = ('host', 'session', 'epoch', 'resource', 'clock', 'task')
        for channel, phase, expected_conflicts in ((QUEUE, 'q3', 1200), (NATIVE, 'q5', 1440)):
            mechanism = PHASE_REQUIREMENTS[phase][0]
            sources = {'context': {'kinds': [fixtures.INCIDENT, INVENTORY, mechanism], 'max_age_ns': 100},
                       'work': {'kinds': [channel], 'max_age_ns': 100}}
            if channel == NATIVE:
                sources['work']['operation_code_map'] = {'file': 'B', 'dir': 'A'}
            context_observations = [('context', fixtures.INCIDENT, {}),
                                    ('target', mechanism, {'operation_id': 'op'}),
                                    ('list', INVENTORY, {'member_ids': ['target']})]
            histories = trials = conflicts = 0
            for states in product(range(3), repeat=4):
                # Chronological truth from the generated sequence alone: 0 means
                # absent; 1/2 denote remaining queue units or distinct native types.
                visible = [i for i, state in enumerate(states) if state]
                continuous = not visible or visible == list(range(visible[0], visible[-1] + 1))
                values = [states[i] for i in visible]
                if channel == QUEUE:
                    consistent = values == sorted(values, reverse=True)
                    supports_phase = states[-1] > 0
                else:
                    consistent = len(set(values)) <= 1
                    supports_phase = states[-1] == 1
                valid = continuous and consistent
                expected_phases = [phase] if valid and supports_phase else OPEN
                observations = []
                for index, state in enumerate(states):
                    items = []
                    if state and channel == QUEUE:
                        items = [item(remaining=state)]
                    if state and channel == NATIVE:
                        items = [{'operation_id': 'op', 'operation_type': 'file' if state == 1 else 'dir'}]
                    observations.append(dict(binding=list(key[:5]), task_id=key[5], kind=channel,
                                             source_id='work', asof_ns=index + 3, complete=True, items=items))
                histories += 1
                for order in permutations(range(4)):
                    observer = TaskPhaseObserver(key, sources, measured_work=True)
                    for ref, kind, fields in context_observations:
                        observer.receive(ref, 'context', dict(binding=list(key[:5]), task_id=key[5], kind=kind,
                                                             source_id='context', asof_ns=1, **fields), 1)
                    for receipt_time, index in enumerate(order, start=10):
                        observer.receive(str(index), 'work', observations[index], receipt_time)
                    row = observer.decide(20)
                    actual_conflict = row['queue_status'] == 'conflicting_census'
                    self.assertEqual((actual_conflict, row['phases']), (not valid, expected_phases),
                                     (channel, states, order))
                    trials += 1
                    conflicts += actual_conflict
            self.assertEqual((histories, trials, conflicts), (81, 1944, expected_conflicts))


if __name__ == '__main__':
    import json
    print(json.dumps(reachability(), indent=2))
