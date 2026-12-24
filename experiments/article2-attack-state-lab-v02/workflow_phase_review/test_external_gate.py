"""Integrity and denominator tests; synthetic counts are never external validation evidence."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from . import test_task_archive as archive_fixtures
from .blind_capture import combine
from .evaluate import TASK_PROFILE
from .external_gate import (CURRENT_PROFILE, MATCHED_PROFILE, OPERATION_PROFILE, OWNER_PROFILE, SEALED_PROFILE, PHASES, PROFILE,
                            STRICT_PROFILES, TRANSITION_PROFILE, TRANSITION_PROFILES, decide, joint_reference_gap,
                            prepare, score)
from .task_receiver import decision_digest
from .relation import PHASE_REQUIREMENTS
from .task_replay import INVENTORY, QUEUE, WORK_INPUT, TaskPhaseObserver, validate_sources
from .task_stream import WORK_VERSION


class ExternalGateTests(unittest.TestCase):
    def setUp(self):
        self.plan = {'profile': PROFILE, 'method_commit': '1' * 40, 'roster_sha256': '2' * 64,
                     'policy_sha256': '3' * 64, 'registration_sha256': '5' * 64,
                     'min_timely_singleton_fraction': [4, 5],
                     'max_truth_exclusion_fraction': [1, 20]}
        self.endpoint = {'all': {'known_phase_ticks': 120, 'unknown_phase_ticks': 11}, 'timing_mode': 'live',
                         'receiver_sha256': '4' * 64, 'per_group': {},
                         'per_phase': {p: {'known_phase_ticks': 20, 'combined': {
                             'receipts_known': 20, 'timely_correct_count_bounds': [16, 16],
                             'truth_exclusion_count_bounds': [1, 1]}} for p in PHASES}}

    def test_exact_thresholds_and_unknown_reference_are_retained(self):
        result = decide(self.endpoint, prepare(self.plan), [])
        self.assertEqual(result['status'], 'observed_cohort_meets_criteria')
        self.assertEqual((result['known_phase_ticks'], result['unknown_phase_ticks']), (120, 11))

    def test_missing_receipt_results_in_bounds_or_definite_failure(self):
        q3 = self.endpoint['per_phase']['q3']['combined']
        q3['receipts_known'] = 19
        q3['timely_correct_count_bounds'] = [15, 16]
        result = decide(self.endpoint, self.plan, [])
        self.assertEqual(result['status'], 'not_evaluable')
        self.assertIn('q3:timely_correct', result['endpoints_indeterminate_due_to_missing_receipts'])
        q3['timely_correct_count_bounds'] = [14, 15]
        self.assertEqual(decide(self.endpoint, self.plan, [])['status'], 'criteria_not_met')

    def test_matched_profile_cannot_qualify_from_phase_totals_alone(self):
        for stats in self.endpoint['per_phase'].values():
            stats['combined']['current_correct_count_bounds'] = [20, 20]
        result = decide(self.endpoint, dict(self.plan, profile=MATCHED_PROFILE), [])
        self.assertEqual(result['status'], 'not_evaluable')
        self.assertIn('missing_control_matching_audit', result['missing'])

    def test_transition_criteria_must_be_predeclared_and_cannot_apply_retroactively(self):
        plan = dict(self.plan, profile=TRANSITION_PROFILE, min_confirmed_transition_fraction=[2, 3],
                    max_transition_delay_ns=9)
        self.assertEqual(prepare(plan), plan)
        for field in ('min_confirmed_transition_fraction', 'max_transition_delay_ns'):
            with self.assertRaises(ValueError):
                prepare({k: v for k, v in plan.items() if k != field})
        for bad in ([0, 1], [1, 0], [1, True], [2, 1], 0.8):
            with self.assertRaises(ValueError):
                prepare(dict(plan, min_confirmed_transition_fraction=bad))
        for bad in (0, -1, True, 1.0):
            with self.assertRaises(ValueError):
                prepare(dict(plan, max_transition_delay_ns=bad))
        for previous in (PROFILE, CURRENT_PROFILE, MATCHED_PROFILE):
            with self.assertRaises(ValueError):
                prepare(dict(plan, profile=previous))
        for stats in self.endpoint['per_phase'].values():
            stats['combined']['current_correct_count_bounds'] = [20, 20]
        result = decide(self.endpoint, plan, [])
        self.assertIn('missing_transition_audit', result['missing'])
        self.assertIn('missing_control_matching_audit', result['missing'])

    def test_missing_class_or_holdout_is_ineligible_even_with_strong_aggregate(self):
        self.assertEqual(decide(self.endpoint, self.plan, ['no_controls'])['status'], 'not_evaluable')
        self.endpoint['per_phase']['q5']['known_phase_ticks'] = 0
        self.assertIn('q5:no_known_ticks', decide(self.endpoint, self.plan, [])['missing'])
        self.endpoint['timing_mode'] = 'retrospective'
        self.assertIn('no_original_receiver_timing', decide(self.endpoint, self.plan, [])['missing'])

    def test_no_archive_means_no_external_denominator_even_if_unpinned_files_exist(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            raw = json.dumps(self.plan, sort_keys=True).encode()
            (root / 'external_plan.json').write_bytes(raw)
            (root / 'manifest.json').write_text('forbidden-unsealed-file')
            result = score(root, hashlib.sha256(raw).hexdigest())
            self.assertEqual(result['status'], 'not_evaluable')
            self.assertIsNone(result['known_phase_ticks'])
            with self.assertRaises(ValueError):
                score(root, '0' * 64)

    def test_invalid_budget_or_empty_acceptance_target_is_rejected(self):
        for changes in ({'min_timely_singleton_fraction': [False, 1]}, {'min_timely_singleton_fraction': [0, 1]},
                        {'max_truth_exclusion_fraction': [2, 1]}, {'roster_sha256': 'not-pinned'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                prepare({**self.plan, **changes})

    def test_scoped_delivery_archive_remains_ineligible_for_an_external_claim(self):
        fixture = archive_fixtures.TaskArchiveTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        manifest_pin = fixture.seal()
        groups = [dict(binding=r['binding'], task_id=r['task_id'], group_id=r['task_id']) for r in fixture.roster]
        roster_sha = fixture.pins['roster.json']
        prediction_sha = fixture.pins['predictions.jsonl']
        policy = {'profile': 'Lab02-phase-delivery-policy/2', 'deadline_ns': 1, 'max_exclusion_risk': [1, 20],
                  'receiver_source_id': 'receiver', 'layout': 'paired_envelope', 'groups': groups,
                  'roster_sha256': roster_sha}
        receiver_sha = fixture.put('receiver.json', {'profile': 'Lab02-phase-receiver/2',
                                   'source_id': 'receiver', 'receipts': fixture.receipts})
        plan = dict(self.plan, roster_sha256=roster_sha,
                    policy_sha256=fixture.put('delivery_policy.json', policy),
                    registration_sha256=fixture.put('source_registration.json', {'source': 'fixture'}))
        plan_sha = fixture.put('external_plan.json', plan)
        owner = {'profile': OWNER_PROFILE, 'source_id': 'test-owner', 'plan_sha256': plan_sha,
                 'manifest_sha256': manifest_pin, 'predictions_sha256': prediction_sha,
                 'method_commit': plan['method_commit'], 'registration_sha256': plan['registration_sha256'],
                 'plan_fixed_utc_ns': 10, 'predictions_fixed_utc_ns': 20, 'truth_unsealed_utc_ns': 30,
                 'whole_incidents_held_out': False, 'production_observations': False,
                 'autonomous_actor_linked_to_incident_tasks': False, 'controls_include_same_observed_operations': False,
                 'groups': {'first': 'unverified', 'second': 'ordinary_control'}}
        owner_sha = fixture.put('cohort_attestation.json', owner)
        result = score(fixture.root, plan_sha, manifest_pin, owner_sha, prediction_sha, receiver_sha)
        self.assertEqual((result['status'], result['known_phase_ticks'], result['represented_incidents']),
                         ('not_evaluable', 2, 0))
        self.assertEqual(result['represented_control_groups'], 1)
        self.assertEqual(result['per_phase']['q4']['combined']['timely_correct_count_bounds'], [1, 1])
        self.assertIn('unverified_production_or_holdout', result['missing'])
        regression = fixture.put('cohort_attestation.json', dict(owner, truth_unsealed_utc_ns=19))
        with self.assertRaisesRegex(ValueError, 'chronology'):
            score(fixture.root, plan_sha, manifest_pin, regression, prediction_sha, receiver_sha)


class ExternalCohortTests(unittest.TestCase):
    """Synthetic /2 decisions and sealed /3 reviews, with one observed tick per phase."""

    put = archive_fixtures.TaskArchiveTests.put

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.sources = {
            'sensor': {'kinds': ['benign_exclusive_task', 'incident_exclusive_task', INVENTORY,
                                 *(kind for kind, _ in PHASE_REQUIREMENTS.values())], 'max_age_ns': 10},
            'queue': {'kinds': [QUEUE], 'max_age_ns': 10},
        }
        self.roster, self.rows, self.receipts, self.intervals = [], [], [], []
        self.online = {}
        self.assertions = {'context_review': {}, 'phase_review': {}}

    def observe(self, observer, key, ref, kind, stamp, **fields):
        source = 'queue' if kind == QUEUE else 'sensor'
        body = dict(key, source_id=source, kind=kind, asof_ns=stamp, **fields)
        payload = ref + '.json'
        receipt = dict(key, profile='Lab02-task-observation-receipt/1', source_id=source,
                       evidence_id=ref, available_ns=stamp + 1, observation_sha256=self.put(payload, body))
        self.online[ref] = dict(file=ref, observation_file=payload, source_id=source,
                                sha256=self.put(ref, receipt))
        observer.receive(ref, source, body, receipt['available_ns'])

    def enroll(self, task, session, phases, *, clock='clock'):
        binding = ['entity', session, 'epoch', 'resource-' + task, clock]
        key = dict(binding=binding, task_id=task)
        self.roster.append(dict(key, origin_ns=0, period_ns=10, tick_count=len(phases)))
        observer = TaskPhaseObserver((*binding, task), self.sources, measured_work=True)
        for index, phase in enumerate(phases, start=1):
            tick = 10 * index
            context = 'benign' if phase == 'q0' else 'incident'
            self.observe(observer, key, 'context-' + phase, context + '_exclusive_task', tick - 8)
            if context == 'incident':
                kind, code = PHASE_REQUIREMENTS[phase]
                member = 'mechanism-' + phase
                operation = {'operation_id': f'op-{task}-{index}'} if code else {}
                self.observe(observer, key, member, kind, tick - 7, **operation)
                self.observe(observer, key, 'inventory-' + phase, INVENTORY, tick - 6, member_ids=[member])
                if code:
                    item = dict(operation, resource_kind='directory' if code == 'A' else 'file',
                                admitted_units=3, remaining_units=1)
                    self.observe(observer, key, 'work-' + phase, QUEUE, tick - 5, complete=True, items=[item])
            row = dict(observer.decide(tick), type='decision', observer_profile=WORK_VERSION, issued_ns=tick)
            self.assertEqual(row['phases'], [phase])
            self.rows.append(row)
            observed = {'combined': row['phases'], 'context': row['context_only_phases']}
            self.receipts.append(dict(key, tick_ns=tick, received_ns=tick, receiver_clock_domain=clock,
                                      observed_phase_sets=observed))
            interval = dict(key, start_ns=tick - 9, end_ns=tick + 1)
            for kind, value in (('context_review', context), ('phase_review', phase)):
                self.assertions[kind][kind + '-' + phase] = dict(interval, kind=kind, value=value)
            self.intervals.append(dict(interval, context=context, phase=phase,
                                       context_evidence_id='context_review-' + phase,
                                       phase_evidence_id='phase_review-' + phase))

    def sample(self, *, shared_session=False, second_clock='clock'):
        self.enroll('first', 'left', ['q1', 'q2', 'q3'])
        self.enroll('second', 'left' if shared_session else 'right', ['q4', 'q5'], clock=second_clock)
        self.enroll('control', 'ordinary', ['q0'])

    def build_captures(self, profile=PROFILE, *, receiver_id='receiver'):
        self.sample(shared_session=True)
        if profile in STRICT_PROFILES:
            self.attach_digests()
        registry = dict(profile='Lab02-task-source-registration/1', sources=self.sources)
        captures, groups = [], []
        for task in self.roster:
            name = task['task_id']
            (self.root/name).mkdir()
            groups.append(dict(binding=task['binding'], task_id=name, group_id=task['binding'][1]))
            rows = [r for r in self.rows if r['task_id'] == name]
            refs = {ref for row in rows for ref in row['evidence_ids']}
            entries = {ref: self.online[ref] for ref in refs}
            for entry in entries.values():
                for field in ('file','observation_file'):
                    file = self.root/entry[field]
                    (self.root/name/file.name).write_bytes(file.read_bytes())
            inp = dict(profile=WORK_INPUT, roster_sha256=self.put(name+'/roster.json', [task]),
                       sources=self.sources, online_evidence=entries)
            received = dict(profile='Lab02-phase-receiver/2', source_id=receiver_id,
                            receipts=[r for r in self.receipts if r['task_id'] == name])
            data = b''.join(json.dumps(row).encode()+b'\n' for row in rows)
            captures.append(dict(inputs=name, receiver=name,
                                 observations_sha256=self.put(name+'/observations.json', inp),
                                 predictions_sha256=self.put(name+'/predictions.jsonl', data),
                                 receiver_sha256=self.put(name+'/receiver.json', received)))
        pin = self.put('roster.json', self.roster)
        policy = dict(profile='Lab02-phase-delivery-policy/2', roster_sha256=pin, groups=groups,
                      deadline_ns=1, max_exclusion_risk=[1,20], receiver_source_id=receiver_id, layout='paired_envelope')
        plan = dict(profile=profile, method_commit='1'*40, roster_sha256=pin,
                    policy_sha256=self.put('delivery_policy.json',policy),
                    registration_sha256=self.put('source_registration.json',registry),
                    min_timely_singleton_fraction=[4,5], max_truth_exclusion_fraction=[1,20])
        if profile in TRANSITION_PROFILES:
            plan.update(min_confirmed_transition_fraction=[1, 1], max_transition_delay_ns=9)
        return self.put('external_plan.json', plan), captures

    def test_blind_capture_keeps_parallel_tasks_separate_and_requires_no_truth(self):
        from .task_replay import replay
        plan, entries = self.build_captures()
        pin = self.put('captures.json', list(reversed(entries)))
        summary = combine(self.root, plan, pin)
        self.assertEqual((summary['tasks'], summary['scheduled_ticks'], summary['received_pairs']), (3,6,6))
        recovered = list(replay(self.root, summary['observations_sha256']))
        self.assertEqual([(r['task_id'],r['phases']) for r in recovered],
                         [(r['task_id'],r['phases']) for r in self.rows])
        self.assertFalse((self.root/'truth.json').exists())
        with self.assertRaisesRegex(ValueError, 'already exists'):
            combine(self.root, plan, pin)

    def test_strict_blind_capture_rejects_receiver_alias_before_unblinding(self):
        plan, entries = self.build_captures(CURRENT_PROFILE, receiver_id=' ＳＥＮＳＯＲ ')
        with self.assertRaisesRegex(ValueError, 'overlapping task source or receiver'):
            combine(self.root, plan, self.put('captures.json', entries))
        self.assertFalse((self.root / 'observations.json').exists())

    def test_blind_capture_detects_group_alias_before_any_combined_output(self):
        _, entries = self.build_captures(OPERATION_PROFILE)
        plan = json.loads((self.root / 'external_plan.json').read_bytes())
        policy = json.loads((self.root / 'delivery_policy.json').read_bytes())
        policy['groups'][-1]['group_id'] = 'ｌｅｆｔ'
        plan['policy_sha256'] = self.put('delivery_policy.json', policy)
        with self.assertRaisesRegex(ValueError, 'ambiguous_group_pseudonym'):
            combine(self.root, self.put('external_plan.json', plan), self.put('captures.json', entries))
        for name in ('predictions.jsonl', 'observations.json', 'receiver.json'):
            self.assertFalse((self.root / name).exists())

    def test_missing_duplicate_and_substituted_captures_do_not_publish_a_joint_manifest(self):
        plan, entries = self.build_captures()
        for bad in (entries[:-1], [entries[0],entries[0],entries[2]],
                    [dict(entries[0], receiver='control'),*entries[1:]]):
            with self.assertRaises(ValueError):
                combine(self.root, plan, self.put('captures.json',bad))
            self.assertFalse((self.root/'observations.json').exists())

    def score_cohort(self, registration=None, *, legacy=False, sealed_index=None, omit=None, profile=PROFILE,
                     reviewers=None, transition_fraction=(1, 1), delay=9, receiver_id='receiver', **changes):
        if registration is None:
            registration = {'profile': 'Lab02-task-source-registration/1', 'sources': self.sources}
        evidence = {}
        for kind, assertions in self.assertions.items():
            document = {'profile': 'Lab02-independent-attestation/2', 'source_id': kind,
                        'authority': kind + '-reviewer', 'assertions': assertions}
            document.update((reviewers or {}).get(kind, {}))
            pin = self.put(kind, document)
            for ref in assertions:
                if ref != omit:
                    evidence[ref] = {'file': kind, 'sha256': pin}
        truth = dict(intervals=self.intervals, evidence=evidence, online_source_ids=list(self.sources),
                     online_evidence=self.online)
        roster = self.put('roster.json', self.roster)
        predictions = self.put('predictions.jsonl', b''.join(json.dumps(r).encode() + b'\n' for r in self.rows))
        pins = {'roster.json': roster, 'predictions.jsonl': predictions, 'truth.json': self.put('truth.json', truth)}
        manifest = self.put('manifest.json', dict(profile=TASK_PROFILE, timing_mode='live', files_sha256=pins))
        groups = [dict(binding=r['binding'], task_id=r['task_id'], group_id=r['task_id']) for r in self.roster]
        policy = dict(profile='Lab02-phase-delivery-policy/2', roster_sha256=roster, groups=groups,
                      deadline_ns=1, max_exclusion_risk=[1, 20], receiver_source_id=receiver_id, layout='paired_envelope')
        receiver = self.put('receiver.json', dict(profile='Lab02-phase-receiver/2', source_id=receiver_id,
                                                  receipts=self.receipts))
        plan = dict(profile=profile, method_commit='1' * 40, roster_sha256=roster,
                    policy_sha256=self.put('delivery_policy.json', policy),
                    registration_sha256=self.put('source_registration.json', registration),
                    min_timely_singleton_fraction=[4, 5], max_truth_exclusion_fraction=[1, 20])
        if profile in TRANSITION_PROFILES:
            plan.update(min_confirmed_transition_fraction=list(transition_fraction), max_transition_delay_ns=delay)
        plan_pin = self.put('external_plan.json', plan)
        owner = dict(profile=OWNER_PROFILE, source_id='holder', plan_sha256=plan_pin,
                     manifest_sha256=manifest, predictions_sha256=predictions, method_commit=plan['method_commit'],
                     registration_sha256=plan['registration_sha256'], plan_fixed_utc_ns=10,
                     predictions_fixed_utc_ns=20, truth_unsealed_utc_ns=30,
                     whole_incidents_held_out=True, production_observations=True,
                     autonomous_actor_linked_to_incident_tasks=True, controls_include_same_observed_operations=True,
                     groups={'first': 'autonomous_incident', 'second': 'autonomous_incident',
                             'control': 'ordinary_control'})
        if not legacy:
            inputs = dict(profile=WORK_INPUT, roster_sha256=roster, sources=self.sources,
                          online_evidence=self.online if sealed_index is None else sealed_index)
            owner.update(profile=SEALED_PROFILE, observations_sha256=self.put('observations.json', inputs),
                         observations_fixed_utc_ns=22, receiver_sha256=receiver, receiver_fixed_utc_ns=23)
        owner.update(changes)
        return score(self.root, plan_pin, manifest, self.put('cohort_attestation.json', owner), predictions, receiver)

    def assert_ineligible(self, result, reason):
        self.assertEqual(result['status'], 'not_evaluable')
        self.assertIn(reason, result['missing'])

    def attach_digests(self):
        for row, receipt in zip(self.rows, self.receipts, strict=True):
            receipt['decision_sha256'] = decision_digest(row)

    def two_controls(self):
        self.sample()
        self.roster[-1].update(origin_ns=9, period_ns=1, tick_count=2)
        for item in (self.intervals[-1], self.assertions['context_review']['context_review-q0'],
                     self.assertions['phase_review']['phase_review-q0']):
            item.update(start_ns=9, end_ns=12)
        self.rows.append(dict(self.rows[-1], tick_ns=11, issued_ns=11))
        self.receipts.append(dict(self.receipts[-1], tick_ns=11, received_ns=11))
        self.attach_digests()

    def test_next_tick_can_meet_service_budget_but_cannot_qualify_as_current(self):
        self.two_controls()
        self.receipts[-2]['received_ns'] = 11
        legacy = self.score_cohort()
        self.assertEqual(legacy['status'], 'observed_cohort_meets_criteria')
        self.assertEqual(legacy['primary_delivery_endpoint'], 'timely_correct')
        report = self.score_cohort(profile=CURRENT_PROFILE)
        self.assertEqual(report['status'], 'criteria_not_met')
        self.assertEqual(report['failed_observed_endpoints'], ['q0:current_correct'])
        for arm in ('context', 'combined'):
            stats = report['per_phase']['q0'][arm]
            self.assertEqual(stats['timely_correct_count_bounds'], [2, 2])
            self.assertEqual(stats['current_correct_count_bounds'], [1, 1])
            self.assertEqual(report['per_group']['control'][arm]['current_correct_fraction_bounds'], [.5, .5])
            self.assertEqual(report['task_changes']['per_phase']['q0'][arm]['current_correct'], 1)

    def matched_sample(self, *, change=None, complete=True, extra=False, first_stamp=5,
                       shared_session=False, second_clock='clock'):
        self.sample(shared_session=shared_session, second_clock=second_clock)
        self.roster[-1]['tick_count'] = 2
        for item in (self.intervals[-1], self.assertions['context_review']['context_review-q0'],
                     self.assertions['phase_review']['phase_review-q0']):
            item['end_ns'] = 21
        self.rows.pop()
        receipt = self.receipts.pop()
        key = dict(binding=receipt['binding'], task_id='control')
        observer = TaskPhaseObserver((*key['binding'], 'control'), self.sources, measured_work=True)
        body = json.loads((self.root/'context-q0.json').read_bytes())
        observer.receive('context-q0', 'sensor', body, 3)
        for index, resource in enumerate(('directory', 'file'), 1):
            tick = 10 * index
            if index == 2:
                self.observe(observer, key, 'context-q0-b', 'benign_exclusive_task', 12)
            item = dict(operation_id='control-' + resource, resource_kind=resource, admitted_units=3,
                        remaining_units=1)
            if index == 1:
                item.update(change or {})
            items = [item]
            if extra and index == 1:
                items.append(dict(item, operation_id='neighbor'))
            self.observe(observer, key, 'control-work-' + resource, QUEUE, first_stamp if index == 1 else 15,
                         complete=complete or index == 2, items=items)
            self.rows.append(dict(observer.decide(tick), type='decision', observer_profile=WORK_VERSION,
                                  issued_ns=tick))
            self.receipts.append(dict(receipt, tick_ns=tick, received_ns=tick))
        self.attach_digests()

    def confirm_onsets(self):
        for row in self.intervals:
            if row['context'] == 'incident':
                row['onset_confirmed'] = True
                self.assertions['phase_review'][row['phase_evidence_id']]['onset_ns'] = row['start_ns']

    def test_second_clock_cannot_split_a_session_into_independent_incidents(self):
        self.matched_sample(shared_session=True, second_clock='clock-two')
        self.confirm_onsets()
        for profile in (PROFILE, CURRENT_PROFILE, MATCHED_PROFILE):
            self.assertEqual(self.score_cohort(profile=profile)['status'], 'observed_cohort_meets_criteria')
        self.assert_ineligible(self.score_cohort(profile=TRANSITION_PROFILE), 'session_split_across_groups')

    def test_distinct_incidents_are_allowed_to_use_distinct_clocks(self):
        self.matched_sample(second_clock='clock-two')
        self.confirm_onsets()
        result = self.score_cohort(profile=TRANSITION_PROFILE)
        self.assertEqual(result['status'], 'observed_cohort_meets_criteria')
        self.assertEqual(result['incident_transitions']['all']['combined']['confirmed'], 3)

    def test_control_and_format_characters_in_role_names_block_only_new_profile(self):
        self.matched_sample()
        self.confirm_onsets()
        for overrides in ({'reviewers': {'phase_review': {'authority': 'sensor\u200b'}}},
                          {'reviewers': {'context_review': {'source_id': 'ind\x00ex'}}},
                          {'reviewers': {'context_review': {'authority': 'expert\t'}}},
                          {'receiver_id': 'rec\u202eeiver'}, {'source_id': 'holder\ufeff'}):
            with self.subTest(overrides=overrides):
                for profile in (PROFILE, CURRENT_PROFILE, MATCHED_PROFILE):
                    result = self.score_cohort(profile=profile, **overrides)
                    self.assertEqual(result['status'], 'observed_cohort_meets_criteria')
                self.assert_ineligible(self.score_cohort(profile=TRANSITION_PROFILE, **overrides),
                                       'control_or_format_character_in_role')
        self.sources['spare\u2060'] = dict(self.sources['sensor'])
        self.assertEqual(self.score_cohort(profile=MATCHED_PROFILE)['status'], 'observed_cohort_meets_criteria')
        self.assert_ineligible(self.score_cohort(profile=TRANSITION_PROFILE),
                               'control_or_format_character_in_role')

    def test_onsets_and_paired_receipts_are_required_for_transition_confirmation(self):
        self.matched_sample()
        before = self.score_cohort(profile=MATCHED_PROFILE)
        self.assertNotIn('incident_transitions', before)
        self.assertEqual(before['status'], 'observed_cohort_meets_criteria')
        result = self.score_cohort(profile=TRANSITION_PROFILE)
        self.assertEqual(result['status'], 'criteria_not_met')
        total = result['incident_transitions']['all']
        self.assertEqual((total['transitions'], total['both_have_ticks'], total['onset_confirmed']), (3, 3, 0))
        self.assertEqual(total['combined']['confirmed'], 0)
        self.assertEqual(total['combined']['first_new_delays_ns'], [])
        self.confirm_onsets()
        result = self.score_cohort(profile=TRANSITION_PROFILE)
        self.assertEqual(result['status'], 'observed_cohort_meets_criteria')
        total = result['incident_transitions']['all']
        self.assertEqual(total['combined']['confirmed'], 3)
        self.assertEqual(total['context']['confirmed'], 1)
        self.assertEqual(total['combined']['first_new_delays_ns'], [9, 9, 9])
        self.assertEqual(result['incident_transitions']['per_group']['first']['transitions'], 2)
        self.assertEqual(self.score_cohort(profile=TRANSITION_PROFILE, delay=8)['status'], 'criteria_not_met')
        del self.assertions['phase_review']['phase_review-q2']['onset_ns']
        with self.assertRaisesRegex(ValueError, 'claimed onset'):
            self.score_cohort(profile=TRANSITION_PROFILE)

    def test_no_tick_tail_remains_in_denominator_and_split_same_phase_is_one_change(self):
        self.matched_sample()
        self.confirm_onsets()
        self.roster[0]['end_ns'] = 37
        last = self.intervals[2]
        self.assertions['context_review']['context_review-q3']['end_ns'] = 37
        phases = self.assertions['phase_review']
        phases['tail'] = dict(phases['phase_review-q3'], start_ns=31, end_ns=37, value='q4', onset_ns=31)
        self.intervals.append(dict(last, start_ns=31, end_ns=37, phase='q4', phase_evidence_id='tail'))
        self.intervals.append(dict(last, start_ns=25, onset_confirmed=False))
        last['end_ns'] = 25
        result = self.score_cohort(profile=TRANSITION_PROFILE)
        self.assertEqual(result['status'], 'criteria_not_met')
        total = result['incident_transitions']['all']
        self.assertEqual((total['transitions'], total['both_have_ticks'], total['combined']['confirmed']), (4, 3, 3))
        self.assertEqual(total['combined']['first_new_delays_ns'], [9, 9, 9])
        self.assertEqual(self.score_cohort(profile=TRANSITION_PROFILE, transition_fraction=(3, 4))['status'],
                         'observed_cohort_meets_criteria')
        self.assertEqual(self.score_cohort(profile=TRANSITION_PROFILE, transition_fraction=(751, 1000))['status'],
                         'criteria_not_met')

    def test_transition_uses_receipt_delay_even_if_issued_on_deadline(self):
        self.matched_sample()
        self.roster[1]['end_ns'] = 22
        for row in (self.intervals[4], self.assertions['context_review']['context_review-q5'],
                    self.assertions['phase_review']['phase_review-q5']):
            row['end_ns'] = 22
        self.confirm_onsets()
        self.receipts[4]['received_ns'] = 21
        result = self.score_cohort(profile=TRANSITION_PROFILE)
        self.assertEqual(result['failed_observed_endpoints'], ['incident_transitions:confirmed'])
        change = result['incident_transitions']['per_change']['q4->q5']['combined']
        self.assertEqual((change['both_current'], change['first_new_delays_ns'], change['confirmed']), (1, [10], 0))
        self.assertEqual(self.score_cohort(profile=TRANSITION_PROFILE, delay=10)['status'],
                         'observed_cohort_meets_criteria')
        del self.receipts[4]
        result = self.score_cohort(profile=TRANSITION_PROFILE, delay=10)
        self.assertEqual(result['incident_transitions']['all']['combined']['confirmed'], 2)
        self.assertIn('incident_transitions:confirmed', result['failed_observed_endpoints'])

    def test_missing_old_decision_cannot_be_replaced_by_an_earlier_one(self):
        self.matched_sample()
        # Add a second scheduled q4 tick at 15 with no prediction. q5 starts at 16.
        self.roster[1].update(origin_ns=5, period_ns=5, tick_count=3)
        for row in (self.intervals[3], self.assertions['context_review']['context_review-q4'],
                    self.assertions['phase_review']['phase_review-q4']):
            row.update(start_ns=5, end_ns=16)
        for row in (self.intervals[4], self.assertions['context_review']['context_review-q5'],
                    self.assertions['phase_review']['phase_review-q5']):
            row.update(start_ns=16)
        self.confirm_onsets()
        result = self.score_cohort(profile=TRANSITION_PROFILE)
        old = result['task_changes']['per_change']['q4->q5']['combined']
        new = result['incident_transitions']['per_change']['q4->q5']['combined']
        self.assertEqual((old['both_current'], new['previous_current'], new['new_current']), (1, 0, 1))
        self.assertEqual(result['incident_transitions']['all']['transitions'], 3)
        self.assertIn('incident_transitions:confirmed', result['failed_observed_endpoints'])

    def test_gaps_do_not_create_transitions_and_zero_denominator_never_passes(self):
        self.matched_sample()
        for phase in ('q2', 'q3', 'q5'):
            for kind, by_id in self.assertions.items():
                by_id[kind + '-' + phase]['start_ns'] += 1
            next(x for x in self.intervals if x['phase'] == phase)['start_ns'] += 1
        self.confirm_onsets()
        result = self.score_cohort(profile=TRANSITION_PROFILE)
        self.assert_ineligible(result, 'no_incident_transition')
        self.assertEqual(result['incident_transitions']['all']['transitions'], 0)

    def test_isolated_successes_cannot_replace_the_only_missed_transition(self):
        self.matched_sample()
        # Leave exactly one adjacent change, q1 -> q2. Its only q2 reply arrives late.
        for phase in ('q3', 'q5'):
            for kind, by_id in self.assertions.items():
                by_id[kind + '-' + phase]['start_ns'] += 1
            next(x for x in self.intervals if x['phase'] == phase)['start_ns'] += 1
        self.receipts[1]['received_ns'] = 22
        # Four correctly delivered q2 ticks from another session satisfy the /3 threshold.
        key = dict(binding=['entity', 'extra', 'epoch', 'resource-first', 'clock'], task_id='first')
        self.roster.append(dict(key, origin_ns=9, period_ns=1, tick_count=4))
        observer = TaskPhaseObserver((*key['binding'], 'first'), self.sources, measured_work=True)
        self.observe(observer, key, 'context-add', 'incident_exclusive_task', 4)
        self.observe(observer, key, 'mechanism-add', PHASE_REQUIREMENTS['q2'][0], 5)
        self.observe(observer, key, 'inventory-add', INVENTORY, 6, member_ids=['mechanism-add'])
        interval = dict(key, start_ns=9, end_ns=14)
        for kind, value in (('context_review', 'incident'), ('phase_review', 'q2')):
            self.assertions[kind][kind + '-add'] = dict(interval, kind=kind, value=value)
        self.intervals.append(dict(interval, context='incident', phase='q2', context_evidence_id='context_review-add',
                                   phase_evidence_id='phase_review-add'))
        for tick in range(10, 14):
            row = dict(observer.decide(tick), type='decision', observer_profile=WORK_VERSION, issued_ns=tick)
            self.rows.append(row)
            self.receipts.append(dict(key, tick_ns=tick, received_ns=tick, receiver_clock_domain='clock',
                                      observed_phase_sets={'combined': row['phases'],
                                                           'context': row['context_only_phases']}))
        self.confirm_onsets()
        self.attach_digests()
        self.assertEqual(self.score_cohort(profile=MATCHED_PROFILE)['status'], 'observed_cohort_meets_criteria')
        result = self.score_cohort(profile=TRANSITION_PROFILE)
        self.assertEqual(result['status'], 'criteria_not_met')
        self.assertEqual(result['failed_observed_endpoints'], ['incident_transitions:confirmed'])
        self.assertEqual(result['per_phase']['q2']['combined']['current_correct_count_bounds'], [4, 4])
        total = result['incident_transitions']['all']
        self.assertEqual((total['transitions'], total['combined']['confirmed']), (1, 0))

    def test_blind_combination_inherits_transition_profile(self):
        plan, entries = self.build_captures(TRANSITION_PROFILE)
        summary = combine(self.root, plan, self.put('captures.json', entries))
        self.assertEqual(summary['received_pairs'], 6)
        self.assertFalse((self.root/'truth.json').exists())

    def test_matched_profile_requires_observations_even_if_owner_claims_a_match(self):
        self.sample()
        self.attach_digests()
        for old in (PROFILE, CURRENT_PROFILE):
            result = self.score_cohort(profile=old)
            self.assertNotIn('control_matching', result)
            self.assertEqual(result['status'], 'observed_cohort_meets_criteria')
        result = self.score_cohort(profile=MATCHED_PROFILE)
        for phase in ('q3', 'q5'):
            self.assert_ineligible(result, phase + ':unmatched_ordinary_operations')
            counts = result['control_matching'][phase]
            self.assertEqual((counts['unmatched_ticks'], counts['missing_control_ticks'],
                              counts['unverified_work_ticks']), (1, 1, 0))

    def test_matched_full_queue_in_separate_control_group_and_strict_delivery(self):
        self.matched_sample()
        result = self.score_cohort(profile=MATCHED_PROFILE)
        self.assertEqual(result['status'], 'observed_cohort_meets_criteria', result['missing'])
        self.assertEqual(result['primary_delivery_endpoint'], 'current_correct')
        for phase, code in [('q3', 'A'), ('q5', 'B')]:
            counts = result['control_matching'][phase]
            self.assertEqual((counts['code'], counts['matched_ticks'], counts['unmatched_ticks'],
                              counts['control_operations']), (code, 1, 0, 1))
        self.assert_ineligible(self.score_cohort(profile=MATCHED_PROFILE,
                               controls_include_same_observed_operations=False),
                               'missing_matched_ordinary_operations')
        self.assert_ineligible(self.score_cohort(profile=MATCHED_PROFILE,
                               reviewers={'phase_review': {'authority': ' sensor '}}), 'overlapping_review_roles')
        del self.receipts[-1]['decision_sha256']
        with self.assertRaisesRegex(ValueError, 'missing decision digest'):
            self.score_cohort(profile=MATCHED_PROFILE)

    def test_control_queue_must_be_unambiguous_complete_timely_and_identical_in_progress(self):
        for options in (dict(complete=False), dict(first_stamp=9), dict(extra=True),
                        dict(change=dict(admitted_units=4)), dict(change=dict(remaining_units=2)),
                        dict(change=dict(resource_kind='file')), dict(change=dict(admitted_units=None))):
            with self.subTest(options=options):
                fixture = ExternalCohortTests()
                self.addCleanup(fixture.doCleanups)
                fixture.setUp()
                fixture.matched_sample(**options)
                result = fixture.score_cohort(profile=MATCHED_PROFILE)
                self.assert_ineligible(result, 'q3:unmatched_ordinary_operations')
                self.assertEqual(result['control_matching']['q5']['matched_ticks'], 1)

    def test_control_must_come_from_reviewed_interval_and_ordinary_group(self):
        self.matched_sample()
        for item in (self.intervals[-1], self.assertions['context_review']['context_review-q0'],
                     self.assertions['phase_review']['phase_review-q0']):
            item['start_ns'] = 6
        report = self.score_cohort(profile=MATCHED_PROFILE)
        self.assert_ineligible(report, 'q3:unmatched_ordinary_operations')
        self.assertEqual(report['control_matching']['q5']['matched_ticks'], 1)
        incident = dict.fromkeys(('first', 'second', 'control'), 'autonomous_incident')
        report = self.score_cohort(profile=MATCHED_PROFILE, groups=incident)
        self.assert_ineligible(report, 'q5:unmatched_ordinary_operations')

    def test_incident_ticks_count_once_even_when_no_decision_was_issued(self):
        self.matched_sample()
        # Extend q3 by one planned but missed observation.
        self.roster[0].update(origin_ns=0, period_ns=10, tick_count=4)
        for item in (self.intervals[2], self.assertions['context_review']['context_review-q3'],
                     self.assertions['phase_review']['phase_review-q3']):
            item['end_ns'] = 41
        result = self.score_cohort(profile=MATCHED_PROFILE)
        self.assert_ineligible(result, 'q3:unmatched_ordinary_operations')
        counts = result['control_matching']['q3']
        self.assertEqual((counts['known_phase_ticks'], counts['matched_ticks'],
                          counts['unverified_work_ticks']), (2, 1, 1))
        self.sources['queue']['max_age_ns'] = 20
        # Context already set the tighter expiry of all delivered rows.
        result = self.score_cohort(profile=MATCHED_PROFILE)
        self.assertEqual(result['control_matching']['q3']['missing_control_ticks'], 1)

    def test_parallel_task_cannot_lend_its_operation_to_an_ordinary_control(self):
        self.matched_sample()
        other = dict(binding=list(self.roster[-1]['binding']), task_id='parallel')
        self.roster.append(dict(other, origin_ns=0, period_ns=10, tick_count=1))
        observer = TaskPhaseObserver((*other['binding'], 'parallel'), self.sources, measured_work=True)
        item = dict(operation_id='control-directory', resource_kind='directory',
                    admitted_units=3, remaining_units=1)
        self.observe(observer, other, 'parallel-queue', QUEUE, 5, complete=True, items=[item])
        # The neighbouring task lacks every phase label. Its queue nevertheless
        # exposes a reused identifier in the ordinary session.
        groups = dict(first='autonomous_incident', second='autonomous_incident',
                      control='ordinary_control', parallel='ordinary_control')
        result = self.score_cohort(profile=MATCHED_PROFILE, groups=groups)
        self.assert_ineligible(result, 'q3:unmatched_ordinary_operations')
        self.assertEqual(result['control_matching']['q5']['matched_ticks'], 1)

    def test_incident_queue_must_agree_with_the_independent_interval(self):
        self.matched_sample()
        for item in (self.intervals[2], self.assertions['context_review']['context_review-q3'],
                     self.assertions['phase_review']['phase_review-q3']):
            item['start_ns'] = 26
        result = self.score_cohort(profile=MATCHED_PROFILE)
        self.assert_ineligible(result, 'q3:unmatched_ordinary_operations')
        self.assertEqual(result['control_matching']['q3']['unverified_work_ticks'], 1)
        self.assertEqual(result['control_matching']['q5']['matched_ticks'], 1)

    def test_blind_combination_inherits_current_profile_without_reading_truth(self):
        plan, entries = self.build_captures(MATCHED_PROFILE)
        self.assertEqual(combine(self.root, plan, self.put('captures.json', entries))['received_pairs'], 6)
        self.assertFalse((self.root / 'truth.json').exists())

    def test_missing_receipt_after_expired_issue_is_a_certain_miss(self):
        self.two_controls()
        self.receipts.pop(-2)
        result = self.score_cohort(profile=CURRENT_PROFILE)
        self.assertEqual(result['status'], 'not_evaluable')
        self.assertEqual(result['per_phase']['q0']['combined']['current_correct_count_bounds'], [1, 2])
        self.rows[-2]['issued_ns'] = 11
        result = self.score_cohort(profile=CURRENT_PROFILE)
        self.assertEqual(result['status'], 'criteria_not_met')
        self.assertEqual(result['per_phase']['q0']['combined']['current_correct_count_bounds'], [1, 1])

    def test_strict_receipts_match_full_decision_and_are_ordered_per_task(self):
        self.two_controls()
        result = self.score_cohort(profile=CURRENT_PROFILE)
        self.assertEqual(result['status'], 'observed_cohort_meets_criteria')
        self.assertEqual(result['primary_delivery_endpoint'], 'current_correct')
        self.receipts[-2]['received_ns'] = 12
        with self.assertRaisesRegex(ValueError, 'chronology'):
            self.score_cohort(profile=CURRENT_PROFILE)
        self.receipts[-2]['received_ns'] = 10
        self.receipts[-2]['decision_sha256'] = '0'*64
        with self.assertRaisesRegex(ValueError, 'digest differs'):
            self.score_cohort(profile=CURRENT_PROFILE)
        del self.receipts[-2]['decision_sha256']
        with self.assertRaisesRegex(ValueError, 'missing decision digest'):
            self.score_cohort(profile=CURRENT_PROFILE)

    def test_strict_capture_checks_digest_and_grid_end_before_unblinding(self):
        plan, entries = self.build_captures(profile=CURRENT_PROFILE)
        first = entries[0]
        original = (self.root/'first/receiver.json').read_bytes()
        receipt_log = json.loads(original)
        del receipt_log['receipts'][0]['decision_sha256']
        first['receiver_sha256'] = self.put('first/receiver.json', receipt_log)
        with self.assertRaisesRegex(ValueError, 'missing decision digest'):
            combine(self.root, plan, self.put('captures.json', entries))
        first['receiver_sha256'] = self.put('first/receiver.json', original)
        source = (self.root/'first/observations.json').read_bytes()
        inp = json.loads(source)
        grid = (self.root/'first/roster.json').read_bytes()
        inp['roster_sha256'] = self.put('first/roster.json', [dict(self.roster[0], end_ns=39)])
        first['observations_sha256'] = self.put('first/observations.json', inp)
        with self.assertRaisesRegex(ValueError, 'end changed'):
            combine(self.root, plan, self.put('captures.json', entries))
        self.put('first/roster.json', grid)
        first['observations_sha256'] = self.put('first/observations.json', source)
        summary = combine(self.root, plan, self.put('captures.json', list(reversed(entries))))
        self.assertEqual(summary['received_pairs'], 6)

    def test_scoped_reproducible_predictions_can_satisfy_all_six_descriptive_endpoints(self):
        self.sample()
        result = self.score_cohort()
        self.assertEqual(result['status'], 'observed_cohort_meets_criteria', result['missing'])
        self.assertEqual(result['known_phase_ticks'], 6)
        self.assertEqual(result['grid_supported_incident_transitions'], 3)
        changes = result['task_changes']['all']
        self.assertEqual(changes['changes'], 3)
        self.assertEqual(changes['combined']['both_current'], 3)
        self.assertEqual(changes['context']['both_current'], 1)
        self.assertEqual(changes['combined']['first_observed_new_delays_ns'], [9, 9, 9])

    def test_different_tasks_and_resources_cannot_split_a_session_into_two_incidents(self):
        self.sample(shared_session=True)
        self.assert_ineligible(self.score_cohort(), 'session_split_across_groups')

    def test_pre_unblinding_seals_required_for_both_receipts_and_observations(self):
        self.sample()
        self.assert_ineligible(self.score_cohort(legacy=True),
                               'observations_and_receiver_not_sealed_before_unblinding')
        for field in ('observations_fixed_utc_ns', 'receiver_fixed_utc_ns'):
            for stamp in (10, 30, True):
                with self.subTest(field=field, stamp=stamp), self.assertRaisesRegex(ValueError, 'chronology'):
                    self.score_cohort(**{field: stamp})
        with self.assertRaisesRegex(ValueError, 'holdout seals'):
            self.score_cohort(receiver_sha256='0' * 64)
        with self.assertRaisesRegex(ValueError, 'sealed observations'):
            self.score_cohort(sealed_index={})

    def test_both_arms_and_their_evidence_must_match_the_actual_stream(self):
        self.sample()
        self.rows[2]['context_only_evidence_ids'] = []
        self.assert_ineligible(self.score_cohort(), 'unsupported_phase_predictions')

    def test_predeclared_source_ages_apply_even_if_the_forecasts_are_correct(self):
        self.sample()
        self.sources['sensor']['max_age_ns'] = 1
        self.assert_ineligible(self.score_cohort(), 'unsupported_phase_predictions')

    def test_hash_alone_cannot_validate_source_registration(self):
        self.sample()
        for registration in (b'not-json', {'profile': 'unknown', 'sources': self.sources}):
            with self.subTest(registration=type(registration)):
                self.assert_ineligible(self.score_cohort(registration), 'invalid_source_registration')

    def test_perfect_singletons_without_any_observations_do_not_qualify(self):
        self.sample()
        self.online.clear()
        for row in self.rows:
            row.update(evidence_ids=[], context_only_evidence_ids=[], work_evidence_ids=[])
        self.assert_ineligible(self.score_cohort(), 'unsupported_phase_predictions')

    def test_pinned_work_from_another_operation_cannot_support_q5(self):
        self.sample()
        entry = self.online['work-q5']
        body = json.loads((self.root / entry['observation_file']).read_bytes())
        body['items'][0]['operation_id'] = 'another-operation'
        receipt = json.loads((self.root / entry['file']).read_bytes())
        receipt['observation_sha256'] = self.put(entry['observation_file'], body)
        entry['sha256'] = self.put(entry['file'], receipt)
        self.assert_ineligible(self.score_cohort(), 'unsupported_phase_predictions')

    def test_disjoint_selected_intervals_do_not_resolve_conflicting_primary_assertions(self):
        self.sample()
        self.assertions['phase_review']['phase_review-q1']['end_ns'] = 31
        self.assert_ineligible(self.score_cohort(), 'conflicting_reference_assertions')

    def test_work_registry_requires_distinct_aliases_but_keeps_exact_ids(self):
        for alias in (' SENSOR ', 'ＳＥＮＳＯＲ', 'ſenſor'):
            with self.subTest(alias=alias), self.assertRaisesRegex(ValueError, 'overlapping task source'):
                validate_sources({'sensor': self.sources['sensor'], alias: self.sources['queue']},
                                 measured_work=True)
        validate_sources({'sensor': self.sources['sensor'], ' SENSOR ': self.sources['sensor']})
        name = ' ＳＥＮＳＯＲ '
        registry = {name: self.sources['sensor'], 'queue': self.sources['queue']}
        observer = TaskPhaseObserver(('e', 's', 'v', 'r', 'c', 't'), registry, measured_work=True)
        self.assertEqual(list(observer.sources), [name, 'queue'])

    def test_strict_archive_rejects_resealed_operational_aliases(self):
        self.sample()
        self.attach_digests()
        previous = 'queue'
        for alias in (' SENSOR ', ' Receiver ', ' Ｒeceiver '):
            with self.subTest(alias=alias):
                self.sources[alias] = self.sources.pop(previous)
                previous = alias
                for entry in self.online.values():
                    if entry['source_id'] == 'sensor':
                        continue
                    body = json.loads((self.root / entry['observation_file']).read_bytes())
                    receipt = json.loads((self.root / entry['file']).read_bytes())
                    body['source_id'] = receipt['source_id'] = entry['source_id'] = alias
                    receipt['observation_sha256'] = self.put(entry['observation_file'], body)
                    entry['sha256'] = self.put(entry['file'], receipt)
                with self.assertRaisesRegex(ValueError, 'overlapping task source or receiver'):
                    self.score_cohort(profile=CURRENT_PROFILE)
        self.assertEqual(self.score_cohort(profile=PROFILE)['status'], 'observed_cohort_meets_criteria')

    def test_strict_external_review_roles_are_disjoint_after_alias_normalization(self):
        self.sample()
        self.attach_digests()
        for field, alias in (('authority', 'sensor'), ('source_id', ' ＳＥＮＳＯＲ '),
                             ('authority', ' Receiver '), ('source_id', 'Ｒeceiver'),
                             ('source_id', ' PHASE_REVIEW '), ('authority', 'phase_review'),
                             ('source_id', 'phase_review-reviewer'), ('authority', 'phase_review-reviewer')):
            with self.subTest(field=field, alias=alias):
                reviewers = {'context_review': {field: alias}}
                result = self.score_cohort(profile=CURRENT_PROFILE, reviewers=reviewers)
                self.assert_ineligible(result, 'overlapping_review_roles')

    def test_strict_review_roles_allow_holder_and_preserve_legacy_contract(self):
        self.sample()
        self.attach_digests()
        result = self.score_cohort(profile=CURRENT_PROFILE, reviewers={'phase_review': {'authority': 'holder'}})
        self.assertEqual(result['status'], 'observed_cohort_meets_criteria')
        result = self.score_cohort(profile=PROFILE, reviewers={'phase_review': {'authority': 'sensor'}})
        self.assertEqual(result['status'], 'observed_cohort_meets_criteria')

    def test_overlapping_authorities_do_not_bypass_receiver_integrity(self):
        self.sample()
        self.attach_digests()
        self.receipts[0]['decision_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'receipt decision digest'):
            self.score_cohort(profile=CURRENT_PROFILE, reviewers={'context_review': {'authority': 'sensor'}})

    def test_exact_source_collisions_remain_invalid_archives(self):
        self.sample()
        self.attach_digests()
        for name, message in (('sensor', 'overlaps online source'), ('receiver', 'receiver source also'),
                              ('phase_review', 'not independently sourced')):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, message):
                self.score_cohort(profile=CURRENT_PROFILE, reviewers={'context_review': {'source_id': name}})

    def test_omitting_a_jointly_attested_transition_cannot_hide_a_missed_phase(self):
        self.sample()
        self.roster[0]['tick_count'] = 4
        interval = dict(self.intervals[2], phase='q5', start_ns=31, end_ns=41,
                        context_evidence_id='extra-context', phase_evidence_id='extra-phase')
        for kind, ref, value in (('context_review', 'extra-context', 'incident'),
                                 ('phase_review', 'extra-phase', 'q5')):
            self.assertions[kind][ref] = dict(self.assertions[kind][kind+'-q3'], value=value,
                                              start_ns=31, end_ns=41)
        # All prior observations expired. The actual observer emits the full set.
        key = (*interval['binding'], interval['task_id'])
        observer = TaskPhaseObserver(key, self.sources, measured_work=True)
        for ref, entry in self.online.items():
            body = json.loads((self.root / entry['observation_file']).read_bytes())
            if body['task_id'] == interval['task_id']:
                observer.receive(ref, entry['source_id'], body, body['asof_ns'] + 1)
        for tick in (10, 20, 30):
            observer.decide(tick)
        row = dict(observer.decide(40), type='decision', observer_profile=WORK_VERSION, issued_ns=40)
        self.rows.append(row)
        both = dict(combined=row['phases'], context=row['context_only_phases'])
        self.receipts.append(dict(self.receipts[2], tick_ns=40, received_ns=40, observed_phase_sets=both))
        self.attach_digests()
        self.assert_ineligible(self.score_cohort(profile=CURRENT_PROFILE), 'incomplete_joint_reference_coverage')
        self.intervals.append(interval)
        scored = self.score_cohort(profile=CURRENT_PROFILE)
        self.assertEqual(scored['status'], 'criteria_not_met')
        self.assertEqual(scored['per_phase']['q5']['combined']['current_correct_count_bounds'], [1, 1])
        self.assertEqual(scored['per_phase']['q5']['known_phase_ticks'], 2)
        self.assertEqual(scored['task_changes']['all']['changes'], 4)
        self.assertEqual(scored['task_changes']['all']['combined']['both_current'], 3)

    def test_fragments_and_overlapping_confirmations_cover_the_same_interval(self):
        self.sample()
        interval = self.intervals.pop(0)
        self.intervals.extend([dict(interval, start_ns=6), dict(interval, end_ns=6)])
        for kind in self.assertions:
            claims = self.assertions[kind]
            claims['nested-'+kind] = dict(claims[kind+'-q1'], start_ns=3, end_ns=8)
        self.assertEqual(self.score_cohort()['status'], 'observed_cohort_meets_criteria')
        self.intervals[-1]['end_ns'] = 5
        self.assert_ineligible(self.score_cohort(), 'incomplete_joint_reference_coverage')

    def test_unknown_annotations_do_not_cover_joint_evidence_even_between_ticks(self):
        self.sample()
        first = self.intervals[0]
        self.intervals[0] = dict(first, start_ns=4)
        for replacement in (dict(phase=None, phase_evidence_id=None),
                            dict(context='unknown', context_evidence_id=None)):
            self.intervals.append(dict(first, end_ns=4, **replacement))
            self.assert_ineligible(self.score_cohort(), 'incomplete_joint_reference_coverage')
            self.intervals.pop()

    def test_joint_coverage_includes_final_tail_but_not_unpaired_or_external_evidence(self):
        self.sample()
        self.roster[0]['end_ns'] = 37
        contexts = self.assertions['context_review']
        phases = self.assertions['phase_review']
        contexts['context_review-q3']['end_ns'] = 50
        phases['tail'] = dict(phases['phase_review-q3'], start_ns=37, end_ns=45, value='q4')
        self.assertEqual(self.score_cohort()['status'], 'observed_cohort_meets_criteria')
        phases['tail']['start_ns'] = 31
        self.assert_ineligible(self.score_cohort(), 'incomplete_joint_reference_coverage')
        self.intervals.append(dict(self.intervals[2], start_ns=31, end_ns=37,
                                   phase='q4', phase_evidence_id='tail'))
        result = self.score_cohort()
        self.assertEqual(result['status'], 'observed_cohort_meets_criteria')
        self.assertEqual(result['task_changes']['all']['states_without_tick'], 1)

    def test_mismatched_review_values_in_hidden_intersection_prevent_qualification(self):
        self.sample()
        self.roster[0]['end_ns'] = 37
        self.assertions['context_review']['context_review-q3']['end_ns'] = 37
        phases = self.assertions['phase_review']
        phases['tail'] = dict(phases['phase_review-q3'], start_ns=31, end_ns=37, value='q0')
        self.assert_ineligible(self.score_cohort(), 'conflicting_reference_assertions')

    def test_primary_reviews_cannot_be_joined_across_parallel_tasks(self):
        binding = ['entity', 'sid', 'epoch', 'resource', 'clock']
        roster = {(*binding, task): (10, 5, 2, 22) for task in ('a', 'b')}
        context = dict(binding=binding, task_id='a', start_ns=1, end_ns=22,
                       kind='context_review', value='incident')
        phase = dict(binding=binding, task_id='b', start_ns=2, end_ns=21,
                     kind='phase_review', value='q2')
        truth = dict(intervals=[], evidence=dict(context=context, phase=phase))
        self.assertIsNone(joint_reference_gap(roster, truth))
        phase.update(task_id='a', end_ns=10)
        self.assertIsNone(joint_reference_gap(roster, truth))
        phase.update(end_ns=11)
        self.assertEqual(joint_reference_gap(roster, truth), 'incomplete_joint_reference_coverage')

    def test_primary_review_cannot_hide_a_contradictory_assertion_by_omitting_its_index(self):
        self.sample()
        phases = self.assertions['phase_review']
        phases['other'] = dict(phases['phase_review-q5'], value='q4')
        with self.assertRaisesRegex(ValueError, 'unindexed assertion'):
            self.score_cohort(omit='other')

    def test_issue_time_cannot_reverse_between_two_ticks_of_the_same_process(self):
        self.sample()
        self.rows[0]['issued_ns'] = self.receipts[0]['received_ns'] = 21
        self.assert_ineligible(self.score_cohort(), 'unsupported_phase_predictions')
