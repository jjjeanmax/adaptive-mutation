"""Synthetic same-file support checks for /7. No decision or receipt selects a pair."""
import json
from itertools import product
from unittest import TestCase

from .evaluate import binding_fields
from .joint_controls import compare_joint, joint_slots
from .matched_controls import QueueControls
from .task_replay import QUEUE, TaskPhaseObserver


class JointControlsTests(TestCase):
    def setUp(self):
        self.controls = QueueControls(session_wide=True)
        self.intervals, self.labels, self.membership, self.groups = [], {}, {}, {}
        self.endpoints = {p: dict(known_phase_ticks=0) for p in ('q3', 'q5')}

    def add(self, phase, *, scope='asset', code='B', admitted=3, remaining=1, snapshot=7,
            start=1, end=15, group=None, context=None, role=None):
        name = f'task-{len(self.labels)}'
        key = ('actor', name, 'epoch', scope, 'clock', name)
        group = group or name
        self.membership[key] = group
        self.groups[group] = role or ('ordinary_control' if phase == 'q0' else 'autonomous_incident')
        context = context or ('benign' if phase == 'q0' else 'incident')
        self.intervals.append(dict(binding_fields(key), start_ns=start, end_ns=end, context=context, phase=phase))
        self.labels[key] = [(start, end, context, phase, False)]
        if phase in self.endpoints:
            self.endpoints[phase]['known_phase_ticks'] += 1
        if snapshot is not None:
            token = self.controls.operation(key, 'op')
            self.controls.samples[key].append((10, snapshot, token, (code, admitted, remaining)))
            self.controls.owners[token].add(key)
        return key

    def score(self):
        result = compare_joint(self.controls, self.intervals, self.membership, self.groups, self.endpoints)
        self.assertEqual(json.loads(json.dumps(result)), result)
        for p in self.endpoints:
            row = result[p]
            self.assertEqual(row['matched_ticks'] + row['unmatched_ticks'], row['known_phase_ticks'])
        return result

    def slots(self):
        return joint_slots(self.controls, self.labels, self.membership, self.groups)

    def test_strictly_more_controls_than_needed_all_count_once_for_risk(self):
        ordinary = [self.add('q0') for _ in range(5)]
        cases = [self.add('q3'), self.add('q5')]
        self.add('q0', scope='unrelated')
        self.add('q0', code='A')
        result = self.score()
        self.assertEqual(result['summary']['status'], 'matched')
        self.assertEqual(result['summary']['max_matched_ticks'], 2)
        self.assertEqual(result['summary']['eligible_control_ticks'], 5)
        controls, incidents = self.slots()
        self.assertEqual(controls, {(k, 10): (('q3','q5'), ('B',3,1)) for k in ordinary})
        self.assertEqual(incidents, {(k, 10): ('B',3,1) for k in cases})
        old = self.controls.compare(self.intervals, self.membership, self.groups, self.endpoints)
        self.assertEqual(old['q3']['unmatched_ticks'], 1)  # /6 still needs A

    def test_small_capacity_grid_agrees_with_all_maximum_assignments(self):
        for n0, n3, n5 in product(range(7), range(1,4), range(1,4)):
            with self.subTest(n0=n0, n3=n3, n5=n5):
                self.setUp()
                for phase, n in zip(('q0', 'q3', 'q5'), (n0, n3, n5)):
                    for _ in range(n):
                        self.add(phase)
                result = self.score()
                allocations = [(a,b) for a in range(n3+1) for b in range(n5+1) if a+b <= n0]
                maximum = max(map(sum, allocations))
                maxima = [a for a in allocations if sum(a) == maximum]
                self.assertEqual(result['summary']['max_matched_ticks'], maximum)
                self.assertEqual(result['summary']['status']=='matched', maximum == n3+n5)
                self.assertEqual(len(self.slots()[0]), n0)
                for i, p in enumerate(('q3', 'q5')):
                    self.assertEqual(result[p]['matched_ticks'], min(a[i] for a in maxima))

    def test_scope_and_queue_dimensions_cannot_transfer_capacity(self):
        for variant in (dict(scope='other'), dict(admitted=4), dict(remaining=2)):
            with self.subTest(variant=variant):
                self.setUp()
                for p in ('q0','q0','q0','q3','q5'):
                    self.add(p)
                for p in ('q0','q3','q5'):
                    self.add(p, **variant)
                result = self.score()
                self.assertEqual(result['summary']['status'], 'not_evaluable')
                self.assertEqual(result['summary']['max_matched_ticks'], 3)
                self.assertEqual(result['summary']['insufficient_control_strata'], 1)
                self.assertEqual([result[p]['matched_ticks'] for p in ('q3','q5')], [1,1])

    def test_every_incident_stratum_needs_both_phases(self):
        for scope,p in [('a','q3'), ('b','q5')]:
            self.add('q0', scope=scope)
            self.add(p, scope=scope)
        result = self.score()
        self.assertEqual(result['summary']['status'], 'not_evaluable')
        self.assertEqual(result['summary']['missing_phase_strata'], 2)
        self.assertEqual(result['summary']['max_matched_ticks'], 0)
        self.assertEqual(len(self.slots()[0]), 0)
        self.assertEqual(len(self.slots()[1]), 2)

    def test_no_evidence_cannot_pass_even_with_no_demand(self):
        self.assertEqual(self.score()['summary']['status'], 'not_evaluable')
        self.add('q3')
        self.add('q0')
        self.assertIn('q5:no_known_ticks', self.score()['summary']['reasons'])

    def test_wrong_code_role_interval_binding_or_missing_sample_stays_in_denominator(self):
        for p in ('q0','q0','q3','q5'):
            self.add(p, start=7)
        for changes in (dict(code='A'), dict(admitted=None), dict(remaining=0), dict(start=8),
                        dict(end=10), dict(snapshot=10), dict(snapshot=None),
                        dict(role='ordinary_control'), dict(context='benign')):
            self.add('q3', **changes)
        collision = self.add('q3')
        self.controls.owners[self.controls.operation(collision, 'op')].add((*collision[:4], 'other', 'other'))
        self.add('q0', context='incident')
        self.add('q0', role='autonomous_incident')
        result = self.score()
        self.assertEqual(result['summary']['status'], 'not_evaluable')
        self.assertEqual(result['q3']['unverified_work_ticks'], 10)
        self.assertEqual(result['q3']['matched_ticks'], 1)
        self.assertEqual(tuple(map(len,self.slots())), (2,2))

    def test_duplicate_tick_does_not_inflate_capacity_and_conflict_is_invalid(self):
        self.add('q3')
        self.add('q5')
        key = self.add('q0')
        samples = self.controls.samples[key]
        samples.append(samples[0])
        self.assertEqual(self.score()['summary']['max_matched_ticks'], 1)
        self.assertEqual(len(self.slots()[0]), 1)
        samples.append((*samples[0][:3], ('B',3,2)))
        for call in (self.score, self.slots):
            with self.assertRaisesRegex(ValueError, 'conflicting queue samples'):
                call()

    def test_real_observer_single_complete_file_and_split_annotation(self):
        sources = {'queue': dict(kinds=[QUEUE], max_age_ns=10)}
        for n, phase in enumerate(('q0', 'q0', 'q3', 'q5')):
            key = self.add(phase, snapshot=None)
            if phase == 'q3':
                first = self.intervals[-1]
                self.intervals.append(dict(first, start_ns=8))
                first['end_ns'] = 8
                self.labels[key] = [(1,8,'incident',phase,False),(8,15,'incident',phase,False)]
            obs = TaskPhaseObserver(key, sources, measured_work=True)
            item = dict(operation_id='op', resource_kind='file', admitted_units=3, remaining_units=1)
            body = dict(binding_fields(key), source_id='queue', kind=QUEUE, asof_ns=7,
                        complete=True, items=[item])
            ref = f'event-{n}'
            self.controls.track(key, sources, dict(evidence_id=ref, source_id='queue', body=body), 8)
            obs.receive(ref, 'queue', body, 8)
            self.controls.observe(obs, obs.decide(10))
        self.assertEqual(self.score()['summary']['status'], 'matched')
        self.assertEqual(tuple(map(len,self.slots())), (2,2))
