"""Synthetic tests for a descriptive same-operation q0/q3/q5 comparison."""
import json
from unittest import TestCase

from .matched_controls import QueueControls
from .shared_operations import audit_shared_operations, PHASES


class SharedOperationsTests(TestCase):
    def setUp(self):
        self.controls = QueueControls(session_wide=True)
        self.labels, self.roster, self.membership, self.groups = {}, {}, {}, {}
        self.rows, self.receipts = {}, {}
        self.policy = dict(deadline_ns=5, layout='paired_envelope', max_exclusion_risk=[1, 20])

    def add(self, phase, group=None, *, scope='same', code='B', admitted=3, remaining=1,
            sample=8, period=10, count=1, prediction='correct', arrival=11, role=None):
        task = f't{len(self.roster)}'
        key = ('actor', task, 'epoch', scope, 'clock', task)
        routine = phase == 'q0'
        group = group or ('control' if routine else 'incident')
        self.groups[group] = role or ('ordinary_control' if routine else 'autonomous_incident')
        self.membership[key] = group
        self.roster[key] = 0, period, count, (count+1)*period
        self.labels[key] = [(1, (count+1)*period, 'benign' if routine else 'incident', phase, True)]
        token = self.controls.operation(key, 'operation')
        self.controls.owners[token].add(key)
        for i in range(count):
            tick = (i+1)*period
            if sample is not None:
                self.controls.samples[key].append((tick, sample+i*period, token, (code, admitted, remaining)))
            if prediction is None:
                continue
            phases = [phase] if prediction == 'correct' else prediction
            self.rows[key,tick] = dict(tick_ns=tick, issued_ns=tick, context_only_phases=phases,
                                       phases=phases, valid_until_ns=tick+30, task_applicability='unverified')
            if arrival is not None:
                for arm in ('context','combined'):
                    self.receipts[key,tick,arm] = arrival + i*period
        return key

    def audit(self):
        r = audit_shared_operations(self.controls, self.labels, self.roster, self.membership, self.groups,
                                    self.rows, self.receipts, self.policy, 'live')
        self.assertFalse(r['affects_gate_verdict'])
        self.assertEqual(json.loads(json.dumps(r)), r)
        return r

    def test_exact_capacity_per_signature_no_global_reuse(self):
        # q0 is scarce in the first cell and q3 in the second.
        for remaining, nums in ((1, (1, 4, 3)), (2, (4, 1, 3))):
            for phase, n in zip(PHASES, nums):
                for i in range(n):
                    group = 'controls' if phase == 'q0' else 'case' + str(i % 2)
                    self.add(phase, group, remaining=remaining)
        r = self.audit()
        self.assertEqual((r['common_signatures'], r['max_disjoint_triples']), (2, 2))
        self.assertEqual([r['per_phase'][p]['common_support_ticks'] for p in PHASES], [5, 5, 6])
        for p in PHASES:
            c = r['per_phase'][p]
            self.assertEqual(c['eligible_ticks'], c['common_support_ticks'])
            self.assertEqual(c['common_support_ticks'], sum(
                g['per_phase'][p]['common_support_ticks'] for g in r['by_group'].values()))
        self.assertEqual(r['by_group']['controls']['per_phase']['q0']['common_support_ticks'], 5)
        for group in ('case0', 'case1'):
            self.assertEqual(r['by_group'][group]['per_phase']['q0']['common_support_ticks'], 0)

    def test_each_component_must_match_and_no_phase_specific_code(self):
        for p in PHASES:
            self.add(p, code='A')
        self.add('q0', scope='other', code='A')
        self.add('q0', code='A', remaining=2)
        self.add('q0', code='A', admitted=4)
        self.add('q3', code='B')
        r = self.audit()
        self.assertEqual((r['eligible_signatures'], r['common_signatures'], r['max_disjoint_triples']), (5,1,1))
        self.assertEqual(r['per_phase']['q0']['outside_common_support'], 3)
        self.assertEqual(r['per_phase']['q3']['outside_common_support'], 1)
        self.assertEqual(r['per_phase']['q5']['common_support_ticks'], 1)

    def test_unavailable_samples_and_collision_cannot_create_support(self):
        self.add('q3')
        self.add('q5')
        self.add('q0', sample=None)
        self.add('q0', sample=0)
        self.add('q0', sample=10)
        self.add('q0', 'wrong', role='autonomous_incident')
        key = self.add('q0')
        token = self.controls.operation(key, 'operation')
        self.controls.owners[token].add((*key[:4], 'clock2', 'other'))
        r = self.audit()
        self.assertEqual(r['max_disjoint_triples'], 0)
        self.assertEqual(r['per_phase']['q0']['known_phase_ticks'], 5)
        self.assertEqual(r['per_phase']['q0']['unavailable'],
                         dict(nonunique_owner=1, missing_queue_sample=1,
                              snapshot_outside_phase=2, outside_cohort_role=1))
        for p in PHASES:
            self.assertEqual(r['per_phase'][p]['common_support_ticks'], 0)
            self.assertEqual(r['per_phase'][p]['outcomes_on_common_support']['combined']
                             ['current_correct_fraction_bounds'], [None, None])

    def test_surplus_ticks_and_unknown_outcomes_remain_in_denominator(self):
        self.add('q0', prediction=['q5'])
        self.add('q0', prediction=['q0','q3'])
        self.add('q0', prediction=None)
        self.add('q0', arrival=None)
        self.add('q3', arrival=15)
        self.add('q5', arrival=16)
        r = self.audit()
        self.assertEqual(r['max_disjoint_triples'], 1)
        q0 = r['per_phase']['q0']['outcomes_on_common_support']
        self.assertEqual(q0['known_phase_ticks'], 4)
        self.assertEqual(q0['missing_predictions_known'], 1)
        for arm in ('context','combined'):
            self.assertEqual(q0[arm]['wrong_singletons'], 1)
            self.assertEqual(q0[arm]['ambiguous'], 1)
            self.assertEqual(q0[arm]['missing_receipts_for_predictions'], 1)
            self.assertEqual(q0[arm]['truth_exclusion_count_bounds'], [1,2])
            self.assertEqual(q0[arm]['current_correct_count_bounds'], [0,2])
            q3 = r['per_phase']['q3']['outcomes_on_common_support'][arm]
            q5 = r['per_phase']['q5']['outcomes_on_common_support'][arm]
            self.assertEqual(q3['current_correct_count_bounds'], [1,1])
            self.assertEqual(q5['current_correct_count_bounds'], [0,0])
            self.assertEqual(q5['received_after_deadline'], 1)

    def test_one_control_operation_can_have_two_distinct_ticks_but_no_duplicate_tick(self):
        self.policy['deadline_ns'] = 12
        q0 = self.add('q0', count=2, arrival=20)
        self.controls.samples[q0].append(self.controls.samples[q0][0])
        self.labels[q0] = [(1,14,'benign','q0',True), (14,30,'benign','q0',False)]
        self.add('q3', count=2)
        self.add('q5', count=2)
        r = self.audit()
        self.assertEqual(r['max_disjoint_triples'], 2)
        routine = r['per_phase']['q0']
        self.assertEqual(routine['common_support_operations'], 1)
        self.assertEqual(routine['common_support_ticks'], 2)
        values = routine['outcomes_on_common_support']['combined']
        self.assertEqual(values['timely_correct_count_bounds'], [1,1])
        self.assertEqual(values['timely_but_not_current'], 1)
        self.assertEqual(values['current_correct_count_bounds'], [0,0])
        self.controls.samples[q0].append((10, 9, self.controls.operation(q0,'operation'), ('B',3,2)))
        with self.assertRaisesRegex(ValueError,'conflicting queue samples'):
            self.audit()
