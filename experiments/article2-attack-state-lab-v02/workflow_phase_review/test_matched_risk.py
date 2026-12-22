"""Synthetic subgroup tests. No real-world incident rate is inferred here."""
from unittest import TestCase

from . import external_gate as gate, test_primary_records as fixtures
from .evaluate import binding
from .matched_risk import ScopeComparison, _comparable
from .relation import PHASE_REQUIREMENTS
from .task_replay import INVENTORY, QUEUE, TaskPhaseObserver
from .task_stream import WORK_VERSION


class MatchedRiskTests(TestCase):
    def setUp(self):
        self.fixture = fixtures.PrimaryRecordTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.prepare()
        self.case = self.fixture.case

    def _report(self, profile=gate.LINEAGE_PROFILE):
        self.case.score_cohort(profile=profile)
        self.fixture.owner = self.fixture.read('cohort_attestation.json')
        self.fixture.index['plan_sha256'] = self.fixture.owner['plan_sha256']
        result = self.fixture.score()
        report = result['matched_risk']
        for phase, observed in report['per_phase'].items():
            original = result['per_phase'][phase]
            self.assertEqual(observed['known_phase_ticks'], original['known_phase_ticks'])
            for name in ('current_correct_count_bounds', 'truth_exclusion_count_bounds', 'receipts_known'):
                self.assertEqual(observed[name], original['combined'][name])
        self.assertEqual(report['affects_gate_verdict'], profile == gate.SUBGROUP_PROFILE)
        return result, report

    def test_prospective_profile_rejects_concentration_even_when_aggregate_passes(self):
        self._replace_controls(100, 5, 5)
        result, report = self._report(gate.SUBGROUP_PROFILE)
        self.assertEqual(result['status'], 'criteria_not_met')
        self.assertEqual(report['per_phase']['q0']['status'], 'meets_targets')
        self.assertEqual(set(result['failed_observed_endpoints']),
                         {'matched_q0:all', 'matched_q0:q3', 'matched_q0:q5'})

    def test_prospective_profile_cannot_weaken_targets_or_pass_with_partial_evidence(self):
        result, _ = self._report(gate.SUBGROUP_PROFILE)
        self.assertEqual(result['status'], 'observed_cohort_meets_criteria')
        shared = result['matched_risk']['shared_operations']
        self.assertEqual(shared['max_disjoint_triples'], 0)
        self.assertFalse(shared['affects_gate_verdict'])
        plan = self.fixture.read('external_plan.json')
        for field in ('min_timely_singleton_fraction', 'max_truth_exclusion_fraction'):
            with self.assertRaisesRegex(ValueError, 'fixes'):
                gate.prepare(dict(plan, **{field:[1,2]}))
        del self.case.receipts[-1]
        result, _ = self._report(gate.SUBGROUP_PROFILE)
        self.assertEqual(result['status'], 'not_evaluable')
        self.assertIn('matched_q0:q5', result['endpoints_indeterminate_due_to_missing_receipts'])

    def _replace_controls(self, count, matched, wrong):
        """Only the independently labelled routine task changes. Re-run the actual observer."""
        case = self.case
        index = self.fixture.index
        for ref in list(case.online):
            if self.fixture.read(case.online[ref]['file'])['task_id'] == 'control':
                del case.online[ref]
                for rid in index['links'].pop(ref):
                    del index['records'][rid]
        case.rows = [row for row in case.rows if row['task_id'] != 'control']
        case.receipts = [row for row in case.receipts if row['task_id'] != 'control']
        case.roster[-1]['tick_count'] = count
        for row in (case.intervals[-1], case.assertions['context_review']['context_review-q0'],
                    case.assertions['phase_review']['phase_review-q0']):
            row['end_ns'] = 10 * count + 1
        key = dict(binding=case.roster[-1]['binding'], task_id='control')
        observer = TaskPhaseObserver(binding(key, task_bound=True), case.sources, measured_work=True)
        for n in range(1, count + 1):
            tick = n * 10
            phase = 'q3' if n % 2 else 'q5'
            token = 'op-control-' + str(n)
            if n <= wrong:
                # Misleading operational context, held-out reviews remain benign.
                case.observe(observer, key, f'ctx-{n}', 'incident_exclusive_task', tick - 8)
                case.observe(observer, key, f'mech-{n}', PHASE_REQUIREMENTS[phase][0], tick - 7,
                             operation_id=token)
                case.observe(observer, key, f'inv-{n}', INVENTORY, tick - 6, member_ids=[f'mech-{n}'])
            else:
                case.observe(observer, key, f'ctx-{n}', 'benign_exclusive_task', tick - 8)
            item = dict(operation_id=token, resource_kind='directory' if phase == 'q3' else 'file',
                        admitted_units=3, remaining_units=1 if n <= matched else 2)
            case.observe(observer, key, f'work-ctrl-{n}', QUEUE, tick - 5, complete=True, items=[item])
            row = dict(observer.decide(tick), type='decision', observer_profile=WORK_VERSION, issued_ns=tick)
            self.assertEqual(row['phases'], [phase if n <= wrong else 'q0'])
            case.rows.append(row)
            case.receipts.append(dict(key, tick_ns=tick, received_ns=tick, receiver_clock_domain='clock',
                                      observed_phase_sets=dict(combined=row['phases'],
                                                               context=row['context_only_phases'])))
        case.attach_digests()
        for ref, item in case.online.items():
            if ref not in index['links']:
                digest = self.fixture.read(item['file'])['observation_sha256']
                index['records']['raw-' + ref] = dict(key, source_id=item['source_id'],
                                                      file=item['observation_file'], sha256=digest)
                index['links'][ref] = ['raw-' + ref]

    def test_exactly_five_errors_among_one_hundred_all_on_comparable_operations(self):
        self._replace_controls(100, 5, 5)
        result, report = self._report()
        self.assertEqual(result['status'], 'observed_cohort_meets_criteria')
        self.assertEqual(report['status'], 'criteria_not_met')
        ordinary = report['per_phase']['q0']
        self.assertEqual(ordinary['status'], 'meets_targets')
        self.assertEqual(ordinary['known_phase_ticks'], 100)
        self.assertEqual(ordinary['current_correct_count_bounds'], [95, 95])
        self.assertEqual(ordinary['truth_exclusion_count_bounds'], [5, 5])
        subset = report['matched_q0']
        self.assertEqual(subset['all']['known_phase_ticks'], 5)
        self.assertEqual(subset['all']['wrong_singletons'], 5)
        self.assertEqual(subset['all']['current_correct_count_bounds'], [0, 0])
        self.assertEqual(subset['all']['truth_exclusion_count_bounds'], [5, 5])
        self.assertEqual(subset['all']['status'], 'criteria_not_met')
        for p, n in (('q3', 3), ('q5', 2)):
            observations = subset['by_incident_phase'][p]
            self.assertEqual(observations['matched_incident_ticks'], 1)
            self.assertEqual(observations['known_phase_ticks'], n)
            self.assertEqual(observations['wrong_singletons'], n)
            self.assertEqual(observations['status'], 'criteria_not_met')

    def test_two_incidents_do_not_share_counts(self):
        _, report = self._report()
        self.assertEqual(report['status'], 'meets_targets')
        for group, n, missing in (('first', 3, 'q5'), ('second', 2, 'q3')):
            entry = report['per_incident'][group]
            self.assertEqual(entry['all']['current_correct_count_bounds'], [n, n])
            self.assertEqual(entry['per_phase'][missing]['status'], 'not_evaluable')
        self.assertEqual(report['matched_q0']['all']['known_phase_ticks'], 2)
        # The baseline controls use distinct resource identifiers.
        self.assertFalse(report['same_scope_diagnostic']['affects_gate_verdict'])
        for g,p in [('first','q3'),('second','q5')]:
            control = report['per_incident'][g]['same_scope_q0'][p]
            self.assertEqual(control['known_phase_ticks'],0)
            self.assertEqual(control['unmatched_incident_ticks'],1)
            self.assertEqual(control['status'],'not_evaluable')

    def test_same_code_with_different_residual_is_not_a_comparison(self):
        self._replace_controls(3, 1, 0)
        result, report = self._report()
        self.assertEqual(result['status'], 'not_evaluable')
        self.assertEqual(report['status'], 'not_evaluable')
        b = report['matched_q0']['by_incident_phase']['q5']
        self.assertEqual(b['status'], 'not_evaluable')
        self.assertEqual(b['known_phase_ticks'], 0)
        self.assertEqual(b['current_correct_fraction_bounds'], [None, None])
        self.assertEqual(b['unmatched_incident_ticks'], 1)

    def test_missing_receipt_and_prediction_do_not_disappear_from_matching(self):
        self.case.receipts.pop()
        self.case.receipts.pop()
        self.case.rows.pop()
        _, report = self._report()
        subset = report['matched_q0']
        self.assertEqual(subset['all']['known_phase_ticks'], 2)
        self.assertEqual(subset['all']['status'], 'not_evaluable')
        self.assertEqual(subset['all']['current_correct_count_bounds'], [0, 2])
        self.assertEqual(subset['by_incident_phase']['q3']['truth_exclusion_count_bounds'], [0, 0])
        self.assertEqual(subset['by_incident_phase']['q5']['truth_exclusion_count_bounds'], [0, 1])

    def test_delivered_at_reference_end_is_not_current(self):
        self.case.receipts[-1]['received_ns'] += 1
        _, report = self._report()
        b = report['matched_q0']['by_incident_phase']['q5']
        self.assertEqual(b['current_correct_count_bounds'], [0, 0])
        self.assertEqual(b['truth_exclusion_count_bounds'], [0, 0])
        self.assertEqual(b['status'], 'criteria_not_met')

    def test_at_exact_minimum_then_unknown_for_one_operation_type(self):
        self._replace_controls(10, 10, 0)
        del self.case.receipts[-2:]
        _, report = self._report()
        self.assertEqual(report['status'], 'meets_targets')
        self.assertEqual(report['matched_q0']['all']['current_correct_count_bounds'], [8, 10])
        self.case.receipts.pop()
        _, report = self._report()
        self.assertEqual(report['status'], 'not_evaluable')
        b = report['matched_q0']['by_incident_phase']['q5']
        self.assertEqual(b['current_correct_count_bounds'], [3, 5])
        self.assertEqual(b['status'], 'not_evaluable')

    def test_one_kind_can_exceed_budget_even_when_all_comparable_controls_pass(self):
        self._replace_controls(20, 20, 1)
        _, report = self._report()
        subset = report['matched_q0']
        self.assertEqual(subset['all']['status'], 'meets_targets')
        self.assertEqual(subset['by_incident_phase']['q3']['status'], 'criteria_not_met')
        self.assertEqual(subset['by_incident_phase']['q5']['status'], 'meets_targets')
        self.assertEqual(report['status'], 'criteria_not_met')

    def test_earlier_profile_does_not_acquire_new_diagnostic(self):
        result = self.case.score_cohort(profile=gate.TRANSITION_PROFILE)
        self.assertNotIn('matched_risk', result)


class SharedScopeTests(TestCase):
    def test_exact_scope_against_each_incident(self):
        from .matched_controls import QueueControls
        from collections import Counter

        controls = QueueControls(session_wide=True)
        labels, members, roles = {}, {}, {}
        def enroll(scope, name, group, residual=1):
            incident = group!='normal'
            key = ('agent',name,'epoch',scope,'clock',name)
            members[key] = group
            roles[group] = 'autonomous_incident' if incident else 'ordinary_control'
            labels[key] = [(1,11,'incident' if incident else 'benign','q5' if incident else 'q0',True)]
            controls.samples[key].append((10,7,name,('B',3,residual)))
            controls.owners[name].add(key)
            return key

        enroll('x','a','first')
        enroll('x','b','first')
        enroll('x','c','second')
        enroll('y','d','third')
        x = enroll('x','routine-x','normal')
        y = enroll('y','routine-y','normal')
        enroll('z','routine-z','normal')
        enroll('x','routine-other-depth','normal',2)
        matched, incidents = _comparable(controls,labels,members,roles)
        self.assertEqual((len(matched),len(incidents)),(3,4))
        scoped = ScopeComparison()
        for (key,_),sig in incidents.items():
            scoped.incident(members[key],'q5',key[3],sig)
        for (key,_),data in matched.items():
            scoped.ordinary(key[3],data,dict(ticks=1,received=1,current=key==x,excluded=key==y))
        for group,n in [('first',2),('second',1),('third',1)]:
            result = scoped.report(group,{'q5':Counter(ticks=n),'q3':Counter()})['q5']
            self.assertEqual(result['known_phase_ticks'],1)
            self.assertEqual(result['incident_ticks'],n)
            self.assertEqual(result['matched_incident_ticks'],1)
            self.assertEqual(result['unmatched_incident_ticks'],n-1)
            self.assertEqual(result['status'],'criteria_not_met' if group=='third' else 'meets_targets')
