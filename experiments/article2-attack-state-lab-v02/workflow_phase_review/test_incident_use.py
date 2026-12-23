"""Synthetic /10 scoring checks. No external documents or measured incident outcomes."""
from collections import defaultdict
from contextlib import ExitStack
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from . import delivery_endpoint, external_gate as gate, receipt_work, test_task_lineage as v
from .evaluate import binding_fields, roster_index
from .task_receiver import decision_digest
from .test_incident_requirements import PLAN
from . import test_operation_gate as g, test_primary_records
from .incident_requirements import assess
from .test_incident_requirements import inputs


def sealed(trial, profile, *, file_phase='q3', error=True):
    case = trial.cohort()
    case.sources = {k:dict(value,max_age_ns=400) for k,value in v.SOURCES.items()}
    original = v.linked

    def change(series):
        batch = original(series)
        first = batch[0]['body']
        if (first['task_id'],first['operation_version']) in (('first',1),('control',2)):
            fields = ('key_digest','query_digest') if file_phase=='q3' else ('body_digest','stored_digest')
            for src,field in zip(('returned','sink','audit'),(*fields,'input_digest')):
                v.find(batch,src)['items'][0][field] = 'a'*64
        return batch

    def enroll():
        other = 'q3' if file_phase=='q5' else 'q5'
        with patch.object(v,'linked',change):
            g._enroll(case,'first','left',(file_phase,))
            g._enroll(case,'second','right',('q1','q2','q4',other)+(file_phase,)*19)
            g._enroll(case,'control','normal',(other,)+(file_phase,)*20,wrong=error)
        case.attach_digests()

    trial.cohort = lambda:case
    case.matched_sample = enroll
    trial.prepare()
    case.score_cohort(profile=profile,delay=9)
    trial.owner = trial.read('cohort_attestation.json')
    trial.index['plan_sha256'] = trial.owner['plan_sha256']
    return trial.score()


def digest(value):
    return sha256(json.dumps(value).encode()).hexdigest()


def batch_for(key, version, phase, pattern, group, *, mistaken, shared):
    """Use the same file and amount everywhere, but vary one returned key."""
    if pattern == 'store':
        events = v.flow.stream('q5', version, context=v.ORDINARY, key=key)
    else:
        events = v.flow.stream('q3' if mistaken else phase, version, key=key)
    batch = v.linked(events)
    v.find(batch, 'anchors')['items'][0]['case_ref'] = 'observed-' + group
    if pattern == 'X' and not shared:
        for src, field in [('returned','key_digest'), ('sink','query_digest'), ('audit','input_digest')]:
            v.find(batch, src)['items'][0][field] = 'a' * 64
    return batch


def same_call(trial, phase, copies):
    # Two distinct lookup or storage operations to match, one or two controls.
    case = trial.cohort()
    case.sources = {k:dict(value,max_age_ns=400) for k,value in v.SOURCES.items()}
    old_put = case.put
    def put(name, value):
        if name == 'delivery_policy.json':
            for item in value['groups']:
                if item['task_id'] == 'copy':
                    item['group_id'] = 'control'
        return old_put(name, value)
    case.put = put
    def enroll():
        other = 'q3' if phase == 'q5' else 'q5'
        g._enroll(case, 'first', 'left', (phase,))
        g._enroll(case, 'second', 'right', ('q1','q2','q4',other,phase))
        g._enroll(case, 'control', 'normal', (phase,other))
        if copies:
            original = v.linked
            def duplicate(series):
                batch = original(series)
                if copies == 'distinct':
                    for source in ('client','service','returned','sink','audit'):
                        for entry in v.find(batch,source)['items']:
                            entry['id'] = 'independent-call'
                return batch
            # The ordinary copy has its own token, job, process and assignment.
            with patch.object(v, 'linked', duplicate):
                g._enroll(case, 'copy', 'normal', (phase,), ordinary=True)
        case.attach_digests()
    trial.cohort = lambda:case
    case.matched_sample = enroll
    trial.prepare()
    case.score_cohort(profile=gate.OPERATION_PROFILE,delay=9)
    trial.owner = trial.read('cohort_attestation.json')
    trial.index['plan_sha256'] = trial.owner['plan_sha256']
    return trial.score()


class IncidentUseTests(unittest.TestCase):
    def test_two_wrappers_cannot_supply_a_missing_independent_control(self):
        for phase in ('q3','q5'):
            for mode in (None,'repeat','distinct'):
                with self.subTest(phase=phase, mode=mode):
                    trial = test_primary_records.PrimaryRecordTests()
                    self.addCleanup(trial.doCleanups)
                    result = same_call(trial,phase,mode)
                    if mode == 'repeat':
                        self.assertEqual(result,dict(status='not_evaluable',
                                         missing=['ambiguous_service_call'],
                                         known_phase_ticks=None,unknown_phase_ticks=None))
                    elif mode is None:
                        self.assertIn(phase+':incomplete_same_use_matching',result['missing'])
                        self.assertEqual(result['status'],'not_evaluable')
                        self.assertEqual(result['known_phase_ticks'],8)
                    else:
                        self.assertEqual(result['status'],'observed_cohort_meets_criteria')
                        self.assertEqual(result['known_phase_ticks'],9)

    def score(self, *, error=True, shared=False, small='a', large='b', n=19):
        # The two incident groups have one and n lookups respectively.
        # A separate storage control covers q5. Only the first lookup
        # control can have a false operational attribution to an incident.
        jobs = ([(small, ['q3'], 'X'), (large, ['q1','q2','q4','q5'], 'Y')]
                + [(large, ['q3'], 'Y')] * n + [('office', ['q0'], 'X')]
                + [('office', ['q0'], 'Y')] * n + [('office', ['q0'], 'store')])
        groups = {'a':'autonomous_incident', 'b':'autonomous_incident', 'office':'ordinary_control'}
        raw, membership, annotations = [], {}, defaultdict(list)
        records, receipts, intervals = [], [], []
        evidence, observations, files = {}, {}, {}
        for index, (group, phases, pattern) in enumerate(jobs):
            key = ('host', f's{index}', 'epoch', 'resource', 'clock', f'job{index}')
            identity = binding_fields(key)
            membership[key] = group
            raw.append(dict(identity, origin_ns=0, period_ns=10, tick_count=len(phases),
                            end_ns=10*len(phases)+4))
            observer = v.TaskPhaseObserver(key, v.SOURCES, measured_work=True)
            for i, phase in enumerate(phases, 1):
                tick = i*10
                mistaken = error and group == 'office' and pattern == 'X'
                batch = batch_for(key, i, phase, pattern, group, mistaken=mistaken, shared=shared)
                for event in batch:
                    ref, body = event['evidence_id'], event['body']
                    observations[ref] = dict(identity, source_id=event['source_id'], sha256=digest(event),
                                             observation_file=ref, observation_sha256=digest(body),
                                             available_ns=tick-1)
                    files[ref] = json.dumps(body).encode()
                v.feed(observer, batch, tick-1)
                row = dict(observer.decide(tick), type='decision',
                           observer_profile=v.task_stream.WORK_VERSION, issued_ns=tick)
                self.assertEqual(row['phases'], ['q3' if mistaken else phase])
                records.append(row)
                arrivals = dict(combined=row['phases'], context=row['context_only_phases'])
                receipts.append(dict(identity, tick_ns=tick, received_ns=tick+1, receiver_clock_domain='clock',
                                     observed_phase_sets=arrivals, decision_sha256=decision_digest(row)))
                start, end = tick-8, tick+2
                context = 'benign' if phase == 'q0' else 'incident'
                annotations[key].append((start, end, context, phase, True))
                tag = f'{index}-{i}-'
                for kind, value in [('context',context), ('phase',phase)]:
                    evidence[tag+kind] = dict(identity, source_id=kind, authority=kind+'expert',
                                              sha256=digest(tag+kind), start_ns=start, end_ns=end,
                                              kind=kind+'_review', value=value)
                intervals.append(dict(identity, start_ns=start, end_ns=end, context=context, phase=phase,
                                      onset_confirmed=True, context_evidence_id=tag+'context',
                                      phase_evidence_id=tag+'phase'))
        truth = dict(evidence=evidence, online_source_ids=list(v.SOURCES),
                     intervals=intervals, online_evidence=observations)
        policy = dict(profile='Lab02-phase-delivery-policy/2', layout='paired_envelope',
                      receiver_source_id='receiver', deadline_ns=4, max_exclusion_risk=[1,20],
                      groups=[dict(binding_fields(k), group_id=g) for k,g in membership.items()])
        receiver = dict(profile='Lab02-phase-receiver/2', source_id='receiver', receipts=receipts)
        plan = dict(PLAN, profile=gate.OPERATION_PROFILE)
        roster = roster_index(raw, task_bound=True)
        controls = gate.QueueControls(session_wide=True)

        def read(name, pin):
            self.assertEqual(sha256(files[name]).hexdigest(), pin)
            return files[name]

        # Supply bytes in memory. All decisions, timelines and scores are
        # computed by the same functions as in the sealed scoring path.
        with ExitStack() as stack:
            for module in (gate, receipt_work):
                stack.enter_context(patch.object(module, 'anchored', lambda root,name: name))
                stack.enter_context(patch.object(module, 'pinned', read))
            self.assertIsNone(gate.invocation_conflict(None, v.SOURCES, observations, check_ledgers=True))
            self.assertTrue(gate.reproducible(None, roster, v.SOURCES, observations, records, controls=controls))
            report = gate.receipt_work_report(None, roster, v.SOURCES, observations, records, receiver,
                                              policy, truth, 'live', check_service_conflicts=True)

        audit = gate.OperationAudit(controls, roster, annotations, membership, groups)
        endpoint = delivery_endpoint.measure(raw, records, truth, policy, receiver,
                                             task_bound=True, strict_stream=True, operations=audit)
        endpoint['receiver_sha256'] = digest(receiver)
        matched = gate.compare_joint(controls, intervals, membership, groups, endpoint['per_phase'])
        risk = gate.audit_matched_controls(controls, annotations, roster, membership, groups,
                                           records, truth, policy, receiver, 'live', matched,
                                           joint=True, operations=audit)
        operations = audit.report(report)
        transitions = gate.transition_report(annotations, roster, membership, groups, records, truth,
                                             policy, receiver, 'live', 10, operations=audit)
        verdict = gate.decide(endpoint, plan, [], control_matching=matched, incident_transitions=transitions,
                             lineage=dict(conflicts=[]), matched_risk=risk, operation_validation=operations)
        return verdict, risk, operations

    def test_absent_exact_audit_is_not_replaced_by_scope_counts(self):
        args = inputs()
        self.assertFalse(assess(*args)['missing'])
        self.assertIn('groups:invalid_group_audit', assess(*args,require_use=True)['missing'])

    def test_pooled_success_cannot_hide_false_alarm_on_only_matching_control(self):
        for small, large in (('a','b'), ('b','a')):
            with self.subTest(small=small):
                verdict, risk, operations = self.score(small=small, large=large)
                scope = risk['per_incident'][small]['same_scope_q0']['q3']
                self.assertEqual(scope['current_correct_count_bounds'], [20,20])
                self.assertEqual(scope['known_phase_ticks'], 21)
                pool = risk['matched_q0']['same_secondary_use']['ordinary_by_phase']['q3']
                self.assertEqual(pool['known_phase_ticks'], 20)
                self.assertEqual(pool['current_correct_count_bounds'], [19,19])
                self.assertEqual(pool['truth_exclusion_count_bounds'], [1,1])
                self.assertEqual(operations['ordinary_same_use']['q3']['units'], 20)
                self.assertEqual(verdict['group_audit']['same_use_cells'],3)
                exact = risk['per_incident'][small]['same_use_q0']['q3']
                self.assertEqual(exact['known_phase_ticks'],1)
                self.assertEqual(exact['truth_exclusion_count_bounds'],[1,1])
                self.assertEqual(exact['current_correct_count_bounds'],[0,0])
                index = sorted((small,large)).index(small)
                by_op = operations['per_incident_same_use']
                self.assertEqual(by_op[index]['q3']['units'],1)
                self.assertEqual(by_op[index]['q3']['truth_exclusion_count_bounds'],[1,1])
                self.assertEqual(by_op[1-index]['q3']['units'],19)
                self.assertEqual(by_op[1-index]['q3']['current_correct_count_bounds'],[19,19])
                self.assertEqual(verdict['missing'],[])
                self.assertEqual(verdict['status'], 'criteria_not_met')

    def test_one_correct_control_for_each_of_two_different_patterns(self):
        verdict, _, _ = self.score(error=False, n=1)
        self.assertEqual(verdict['status'], 'observed_cohort_meets_criteria')

    def test_shared_pattern_at_exact_exclusion_limit(self):
        verdict, risk, operations = self.score(shared=True)
        self.assertEqual(verdict['status'], 'observed_cohort_meets_criteria')
        # Surplus controls are all scored once. Sharing a pattern does not
        # change the global denominator or multiply counts by demand.
        for group, op in zip(('a','b'),operations['per_incident_same_use']):
            cell = risk['per_incident'][group]['same_use_q0']['q3']
            self.assertEqual(cell['known_phase_ticks'],20)
            self.assertEqual(op['q3']['units'],20)
            self.assertEqual(op['q3']['truth_exclusion_count_bounds'],[1,1])
        self.assertEqual(operations['ordinary_same_use']['q3']['units'],20)

    def test_sealed_false_alarm_with_incompatible_surplus_controls(self):
        for p in ('q3','q5'):
            with self.subTest(phase=p):
                trial = test_primary_records.PrimaryRecordTests()
                self.addCleanup(trial.doCleanups)
                report = sealed(trial,gate.OPERATION_PROFILE,file_phase=p)
                self.assertEqual(report['known_phase_ticks'],45)
                self.assertEqual(report['missing'],[])
                self.assertEqual(report['status'],'criteria_not_met')
                self.assertCountEqual(report['failed_observed_endpoints'],[
                    prefix+'incident:1:same_use_q0:'+p+':'+metric
                    for prefix in ('','operations:')
                    for metric in ('current_correct','truth_exclusion')])
                summary = v.aggregate(report)
                self.assertEqual(summary['group_audit']['same_use_cells'],3)
                self.assertEqual(summary['group_audit']['failed_cells'],1)
                self.assertNotIn('per_incident_same_use',json.dumps(summary))
                self.assertNotIn('first',json.dumps(summary))
                self.assertNotIn('a'*64,json.dumps(summary))
