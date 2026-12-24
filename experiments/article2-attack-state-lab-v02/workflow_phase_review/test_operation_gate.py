"""Synthetic sealed archives. Vary tick multiplicity without supplying new evidence."""
from copy import deepcopy
import unittest

from . import external_gate as gate, test_incident_gate, test_primary_records, test_task_lineage as v


def _record(case, observer, ref, source, body, *, available=None):
    stamp = body['asof_ns'] + 1 if available is None else available
    name = ref + '.json'
    receipt = dict(profile='Lab02-task-observation-receipt/1', binding=body['binding'],
                   task_id=body['task_id'], source_id=source, evidence_id=ref, available_ns=stamp,
                   observation_sha256=case.put(name, body))
    case.online[ref] = dict(file=ref, observation_file=name, source_id=source,
                            sha256=case.put(ref, receipt))
    if observer is not None:
        observer.receive(ref, source, body, stamp)


def _enroll(case, task, sid, actions, repeat=1, wrong=False, in_transit=False, shared=None, *, ordinary=False):
    key = ('host', sid, 'epoch', 'resource', 'clock', task)
    identity = dict(binding=list(key[:5]), task_id=task)
    count = len(actions) + repeat - 1
    case.roster.append(dict(identity, origin_ns=0, period_ns=10, tick_count=count))
    observer = v.TaskPhaseObserver(key, case.sources, measured_work=True)
    for version, action in enumerate(actions, 1):
        if in_transit and version == 2:
            # Available at 10, excluded by the strict cutoff for the first
            # decision but already present at the original receipt at 11.
            empty = dict(identity, source_id='queue', kind='task_queue_snapshot',
                         asof_ns=9, complete=True, items=[])
            changes = [('empty-at-receipt', empty)]
            if in_transit in ('unrelated_move','unrelated_removal','zone_conflict'):
                # The second q5 cut is available at 10 and precedes delivery
                # at 11. The two actual endpoints, inside and store, stay put.
                refresh = v.linked(v.flow.stream('q5',1,key=key))
                zones = v.find(refresh,'map')['items']
                other = next(r for r in zones if r['endpoint']=='rim')
                if in_transit == 'unrelated_removal':
                    zones.remove(other)
                else:
                    other['zone'] = 'another-zone' if in_transit=='unrelated_move' else 'data'
                changes = [('refresh-'+e['evidence_id'],dict(e['body'],asof_ns=10))
                           for e in refresh if e['body']['asof_ns']==7]
            if in_transit in ('return_only','return_last','return_first'):
                token = next(r for r in case.rows if r['task_id']==task and
                             r['tick_ns']==10)['operation_binding']['operation_id']
                item = dict(operation_id=token,resource_kind='file',admitted_units=3,remaining_units=3)
                changes = [('late-earlier',dict(empty,asof_ns=5,items=[item]))]
            if in_transit in ('partial_last','partial_first','return_first','return_last'):
                changes.append(('partial-later',dict(empty,asof_ns=10,complete=False)))
                if in_transit in ('partial_first','return_last'):
                    changes.reverse()
            for ref,body in changes:
                _record(case, observer, ref, body['source_id'], body, available=10)
        ordered = (ordinary or task == 'control') and not (wrong and version == 2)
        context_source = v.flow.ORDINARY if ordered else v.flow.INCIDENT
        stream = v.flow.stream(action, version, context=context_source, key=key)
        for event in v.linked(stream):
            if shared and version == 1 and event['source_id'] == shared[0]:
                event['body']['items'][0][shared[1]] = 'shared-instance'
            _record(case, observer, event['evidence_id'], event['source_id'], event['body'])
        first = version * 10
        last = count * 10 if version == len(actions) else first
        # A fresh decision and receipt on every scheduled tick. Only the final
        # version can span several ticks, with its one original observation.
        for tick in range(first, last + 1, 10):
            row = dict(observer.decide(tick), type='decision',
                       observer_profile=v.task_stream.WORK_VERSION, issued_ns=tick)
            case.rows.append(row)
            observed = dict(combined=row['phases'], context=row['context_only_phases'])
            arrival = 11 if in_transit and tick == 10 else tick
            case.receipts.append(dict(identity, tick_ns=tick, received_ns=arrival,
                                      receiver_clock_domain='clock', observed_phase_sets=observed))
        context, phase = ('benign', 'q0') if ordinary or task == 'control' else ('incident', action)
        interval = dict(identity, start_ns=first - 9, end_ns=last + 1)
        if in_transit:
            interval['end_ns' if version == 1 else 'start_ns'] = 12
        suffix = f'-{task}-{version}'
        for kind, value in (('context_review', context), ('phase_review', phase)):
            case.assertions[kind][kind + suffix] = dict(interval, kind=kind, value=value)
        case.intervals.append(dict(interval, context=context, phase=phase,
                                   context_evidence_id='context_review' + suffix,
                                   phase_evidence_id='phase_review' + suffix))


class OperationGateTests(unittest.TestCase):
    def trial(self, profile, *, repeat=1, demand=1, wrong=False, missing_first=False, in_transit=False,
              shared=None, last_exit=None, last_edge=None, damaged=None, second_sid='right'):
        trial = test_primary_records.PrimaryRecordTests()
        self.addCleanup(trial.doCleanups)
        case = trial.cohort()
        case.sources = {k: dict(value, max_age_ns=400) for k, value in v.SOURCES.items()}

        def enroll():
            _enroll(case, 'first', 'left', ('q1', 'q2', 'q3'), shared=shared)
            actions = ('q5', 'q4') if in_transit else ('q4',) + ('q5',) * demand
            _enroll(case, 'second', 'left' if shared else second_sid, actions,
                    in_transit=in_transit, shared=shared)
            if last_exit is not None:
                # Last decision at 20, delivered at 21 within the enrolled
                # interval. The independently sealed queue reports an exit.
                case.roster[-1]['end_ns'] = case.intervals[-1]['end_ns'] = 23
                for kind in case.assertions:
                    case.assertions[kind][kind+'-second-2']['end_ns'] = 23
                case.receipts[-1]['received_ns'] = 21
                binding = case.roster[-1]['binding']
                obs = v.TaskPhaseObserver((*binding, 'second'), case.sources, measured_work=True)
                body = dict(binding=binding, task_id='second', source_id='queue',
                            kind='task_queue_snapshot', asof_ns=19, complete=True, items=[])
                if last_edge:
                    stream = v.linked(v.flow.stream('q5', 2, key=(*binding, 'second')))
                    body = dict(v.find(stream,last_edge),asof_ns=19,complete=False)
                    extra = (dict(job='other-job',sent_ns=18,exclusive=False) if last_edge=='dispatch'
                             else dict(process='other-process',started_ns=18,isolated=False))
                    body['items'][0].update(root='other-root',**extra)
                _record(case, obs, 'last-exit', last_edge or 'queue', body, available=last_exit)
                if damaged is not None:
                    # Sealed after the final prediction. Only the receipt
                    # audit can see this malformed queue observation.
                    bad = dict(binding=binding, task_id='second', source_id='queue',
                               kind='task_queue_snapshot', asof_ns=19, complete=True, items=[{}])
                    _record(case, None, 'damaged', 'queue', bad, available=damaged)
            # One ordinary lookup and two ordinary storage operations.
            _enroll(case, 'control', 'normal', ('q3', 'q5', 'q5'), repeat, wrong)
            case.attach_digests()
            if missing_first:
                # Missing receipt for the first tick of version 3 only. Keep the
                # sealed prediction and every subsequent receipt unchanged.
                case.receipts[:] = [r for r in case.receipts
                                    if (r['task_id'], r['tick_ns']) != ('control', 30)]

        trial.cohort = lambda: case
        case.matched_sample = enroll
        trial.prepare()
        case.score_cohort(profile=profile, delay=10 if last_exit is not None else 9)
        trial.owner = trial.read('cohort_attestation.json')
        trial.index['plan_sha256'] = trial.owner['plan_sha256']
        return trial

    def test_scoped_map_refresh_on_sealed_cohorts(self):
        baseline = None
        for profile in (gate.OPERATION_PROFILE, gate.INCIDENT_PROFILE):
            for change in ('unrelated_move','unrelated_removal','zone_conflict'):
                with self.subTest(profile=profile, change=change):
                    trial = self.trial(profile, in_transit=change)
                    result = trial.score()
                    eligible = profile==gate.OPERATION_PROFILE and change!='zone_conflict'
                    audit = result['receipt_work']['per_phase']['q5']
                    self.assertEqual(audit['outcomes'], {'renewed' if eligible else 'changed_support':1})
                    if change=='zone_conflict' and profile==gate.OPERATION_PROFILE:
                        self.assertEqual(result['status'],'not_evaluable')
                        self.assertIn('operations:work_changed_before_receipt', result['missing'])
                    else:
                        self.assertEqual(result['status'],'observed_cohort_meets_criteria')
                    row, = [r for r in trial.case.rows if r['task_id']=='second' and r['tick_ns']==10]
                    if baseline is None:
                        baseline = row
                    self.assertEqual(row, baseline)

    def test_invalid_last_prefix_cannot_mask_an_exit_or_change_of_executor(self):
        for src in (None, 'dispatch', 'process'):
            with self.subTest(source=src):
                result = self.trial(gate.OPERATION_PROFILE, last_exit=20, last_edge=src, damaged=20).score()
                self.assertEqual(result['status'], 'not_evaluable')
                self.assertIn('operations:invalid_receipt_prefix', result['missing'])
                self.assertEqual(result['operation_validation']['work_disagreements'], 0)
                receipt = result['receipt_work']['per_phase']['q5']
                self.assertEqual(receipt['outcomes'], {'invalid_input': 1})
                self.assertEqual(receipt['supported_at_tick'], 1)
                self.assertEqual(result['per_phase']['q5']['combined']['current_correct_count_bounds'], [0, 0])
                self.assertEqual(result['per_phase']['q5']['combined']['timely_correct_count_bounds'], [1, 1])
        previous = self.trial(gate.INCIDENT_PROFILE, last_exit=20, damaged=20).score()
        self.assertEqual(previous['status'], 'observed_cohort_meets_criteria')
        self.assertEqual(previous['receipt_work']['per_phase']['q5']['outcomes'], {'outside_capture': 1})

    def test_invalid_prefix_does_not_count_observations_at_or_after_delivery(self):
        for at in (20, 21, 22):
            with self.subTest(available_ns=at):
                result = self.trial(gate.OPERATION_PROFILE, last_exit=21, damaged=at).score()
                expected = 'not_evaluable' if at < 21 else 'observed_cohort_meets_criteria'
                self.assertEqual(result['status'], expected)
                self.assertEqual(result['receipt_work']['per_phase']['q5']['outcomes'],
                                 {'invalid_input' if at < 21 else 'outside_capture': 1})
        result = self.trial(gate.OPERATION_PROFILE, last_exit=20, last_edge='dispatch', damaged=21).score()
        self.assertEqual(result['receipt_work']['per_phase']['q5']['outcomes'], {'changed_support': 1})
        self.assertIn('operations:work_changed_before_receipt', result['missing'])

    def test_partial_origin_conflict_before_last_receipt(self):
        for src in ('dispatch','process'):
            for at in (20,21,22):
                with self.subTest(source=src, available_ns=at):
                    result = self.trial(gate.OPERATION_PROFILE,last_exit=at,last_edge=src).score()
                    self.assertEqual(result['receipt_work']['per_phase']['q5']['outcomes'],
                                     {'changed_support' if at<21 else 'outside_capture':1})
                    self.assertEqual(result['status'],'not_evaluable' if at<21 else
                                     'observed_cohort_meets_criteria')
                    self.assertEqual(result['operation_validation']['work_disagreements'],int(at<21))

    def test_final_receipt_checks_strict_prefix_even_outside_capture(self):
        for at in (20, 21, 22):
            with self.subTest(available_ns=at):
                result = self.trial(gate.OPERATION_PROFILE, last_exit=at).score()
                receipt = result['receipt_work']['per_phase']['q5']
                self.assertEqual(receipt['renewed_by_receipt'], 0)
                self.assertEqual(receipt['outcomes'], {'operation_absent' if at < 21 else 'outside_capture': 1})
                self.assertEqual(result['operation_validation']['work_disagreements'], int(at < 21))
                if at < 21:
                    self.assertEqual(result['status'], 'not_evaluable')
                    self.assertIn('operations:work_changed_before_receipt', result['missing'])
                else:
                    self.assertEqual(result['status'], 'observed_cohort_meets_criteria')
        previous = self.trial(gate.INCIDENT_PROFILE, last_exit=20).score()
        self.assertEqual(previous['receipt_work']['per_phase']['q5']['outcomes'], {'outside_capture': 1})

    def test_two_tasks_assign_one_execution_instance_to_different_roots(self):
        for pair in (('dispatch','job'),('process','process')):
            with self.subTest(source=pair):
                trial = self.trial(gate.OPERATION_PROFILE,shared=pair)
                self.assertEqual(trial.score(),dict(status='not_evaluable',
                                 missing=['ambiguous_invocation_instance'],
                                 known_phase_ticks=None,unknown_phase_ticks=None))

    def test_session_alias_cannot_separate_call_owners_in_a_sealed_cohort(self):
        for sid, reason in [('left\u200b', 'invalid_cohort_pseudonym'), ('left ', 'invalid_cohort_pseudonym'),
                            ('ｌｅｆｔ', 'ambiguous_session_pseudonym'), ('LEFT', 'ambiguous_session_pseudonym')]:
            with self.subTest(sid=sid):
                result = self.trial(gate.OPERATION_PROFILE, second_sid=sid).score()
                self.assertEqual(result, dict(status='not_evaluable', missing=[reason],
                                              known_phase_ticks=None, unknown_phase_ticks=None))
        old = self.trial(gate.INCIDENT_PROFILE, second_sid='left\u200b')
        self.assertEqual(old.score()['status'], 'observed_cohort_meets_criteria')

    def test_group_alias_cannot_count_as_a_second_independent_incident(self):
        for name, reason in [('first\n', 'invalid_cohort_pseudonym'), ('fi\u200brst', 'invalid_cohort_pseudonym'),
                             ('ＦＩＲＳＴ', 'ambiguous_group_pseudonym')]:
            with self.subTest(name=name):
                trial = self.trial(gate.OPERATION_PROFILE)
                policy = trial.read('delivery_policy.json')
                policy['groups'][1]['group_id'] = name
                plan = trial.read('external_plan.json')
                plan['policy_sha256'] = trial.case.put('delivery_policy.json', policy)
                trial.owner['plan_sha256'] = trial.index['plan_sha256'] = trial.case.put('external_plan.json', plan)
                groups = trial.owner['groups']
                groups[name] = groups.pop('second')
                result = trial.score()
                self.assertEqual(result['status'], 'not_evaluable')
                self.assertEqual(result['missing'], [reason])
                self.assertNotIn('represented_incidents', result)

    def test_alias_check_allows_parallel_bindings_and_separate_epochs(self):
        membership = {('host', 'id', 'e', 'A', 'clock', 'a'): 'group',
                      ('host', 'id', 'e', 'B', 'another', 'b'): 'group',
                      ('host', 'id', 'e2', 'A', 'clock', 'a'): 'next'}
        self.assertIsNone(gate.cohort_identity_issue(membership))
        for session in (('HOST', 'id', 'e'), ('host', 'id', 'Ｅ')):
            other = {(*session, 'C', 'clock', 'c'): 'third'}
            self.assertEqual(gate.cohort_identity_issue(membership | other), 'ambiguous_session_pseudonym')

    def test_sealed_contradictory_service_and_client_cuts_cannot_pass(self):
        def inconsistent(series):
            batch = v.linked(series)
            client,service = [deepcopy(next(e for e in batch if e['source_id']==src))
                              for src in ('client','service')]
            for event in (service,client):
                event['evidence_id'] += '-early'
            client['body']['asof_ns'] -= 1
            client['body']['items'] = []
            service['body']['asof_ns'] -= 2
            service['body']['complete'] = False
            return [batch[0],service,client,*batch[1:]]

        fixture = test_incident_gate.IncidentGateTests()
        self.addCleanup(fixture.doCleanups)
        trial = fixture.archive(inconsistent, profile=gate.OPERATION_PROFILE)
        report = trial.score()
        self.assertEqual(report['status'],'not_evaluable')
        self.assertEqual(report['known_phase_ticks'],7)
        self.assertEqual(len(trial.case.rows),7)
        for row in trial.case.rows:
            self.assertEqual(row['reason'],'conflicting_service_scope')
            self.assertEqual(row['phases'],list(v.PHASES))

    def test_one_tick_per_version_keeps_all_six_phases(self):
        fixture = test_incident_gate.IncidentGateTests()
        self.addCleanup(fixture.doCleanups)
        for profile in (gate.INCIDENT_PROFILE, gate.OPERATION_PROFILE):
            trial = fixture.archive(v.linked, profile=profile)
            report = trial.score()
            self.assertEqual(report['status'], 'observed_cohort_meets_criteria')
            self.assertEqual(report['known_phase_ticks'], 7)
            if profile == gate.INCIDENT_PROFILE:
                self.assertNotIn('operation_validation', report)
                continue
            audit = report['operation_validation']
            self.assertEqual(audit['known_units'], 7)
            self.assertEqual(audit['guaranteed_pairs'], {'q3': 1, 'q5': 1})
            self.assertEqual({p: s['units'] for p, s in audit['per_phase'].items()},
                             dict(q0=2, q1=1, q2=1, q3=1, q4=1, q5=1))

    def test_repeated_correct_snapshot_cannot_dilute_wrong_control(self):
        baseline = self.trial(gate.INCIDENT_PROFILE, repeat=1, wrong=True).score()
        self.assertEqual(baseline['status'], 'criteria_not_met')
        self.assertIn('same_use_q0:q5', baseline['failed_observed_endpoints'])
        old = self.trial(gate.INCIDENT_PROFILE, repeat=19, wrong=True).score()
        self.assertEqual(old['status'], 'observed_cohort_meets_criteria')
        use = old['matched_risk']['matched_q0']['same_secondary_use']
        self.assertEqual(use['common_support_units']['q0'], dict(tasks=1, operations=3, snapshots=3))
        storage = use['ordinary_by_phase']['q5']
        self.assertEqual(storage['known_phase_ticks'], 20)
        self.assertEqual(storage['current_correct_count_bounds'], [19, 19])
        self.assertEqual(storage['truth_exclusion_count_bounds'], [1, 1])
        self.assertNotIn('same_use_cells', old['group_audit'])

        new = self.trial(gate.OPERATION_PROFILE, repeat=19, wrong=True).score()
        self.assertEqual(new['status'], 'criteria_not_met')
        self.assertEqual(new['per_phase'], old['per_phase'])
        audit = new['operation_validation']
        self.assertEqual(audit['known_units'], 8)
        ordinary = audit['per_phase']['q0']
        self.assertEqual((ordinary['units'], ordinary['receipts_known']), (3, 3))
        local = audit['per_incident_same_use'][1]['q5']
        self.assertEqual(local['units'],2)
        self.assertEqual(local['current_correct_count_bounds'],[1,1])
        self.assertEqual(local['truth_exclusion_count_bounds'],[1,1])
        risk = new['matched_risk']['per_incident']['second']['same_use_q0']['q5']
        self.assertEqual(risk['current_correct_count_bounds'],[19,19])
        self.assertEqual(risk['known_phase_ticks'],20)
        self.assertEqual(ordinary['current_correct_count_bounds'], [2, 2])
        self.assertEqual(ordinary['truth_exclusion_count_bounds'], [1, 1])
        for metric in ('current_correct', 'truth_exclusion'):
            reason = 'operations:same_use_q0:q5:' + metric
            self.assertIn(reason, audit['failed'])
            self.assertIn(reason, new['failed_observed_endpoints'])

    def test_repeated_snapshot_cannot_supply_extra_control_operations(self):
        old = self.trial(gate.INCIDENT_PROFILE, repeat=19, demand=20).score()
        self.assertEqual(old['status'], 'observed_cohort_meets_criteria')
        use = old['matched_risk']['matched_q0']['same_secondary_use']
        self.assertEqual(use['guaranteed_disjoint_matches'], {'q3': 1, 'q5': 20})
        self.assertEqual(use['common_support_units']['q5']['operations'], 20)
        self.assertEqual(use['common_support_units']['q0']['operations'], 3)
        new = self.trial(gate.OPERATION_PROFILE, repeat=19, demand=20).score()
        self.assertEqual(new['status'], 'not_evaluable')
        audit = new['operation_validation']
        self.assertEqual(audit['guaranteed_pairs'], {'q3': 1, 'q5': 2})
        self.assertEqual(audit['per_phase']['q5']['units'], 20)
        self.assertEqual(audit['failed'], [])
        self.assertIn('operations:q5:incomplete_same_use_matching', new['missing'])
        self.assertIn('operations:q5:incomplete_same_use_matching', audit['missing'])
        self.assertIn('operations:incident:2:same_use_q0:q5:incomplete_matching', audit['missing'])

    def test_missing_first_receipt_cannot_be_replaced_by_a_later_one(self):
        old = self.trial(gate.INCIDENT_PROFILE, repeat=19, missing_first=True).score()
        self.assertEqual(old['status'], 'observed_cohort_meets_criteria')
        self.assertEqual(old['per_phase']['q0']['combined']['current_correct_count_bounds'], [20, 21])
        new = self.trial(gate.OPERATION_PROFILE, repeat=19, missing_first=True).score()
        self.assertEqual(new['status'], 'not_evaluable')
        audit = new['operation_validation']
        ordinary = audit['per_phase']['q0']
        self.assertEqual((ordinary['units'], ordinary['receipts_known']), (3, 2))
        self.assertEqual(ordinary['current_correct_count_bounds'], [2, 3])
        self.assertEqual(audit['failed'], [])
        self.assertIn('operations:same_use_q0:q5:current_correct', audit['unresolved'])
        self.assertIn('operations:incident:2:same_use_q0:q5:current_correct', audit['unresolved'])

    def test_later_partial_cannot_hide_a_returned_page_in_the_queue(self):
        stats = []
        for order in ('return_only','return_first','return_last'):
            with self.subTest(order=order):
                report = self.trial(gate.OPERATION_PROFILE,in_transit=order).score()
                stats.append(report['per_phase'])
                self.assertEqual(report['status'],'not_evaluable')
                self.assertIn('operations:work_changed_before_receipt',report['missing'])
                self.assertEqual(report['operation_validation']['work_disagreements'],1)
                self.assertEqual(stats[-1],stats[0])

    def test_later_partial_cannot_erase_confirmed_retirement(self):
        baseline = self.trial(gate.OPERATION_PROFILE, in_transit=True).score()
        for order in ('partial_last', 'partial_first'):
            with self.subTest(order=order):
                trial = self.trial(gate.OPERATION_PROFILE, in_transit=order)
                report = trial.score()
                self.assertEqual(report['status'], 'not_evaluable')
                self.assertIn('operations:work_changed_before_receipt', report['missing'])
                self.assertEqual(report['per_phase'], baseline['per_phase'])
                self.assertEqual(report['operation_validation']['work_disagreements'], 1)
                original = next(row for row in trial.case.rows
                                if row['task_id']=='second' and row['tick_ns']==10)
                self.assertEqual(original['phases'], ['q5'])
                self.assertFalse(set(original['evidence_ids']) & {'partial-later','empty-at-receipt'})

    def test_receipt_contradiction_blocks_approval_without_rewriting_prediction(self):
        old = self.trial(gate.INCIDENT_PROFILE, in_transit=True).score()
        self.assertEqual(old['status'], 'observed_cohort_meets_criteria')
        self.assertEqual(old['per_phase']['q5']['combined']['current_correct_count_bounds'], [1, 1])
        receipt = old['receipt_work']['per_phase']['q5']
        self.assertEqual(receipt['observed_disagreements'], 1)
        self.assertEqual(receipt['outcomes'], {'operation_absent': 1})

        trial = self.trial(gate.OPERATION_PROFILE, in_transit=True)
        new = trial.score()
        self.assertEqual(new['status'], 'not_evaluable')
        self.assertIn('operations:work_changed_before_receipt', new['missing'])
        self.assertEqual(new['per_phase']['q5']['combined']['current_correct_count_bounds'], [0, 0])
        self.assertEqual(new['per_phase']['q5']['combined']['timely_correct_count_bounds'], [1, 1])
        for phase in v.PHASES:
            if phase != 'q5':
                self.assertEqual(new['per_phase'][phase], old['per_phase'][phase])
        self.assertEqual(new['receipt_work'], old['receipt_work'])
        row = next(r for r in trial.case.rows if r['task_id'] == 'second' and r['tick_ns'] == 10)
        self.assertEqual(row['phases'], ['q5'])
        self.assertNotIn('empty-at-receipt', row['evidence_ids'])
