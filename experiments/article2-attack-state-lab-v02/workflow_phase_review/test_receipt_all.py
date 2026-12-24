"""Synthetic /10 sealed cohorts. Receipt evidence must cover non-file phases too."""
from copy import deepcopy
import unittest

from . import external_gate as gate, test_operation_gate as g, test_lineage_receipt as cuts
from . import test_task_lineage as v
from .receipt_work import _at_receipt, _origin


class AllPhaseReceiptTests(unittest.TestCase):
    def test_return_and_use_must_describe_the_same_field_in_causal_order(self):
        for phase in ('q0', 'q3', 'q5'):
            for bad in ('digest','time','another'):
                initial,fresh = cuts.cuts(phase,extend=True)
                field = 'body_digest' if phase=='q5' else 'key_digest'
                if bad=='digest':
                    v.find(fresh,'returned')['items'][1][field] = '9'*64
                elif bad=='time':
                    v.find(fresh,'sink')['items'][1]['used_ns'] = 8
                else:
                    v.find(fresh,'sink')['items'][1][
                        'query_digest' if phase=='q5' else 'stored_digest'] = '9'*64
                subset = [e for e in fresh if e['source_id'] in ('returned','sink','audit')]
                with self.subTest(phase=phase, bad=bad):
                    r = cuts.audit_report(initial,subset,check_service_conflicts=True)
                    self.assertEqual(r['observed_disagreements'], 1)

    def test_noncontent_call_incompatible_with_secondary_use(self):
        for phase in ('q1','q2','q4'):
            initial,fresh = cuts.cuts(phase)
            for src,field,at in (('returned','returned_ns',8), ('sink','used_ns',9),
                                 ('audit','observed_ns',10)):
                entry = v.find(cuts.cuts('q3')[1],src)['items'][0]
                entry[field] = at
                v.find(fresh,src)['items'] = [entry]
            subset = [e for e in fresh if e['source_id'] in ('returned','sink','audit')]
            r = cuts.audit_report(initial,subset,check_service_conflicts=True)
            self.assertEqual(r['observed_disagreements'], 1)

    def test_immutable_call_binding_across_cuts_without_map(self):
        from .test_service_prefix import extra_call
        for phase in v.PHASES:
            initial,fresh = cuts.cuts(phase)
            extra_call(fresh,'q1')
            v.find(fresh,'client')['items'][1]['dst'] = 'inside'
            v.find(fresh,'client')['asof_ns'] = 10
            subset = [e for e in fresh if e['source_id'] in ('client','service')]
            with self.subTest(phase=phase):
                r = cuts.audit_report(initial,subset,check_service_conflicts=True)
                self.assertEqual(r['observed_disagreements'], 1)

    def test_partial_use_disagreement_includes_routine_and_respects_receipt(self):
        for phase in ('q0','q3','q5'):
            initial, fresh = cuts.cuts(phase, extend=True)
            v.find(fresh,'audit')['items'][1]['input_digest'] = 'f'*64
            audit = [e for e in fresh if e['source_id']=='audit']
            others = [e for e in fresh if e['source_id'] in ('returned','sink')]
            for batch, late, expected in ((audit+others, [], 1), (others+audit, [], 1),
                                           (audit, others, 0), (others, audit, 0)):
                with self.subTest(phase=phase, sources=[e['source_id'] for e in batch]):
                    r = cuts.audit_report(initial, batch, [(late,13)], check_service_conflicts=True)
                    self.assertEqual(r['observed_disagreements'], expected)

    def test_partial_refresh_cannot_hide_a_second_positive_mechanism(self):
        from .test_service_prefix import extra_call

        for phase, other in (('q3','q5'), ('q5','q3'), ('q1','q2'), ('q2','q4'), ('q4','q1'),
                             ('q3','q1'), ('q3','q2'), ('q3','q4'),
                             ('q5','q1'), ('q5','q2'), ('q5','q4')):
            file_use = phase in ('q3', 'q5')
            additional_use = other in ('q3', 'q5')
            initial, fresh = cuts.cuts(phase, extend=additional_use)
            original = deepcopy(fresh)
            if additional_use:
                different = cuts.cuts(other, extend=True)[1]
                for src in ('sink', 'audit'):
                    v.find(fresh,src)['items'][1] = v.find(different,src)['items'][1]
                channels = ('returned','sink','audit')
            else:
                extra_call(fresh,other)
                if file_use and other=='q4':
                    # Preserve the old zone map. The added peer has a distinct
                    # origin, since an in-zone channel is not a q4 operation.
                    v.find(fresh,'map')['items'].append(
                        dict(endpoint='peer', zone='separate', external=False))
                    for src in ('client','service'):
                        v.find(fresh,src)['items'][1]['src'] = 'peer'
                channels = ('client','service','map')
            partial = deepcopy(next(e for e in fresh if e['source_id']=='queue'))
            partial['evidence_id'] = 'latest-partial'
            partial['body'].update(asof_ns=12,complete=False,items=[])
            subset = [e for e in fresh if e['source_id'] in channels]
            self.assertEqual(len(subset),3)
            for batch in (fresh, fresh+[partial], [partial]+fresh, subset, subset[::-1]):
                with self.subTest(phase=phase, other=other, count=len(batch)):
                    audit = cuts.audit_report(initial,batch,check_service_conflicts=True)
                    self.assertEqual(audit['outcomes'],{'changed_support':1})
                    self.assertEqual(audit['observed_disagreements'],1)
            for missing in channels:
                early = [e for e in subset if e['source_id']!=missing]
                late = [e for e in subset if e['source_id']==missing]
                audit = cuts.audit_report(initial,early,[(late,13)],check_service_conflicts=True)
                self.assertEqual(audit['observed_disagreements'],0)
            for batch in (original+[partial], [partial], []):
                audit = cuts.audit_report(initial,batch,check_service_conflicts=True)
                self.assertEqual(audit['observed_disagreements'],0)
            if file_use:
                historical = cuts.audit_report(initial,fresh+[partial],check_service_conflicts=False)
                self.assertEqual(historical['observed_disagreements'],0)

    def test_invalid_queue_prefix_with_withdrawal_in_each_phase(self):
        for phase in v.PHASES:
            for src, flag in (('dispatch', 'exclusive'), ('process', 'isolated')):
                initial, refresh = cuts.cuts(phase)
                edge = next(e for e in refresh if e['source_id'] == src)
                edge['body']['complete'] = False
                edge['body']['items'][0][flag] = False
                broken = next(e for e in refresh if e['source_id'] == 'queue')
                broken['body']['items'] = [{}]
                for order in ([edge, broken], [broken, edge]):
                    with self.subTest(phase=phase, source=src, first=order[0]['source_id']):
                        result = cuts.audit_report(initial, order, check_service_conflicts=True)
                        self.assertEqual(result['outcomes'], {'invalid_input': 1})
                        self.assertEqual(result['supported_at_tick'], 1)
                        self.assertEqual(result['observed_disagreements'], 0)
                result = cuts.audit_report(initial, [edge], [([broken], 13)], check_service_conflicts=True)
                self.assertEqual(result['outcomes'], {'changed_support': 1})

    def test_partial_second_origin_disproves_exclusivity_in_each_phase(self):
        from .test_task_cohort import paired
        for phase in v.PHASES:
            for src in ('dispatch','process'):
                for mode in ('empty','same','different','withdrawn'):
                    initial,refresh = cuts.cuts(phase)
                    edge = v.find(refresh,src)
                    edge['complete'] = False
                    if mode=='empty':
                        edge['items'].clear()
                    if mode in ('different','withdrawn'):
                        change = (dict(job='other-job',sent_ns=10,exclusive=False) if src=='dispatch'
                                  else dict(process='other-process',started_ns=10,isolated=False))
                        if mode=='withdrawn':
                            change.pop('job' if src=='dispatch' else 'process')
                        else:
                            change['root'] = 'another-invocation'
                        edge['items'][0].update(change)
                    with self.subTest(phase=phase, source=src, variant=mode):
                        result = cuts.audit_report(initial,refresh,[(paired('q0'),9)],
                                                   check_service_conflicts=True)
                        disputed = mode in ('different','withdrawn')
                        reason = 'changed_support' if disputed else 'unverified_snapshot'
                        self.assertEqual(result['outcomes'],{reason:1})
                        self.assertEqual(result['observed_disagreements'],int(disputed))
                        self.assertEqual(result['supported_at_tick'],1)

    def test_page_and_queue_both_arriving_after_the_decision(self):
        for phase in ('q0','q3','q5'):
            initial,fresh = cuts.cuts(phase,extend=True)
            prior = next(e for e in fresh if e['source_id']=='queue')
            prior['body'].update(asof_ns=9,complete=False)
            prior['body']['items'][0]['remaining_units'] = 2
            returned = next(e for e in fresh if e['source_id']=='returned')
            last = deepcopy(returned)
            last.update(evidence_id='partial')
            last['body'].update(asof_ns=12,complete=False,items=[])
            for order in ([prior,returned,last],[last,returned,prior]):
                report = cuts.audit_report(initial,order,check_service_conflicts=True)
                self.assertEqual(report['outcomes'],{'changed_support':1})
            report = cuts.audit_report(initial,[prior,last],[([returned],13)],check_service_conflicts=True)
            self.assertEqual(report['outcomes'],{'unverified_snapshot':1})

    def test_received_page_still_queued_before_partial_refresh(self):
        for phase in ('q0','q3','q5'):
            initial,refresh = cuts.cuts(phase)
            prior = next(e for e in refresh if e['source_id']=='queue')
            extra = deepcopy(prior)
            extra['evidence_id'] = 'latest-partial'
            extra['body'].update(asof_ns=11,complete=False,items=[])
            prior['body']['items'][0]['remaining_units'] = 3
            for full in (False,True):
                for stamp,expected in [(4,'unverified_snapshot'),(5,'changed_support')]:
                    prior['body'].update(asof_ns=stamp,complete=full)
                    for order in ([extra,prior],[prior,extra]):
                        with self.subTest(phase=phase,full=full,stamp=stamp,first=order[0]['evidence_id']):
                            report = cuts.audit_report(initial,order,check_service_conflicts=True)
                            self.assertEqual(report['outcomes'],{expected:1})
                            self.assertEqual(report['observed_disagreements'],int(stamp==5))
            report = cuts.audit_report(initial,[extra],[([prior],13)],check_service_conflicts=True)
            self.assertEqual(report['outcomes'],{'unverified_snapshot':1})

    def test_confirmed_contradiction_survives_partial_or_empty_snapshot(self):
        for phase in v.PHASES:
            initial, refresh = cuts.cuts(phase)
            original = next(e for e in refresh if e['source_id']=='queue')
            file_use = bool(original['body']['items'])
            token = initial[0]['body']['operation_id']
            item = dict(operation_id=token,resource_kind='file',admitted_units=3,remaining_units=2)
            original['body'].update(asof_ns=9, items=[] if file_use else [item])
            expected = 'operation_absent' if file_use else 'changed_support'
            for full in (False,True):
                last = deepcopy(original)
                last.update(evidence_id='last')
                last['body'].update(asof_ns=10,complete=full,items=[])
                for order in ([last,original],[original,last]):
                    with self.subTest(phase=phase,full=full,first=order[0]['evidence_id']):
                        result = cuts.audit_report(initial,order,check_service_conflicts=True)
                        self.assertEqual(result['outcomes'],{expected:1})
                        self.assertEqual(result['observed_disagreements'],1)
                        self.assertEqual(result['supported_at_tick'],1)

    def test_partial_absence_and_evidence_at_receipt_do_not_prove_retirement(self):
        for phase in v.PHASES:
            initial, refresh = cuts.cuts(phase)
            prior = next(e for e in refresh if e['source_id']=='queue')
            prior['body'].update(asof_ns=10,items=[],complete=False)
            late = deepcopy(prior)
            late.update(evidence_id='at-receipt')
            late['body'].update(asof_ns=11,complete=True)
            stats = cuts.audit_report(initial,[prior],[([late],13)],check_service_conflicts=True)
            self.assertEqual(stats['outcomes'],{'unverified_snapshot':1})
            self.assertEqual(stats['observed_disagreements'],0)

    def test_late_receipt_of_early_work_cannot_restore_an_old_claim(self):
        for phase in ('q0','q3','q5'):
            initial, refresh = cuts.cuts(phase)
            earlier = next(e for e in refresh if e['source_id']=='queue')
            earlier['body'].update(asof_ns=0,complete=False)
            for arrival,expected in ((12,'changed_support'),(13,'no_post_tick_snapshot')):
                stats = cuts.audit_report(initial,[],[([earlier],arrival)],check_service_conflicts=True)
                self.assertEqual(stats['outcomes'],{expected:1})
                self.assertEqual(stats['supported_at_tick'],1)

    def report(self, phase, *, changed='store', stamp=9, profile=gate.OPERATION_PROFILE,
               history_only=False):
        trial = g.test_primary_records.PrimaryRecordTests()
        self.addCleanup(trial.doCleanups)
        case = trial.cohort()
        case.sources = v.SOURCES

        def enroll():
            first = ('q1', 'q2', 'q3')
            if phase in first:
                first = (phase, *(p for p in first if p != phase))
            second = ('q5', 'q4') if phase == 'q5' else ('q4', 'q5')
            for task, sid, actions in (('first', 'left', first), ('second', 'right', second),
                                       ('control', 'normal', ('q3', 'q5', 'q5'))):
                index = len(case.rows)
                g._enroll(case, task, sid, actions)
                if case.rows[index]['phases'] != [phase]:
                    continue
                # Both the original and the amended cut fall in the same interval.
                case.receipts[index]['received_ns'] = 11
                for interval, edge in zip(case.intervals[index:index + 2], ('end_ns', 'start_ns')):
                    interval[edge] = 12
                    for kind in ('phase', 'context'):
                        ref = interval[kind + '_evidence_id']
                        case.assertions[kind + '_review'][ref][edge] = 12
                key = ('host', sid, 'epoch', 'resource', 'clock', task)
                context = v.flow.ORDINARY if phase == 'q0' else v.flow.INCIDENT
                stream = v.linked(v.flow.stream(actions[0], 1, context=context, key=key))
                observer = v.TaskPhaseObserver(key, case.sources, measured_work=True)
                for event in stream:
                    body = event['body']
                    observer.receive(event['evidence_id'], event['source_id'], body, body['asof_ns'] + 1)
                before = observer.decide(10)
                self.assertEqual(before['phases'], [phase])
                if history_only:
                    updated = deepcopy(v.find(stream, 'history'))
                    updated.update(asof_ns=stamp, complete=False)
                    field = 'target_ns' if phase == 'q3' else 'access_ns'
                    updated['items'][0][field] = 9
                    g._record(case, observer, 'asset-update', 'history', updated)
                    self.assertNotIn('asset-update', case.rows[index]['evidence_ids'])
                    continue
                updated = dict(v.find(stream, 'map'), asof_ns=stamp)
                updated['items'] = [dict(item, zone='other') if item['endpoint'] == changed else item
                                    for item in updated['items']]
                g._record(case, observer, 'boundary-update', 'map', updated)
                if changed == 'store':
                    self.assertEqual(observer.decide(stamp + 2)['reason'], 'endpoint_changed_in_operation')
                self.assertNotIn('boundary-update', case.rows[index]['evidence_ids'])
            case.attach_digests()

        case.matched_sample = enroll
        trial.cohort = lambda: case
        trial.prepare()
        case.score_cohort(profile=profile)
        trial.owner = trial.read('cohort_attestation.json')
        trial.index['plan_sha256'] = trial.owner['plan_sha256']
        return trial.score()

    def test_asset_only_update_on_sealed_cohort(self):
        for phase in v.PHASES:
            with self.subTest(phase=phase):
                # The first original receipt is at 11. The source update
                # arrives at stamp + 1 and was never visible at tick 10.
                late = self.report(phase, history_only=True, stamp=10)
                self.assertEqual(late['status'], 'observed_cohort_meets_criteria')
                before = self.report(phase, history_only=True, stamp=9)
                self.assertEqual(before['status'], 'not_evaluable')
                self.assertEqual(before['missing'], ['operations:work_changed_before_receipt'])
                self.assertEqual(before['operation_validation']['work_disagreements'], 1)
                tick = before['per_phase'][phase]['combined']
                n = before['per_phase'][phase]['known_phase_ticks']
                self.assertEqual(tick['current_correct_count_bounds'], [n - 1, n - 1])
                self.assertEqual(tick['timely_correct_count_bounds'], [n, n])
                current = before['operation_validation']['per_phase'][phase]
                self.assertEqual(current['current_correct_count_bounds'], [n - 1, n - 1])
                pairs = before['incident_transitions']['all']['combined']
                self.assertEqual(pairs['confirmed'], 3 if phase=='q0' else 2)

    def test_used_endpoint_change_vetoes_every_additional_phase(self):
        for phase in ('q0', 'q1', 'q2', 'q4'):
            with self.subTest(phase=phase):
                old = self.report(phase, profile=gate.INCIDENT_PROFILE)
                self.assertEqual(old['status'], 'observed_cohort_meets_criteria')
                new = self.report(phase)
                self.assertEqual(new['status'], 'not_evaluable')
                self.assertEqual(new['missing'], ['operations:work_changed_before_receipt'])
                for other in v.PHASES:
                    prior = old['per_phase'][other]
                    actual = new['per_phase'][other]
                    if other != phase:
                        self.assertEqual(actual, prior)
                        continue
                    for arm in ('context','combined'):
                        changed = {k for k in prior[arm] if prior[arm][k] != actual[arm][k]}
                        expected = {'current_correct_count_bounds','current_correct_fraction_bounds'}
                        self.assertEqual(changed, expected if phase=='q0' or arm=='combined' else set())
                self.assertEqual(new['receipt_work'], old['receipt_work'])
                audit = new['operation_validation']
                self.assertEqual(audit['work_disagreements'], 1)
                cell = audit['service_receipt'][phase]
                self.assertEqual(cell['supported_at_tick'], cell['issued'])
                self.assertEqual(cell['observed_disagreements'], 1)
                self.assertEqual(cell['outcomes']['changed_support'], 1)

    def test_other_endpoint_and_evidence_at_receipt_cannot_veto_additional_phases(self):
        for phase in ('q0', 'q1', 'q2', 'q4'):
            # 'rim' is a used endpoint only for q1.
            unrelated = 'inside' if phase == 'q1' else 'rim'
            for endpoint, stamp in ((unrelated, 9), ('store', 10)):
                with self.subTest(phase=phase, endpoint=endpoint, asof_ns=stamp):
                    report = self.report(phase, changed=endpoint, stamp=stamp)
                    self.assertEqual(report['status'], 'observed_cohort_meets_criteria')
                    audit = report['operation_validation']
                    self.assertEqual(audit['work_disagreements'], 0)
                    for stats in audit['service_receipt'].values():
                        self.assertEqual(stats['outcomes'], {'no_post_tick_snapshot': stats['issued']})

    def test_full_and_queue_only_refresh_for_all_six_service_phases(self):
        for phase in v.PHASES:
            original, refresh = cuts.cuts(phase)
            queue_only = [event for event in refresh if event['source_id'] == 'queue']
            for changes, expected in ((refresh, 'renewed'), (queue_only, 'unverified_snapshot')):
                with self.subTest(phase=phase, expected=expected):
                    row, facts, observer, view = cuts.stream(original, changes)
                    token = _origin(row, phase, facts)
                    self.assertEqual(token, row['operation_binding']['operation_id'])
                    self.assertEqual(_at_receipt(observer, view, row, phase, token, facts,
                                                 check_service_conflicts=True), expected)
                    if phase in ('q3', 'q5') and changes == queue_only:
                        self.assertEqual(_at_receipt(observer, view, row, phase, token, facts),
                                         'changed_support')

    def test_ordered_service_does_not_require_a_file_in_the_queue(self):
        for action in ('q1', 'q2', 'q4'):
            with self.subTest(service=action):
                initial = v.linked(v.flow.stream(action, 1, context=v.flow.ORDINARY))
                refresh = deepcopy([e for e in initial if e['body']['asof_ns'] == 7])
                for event in refresh:
                    event['body']['asof_ns'] = 11
                    event['evidence_id'] += '-fresh'
                row, facts, observer, view = cuts.stream(initial, refresh)
                self.assertEqual(row['phases'], ['q0'])
                self.assertEqual(facts[row['service_queue_id']].census.items, ())
                token = _origin(row, 'q0', facts)
                self.assertEqual(token, row['operation_binding']['operation_id'])
                self.assertEqual(_at_receipt(observer, view, row, 'q0', token, facts,
                                             check_service_conflicts=True), 'renewed')
