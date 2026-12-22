"""Synthetic /10 sealed cohorts. Receipt evidence must cover non-file phases too."""
from copy import deepcopy
import unittest

from . import external_gate as gate, test_operation_gate as g, test_lineage_receipt as cuts
from . import test_task_lineage as v
from .receipt_work import _at_receipt, _origin


class AllPhaseReceiptTests(unittest.TestCase):
    def report(self, phase, *, changed='store', stamp=9, profile=gate.OPERATION_PROFILE):
        trial = g.test_primary_records.PrimaryRecordTests()
        self.addCleanup(trial.doCleanups)
        case = trial.cohort()
        case.sources = v.SOURCES

        def enroll():
            first = ('q2', 'q1', 'q3') if phase == 'q2' else ('q1', 'q2', 'q3')
            for task, sid, actions in (('first', 'left', first), ('second', 'right', ('q4', 'q5')),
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

    def test_used_endpoint_change_vetoes_every_additional_phase(self):
        for phase in ('q0', 'q1', 'q2', 'q4'):
            with self.subTest(phase=phase):
                old = self.report(phase, profile=gate.INCIDENT_PROFILE)
                self.assertEqual(old['status'], 'observed_cohort_meets_criteria')
                new = self.report(phase)
                self.assertEqual(new['status'], 'not_evaluable')
                self.assertEqual(new['missing'], ['operations:work_changed_before_receipt'])
                self.assertEqual(new['per_phase'], old['per_phase'])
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
