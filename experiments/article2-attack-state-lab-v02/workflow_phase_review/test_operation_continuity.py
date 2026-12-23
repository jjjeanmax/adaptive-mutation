"""Synthetic sealed cohorts. An unchanged phase can span a change of operation."""
import unittest

from . import external_gate as gate, test_operation_gate as fixtures
from . import test_primary_records, test_task_lineage as v


def _control(case, arrival):
    key = ('host', 'normal', 'epoch', 'resource', 'clock', 'control')
    identity = dict(binding=list(key[:5]), task_id=key[5])
    case.roster.append(dict(identity, origin_ns=1, period_ns=10, tick_count=3))
    observer = v.TaskPhaseObserver(key, case.sources, measured_work=True)
    # Two distinct operations. The first is sampled twice. No phase change,
    # missed deadline or expired snapshot explains loss of current credit.
    for version, stage, template, ticks, begin, end in (
            (1, 'q3', 1, (11, 21), 2, 24),
            (2, 'q5', 3, (31,), 24, 32)):
        # The stream fixture also uses the template number to set the clock.
        # Leave one interval between templates so registration 2 starts at 22.
        series = v.flow.stream(stage, template, context=v.flow.ORDINARY, key=key)
        for event in series:
            if 'operation_version' in event['body']:
                event['body']['operation_version'] = version
        for event in v.linked(series):
            fixtures._record(case, observer, event['evidence_id'], event['source_id'], event['body'])
        for tick in ticks:
            row = dict(observer.decide(tick), type='decision',
                       observer_profile=v.task_stream.WORK_VERSION, issued_ns=tick)
            case.rows.append(row)
            observed = dict(combined=row['phases'], context=row['context_only_phases'])
            case.receipts.append(dict(identity, tick_ns=tick, received_ns=arrival if tick == 21 else tick,
                                      receiver_clock_domain='clock', observed_phase_sets=observed))
        interval = dict(identity, start_ns=begin, end_ns=end)
        suffix = f'-control-{version}'
        for kind, value in (('context_review', 'benign'), ('phase_review', 'q0')):
            case.assertions[kind][kind + suffix] = dict(interval, kind=kind, value=value)
        case.intervals.append(dict(interval, context='benign', phase='q0',
                                   context_evidence_id='context_review' + suffix,
                                   phase_evidence_id='phase_review' + suffix))


def _second_with_map(case, endpoint, stamp):
    fixtures._enroll(case, 'second', 'right', ('q5', 'q4'))
    # Keep a q5 receipt one unit after the tick, still within its label.
    case.receipts[-2]['received_ns'] = 11
    for interval, edge in zip(case.intervals[-2:], ('end_ns', 'start_ns')):
        interval[edge] = 12
        for kind in ('phase', 'context'):
            ref = interval[kind + '_evidence_id']
            case.assertions[kind + '_review'][ref][edge] = 12

    # A new map alone is sufficient to contradict a previously used endpoint.
    # Do not refresh the queue or provide another service result.
    key = ('host', 'right', 'epoch', 'resource', 'clock', 'second')
    stream = v.linked(v.flow.stream('q5', 1, key=key))
    observer = v.TaskPhaseObserver(key, case.sources, measured_work=True)
    for event in stream:
        body = event['body']
        observer.receive(event['evidence_id'], event['source_id'], body, body['asof_ns'] + 1)
    prior = observer.decide(10)
    renewal = dict(v.find(stream, 'map'), asof_ns=stamp)
    renewal['items'] = [dict(item, zone='other') if item['endpoint'] == endpoint else item
                        for item in renewal['items']]
    fixtures._record(case, observer, 'boundary-update', 'map', renewal)
    return prior, observer.decide(stamp + 2)


class OperationContinuityTests(unittest.TestCase):
    def report(self, arrival, profile=gate.OPERATION_PROFILE, *, endpoint=None, stamp=9):
        trial = test_primary_records.PrimaryRecordTests()
        self.addCleanup(trial.doCleanups)
        case = trial.cohort()
        case.sources = v.SOURCES
        put = case.put

        def write(name, data):
            # Fix the same deadline for all cohorts before hashing the policy.
            if name == 'delivery_policy.json':
                data = dict(data, deadline_ns=3)
            return put(name, data)

        def enroll():
            fixtures._enroll(case, 'first', 'left', ('q1', 'q2', 'q3'))
            if endpoint is None:
                fixtures._enroll(case, 'second', 'right', ('q4', 'q5'))
            else:
                before, after = _second_with_map(case, endpoint, stamp)
                self.assertEqual(before['phases'], ['q5'])
                self.assertNotIn('boundary-update', case.rows[-2]['evidence_ids'])
                if endpoint == 'store':
                    self.assertEqual(after['reason'], 'endpoint_changed_in_operation')
                    self.assertEqual(after['service_status'], 'conflict')
                else:
                    self.assertNotEqual(after['service_status'], 'conflict')
            _control(case, arrival)
            case.attach_digests()

        case.put = write
        case.matched_sample = enroll
        trial.cohort = lambda: case
        trial.prepare()
        case.score_cohort(profile=profile)
        trial.owner = trial.read('cohort_attestation.json')
        trial.index['plan_sha256'] = trial.owner['plan_sha256']
        report = trial.score()
        control = [row for row in case.rows if row['task_id'] == 'control']
        self.assertEqual([(r['tick_ns'], r['operation_binding']['operation_version'],
                           r['operation_binding']['asof_ns']) for r in control],
                         [(11, 1, 2), (21, 1, 2), (31, 2, 22)])
        self.assertEqual([r['phases'] for r in control], [['q0']] * 3)
        self.assertGreater(control[1]['valid_until_ns'], arrival)
        return report

    def assert_counts(self, report, expected):
        for cell in (report['per_phase']['q0'], report['per_group']['control']):
            self.assertEqual(cell['known_phase_ticks'], 3)
            for arm in ('context', 'combined'):
                self.assertEqual(cell[arm]['timely_correct_count_bounds'], [3, 3])
                self.assertEqual(cell[arm]['truth_exclusion_count_bounds'], [0, 0])
                self.assertEqual(cell[arm]['current_correct_count_bounds'], [expected, expected])
        changes = report['task_changes']['per_phase']['q0']
        for arm in ('context', 'combined'):
            self.assertEqual(changes[arm]['current_correct'], expected)
        risk = report['matched_risk']
        for cell in (risk['per_phase']['q0'], risk['matched_q0']['all'],
                     risk['per_incident']['first']['same_scope_q0']['q3'],
                     risk['per_incident']['second']['same_scope_q0']['q5']):
            self.assertEqual(cell['current_correct_count_bounds'], [expected, expected])
        use = risk['matched_q0']['same_secondary_use']['ordinary_by_phase']
        self.assertEqual(use['q3']['current_correct_count_bounds'], [expected - 1] * 2)
        self.assertEqual(use['q5']['current_correct_count_bounds'], [1, 1])
        if 'operation_validation' in report:
            audit = report['operation_validation']
            self.assertEqual(audit['version_expired_by_delivery'], 3 - expected)
            self.assertEqual(audit['known_units'], 7)
            self.assertEqual(audit['guaranteed_pairs'], {'q3': 1, 'q5': 1})
            ordinary = audit['per_phase']['q0']
            self.assertEqual(ordinary['units'], 2)
            self.assertEqual(ordinary['current_correct_count_bounds'], [2, 2])

    def test_receipt_just_before_replacement_still_current(self):
        report = self.report(21)
        self.assertEqual(report['status'], 'observed_cohort_meets_criteria')
        self.assert_counts(report, 3)

    def test_repeated_tick_at_or_after_replacement_not_current(self):
        for arrival in (22, 23):
            with self.subTest(received_ns=arrival):
                report = self.report(arrival)
                self.assert_counts(report, 2)
                self.assertEqual(report['status'], 'not_evaluable')
                self.assertIn('operations:expired_version_at_delivery', report['missing'])
                self.assertIn('q0:current_correct', report['failed_observed_endpoints'])

    def test_legacy_tick_credit_is_reproducible(self):
        for arrival in (22, 23):
            with self.subTest(received_ns=arrival):
                report = self.report(arrival, gate.INCIDENT_PROFILE)
                self.assertEqual(report['status'], 'observed_cohort_meets_criteria')
                self.assertNotIn('operation_validation', report)
                self.assert_counts(report, 3)

    def test_used_boundary_conflict_at_receipt_without_new_queue_sample(self):
        report = self.report(21, endpoint='store')
        # A timely correct forecast can lose support before receipt. A
        # conflict about the map does not prove that the phase was wrong.
        score = report['per_phase']['q5']['combined']
        self.assertEqual(score['timely_correct_count_bounds'], [1, 1])
        self.assertEqual(score['current_correct_count_bounds'], [0, 0])
        self.assertEqual(score['truth_exclusion_count_bounds'], [0, 0])
        self.assertEqual(report['status'], 'not_evaluable')
        self.assertIn('operations:work_changed_before_receipt', report['missing'])
        self.assertEqual(report['receipt_work']['per_phase']['q5']['observed_disagreements'], 1)

    def test_unrelated_or_unavailable_map_does_not_veto(self):
        # Available at tick 10 for rim, at the exact receipt 11 for store.
        # Neither contradicts the actual operation strictly before receipt.
        for endpoint, stamp in (('rim', 9), ('store', 10)):
            with self.subTest(endpoint=endpoint, asof_ns=stamp):
                report = self.report(21, endpoint=endpoint, stamp=stamp)
                self.assertEqual(report['status'], 'observed_cohort_meets_criteria')
                self.assertEqual(report['receipt_work']['per_phase']['q5']['observed_disagreements'], 0)
