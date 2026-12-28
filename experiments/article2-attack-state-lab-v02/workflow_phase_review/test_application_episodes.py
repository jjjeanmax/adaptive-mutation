"""Synthetic first-receipt/use checks. No external incident measurements."""
from copy import deepcopy
import json
import unittest

from . import test_application_review as fixture, test_task_lineage as lineage
from .application_episodes import episode_report


class FirstResponses(unittest.TestCase):
    def setUp(self):
        self.key = lineage.KEY
        self.slot = self.key, 10
        self.row = dict(lineage.decide(lineage.sample('q0')), issued_ns=10)
        claim = self.row['operation_binding']
        self.op = dict(start=2, end=42, context=claim['context_sha256'],
                       token=claim['operation_id'], ref=claim['evidence_id'])
        self.grids = {self.key: (0, 10, 4, 42)}
        self.timeline = {self.key: [2]}
        self.versions = {(self.key, 1): self.op}
        self.windows = {(self.key, 1): (2, 42)}
        self.labels = [self.label(2, 42)]
        self.rows = {self.slot: self.row}
        self.receipts = {self.slot: dict(received_ns=11)}
        self.use = dict(consumer_ns=12, outcome='used', operation_version=1,
                        operation_id=self.op['token'])
        self.uses = {self.slot: self.use}

    def label(self, begin, end, phase='q0', confirmed=True):
        return dict(binding=list(self.key[:5]), task_id=self.key[5], phase=phase,
                    context='benign' if phase == 'q0' else 'incident', start_ns=begin,
                    end_ns=end, onset_confirmed=confirmed)

    def report(self, *, budget=40, deadline=8, withheld=(), lost=()):
        return episode_report(self.grids, dict(intervals=self.labels), self.timeline,
                              self.versions, self.rows, self.receipts, self.uses,
                              self.windows, deadline, budget, withheld, lost)

    def counts(self, **kwargs):
        cell = self.report(**kwargs)['phase']['all']
        return cell['received']['timely_correct'], cell['used']['timely_correct']

    def test_strict_budget_and_distinct_receipt_use(self):
        self.assertEqual(self.counts(budget=9), (0, 0))
        self.assertEqual(self.counts(budget=10), (1, 0))
        self.assertEqual(self.counts(budget=11), (1, 1))
        self.assertEqual(self.counts(deadline=1), (0, 0))
        self.assertEqual(self.counts(deadline=2), (1, 0))
        self.assertEqual(self.counts(withheld={self.slot}), (0, 0))
        self.assertEqual(self.counts(lost={self.slot}), (1, 0))
        self.use['outcome'] = 'not_used'
        self.assertEqual(self.counts(), (1, 0))
        self.uses.clear()
        self.assertEqual(self.counts(), (1, 0))
        self.receipts.clear()
        self.assertEqual(self.counts(), (0, 0))

    def test_endpoints_exclude_equal_times(self):
        for stop, expected in ((11, (0, 0)), (12, (1, 0))):
            with self.subTest(stop=stop):
                self.labels = [self.label(2, stop)]
                self.assertEqual(self.counts(), expected)
                self.labels = [self.label(2, 42)]
                self.windows[self.key, 1] = (2, stop)
                self.assertEqual(self.counts(), expected)
                self.windows[self.key, 1] = (2, 42)
                self.row['valid_until_ns'] = stop
                self.assertEqual(self.counts(), expected)
                self.row['valid_until_ns'] = 42
                self.op['end'] = stop
                self.assertEqual(self.counts(), expected)
                self.op['end'] = 42
        self.receipts[self.slot]['received_ns'] = 20
        self.use['consumer_ns'] = 21
        self.assertEqual(self.counts(deadline=40), (0, 0))

    def test_repeated_states_empty_and_interrupted_labels(self):
        # Adjacent identical annotation cuts form one phase, unlike a gap
        # or a different intermediate state, even within the same version.
        self.labels = [self.label(2, 7), self.label(7, 13, confirmed=False),
                       self.label(13, 14, 'q1'), self.label(14, 17), self.label(19, 42)]
        self.labels.reverse()
        report = self.report()
        for level in ('phase', 'operation_phase'):
            total = report[level]['all']
            self.assertEqual((total['episodes'], total['without_tick']), (4, 2))
            self.assertEqual(report[level]['per_phase']['q0']['episodes'], 3)
            self.assertEqual(total['received']['timely_delay_sum_ns'], 9)
            self.assertEqual(total['used']['timely_delay_sum_ns'], 10)
            self.assertEqual(total['used']['timely_correct'], 1)

    def test_no_registration_or_activity_retains_denominator(self):
        self.windows.clear()
        self.assertEqual(self.counts(), (0, 0))
        self.assertEqual(self.report()['phase']['all']['missing_window'], 1)
        self.windows[self.key, 1] = (11, 12)
        self.assertEqual(self.counts(), (0, 0))
        self.assertEqual(self.report()['operation_phase']['all']['without_active_tick'], 1)
        self.timeline[self.key] = []
        self.assertEqual(self.counts(), (0, 0))
        for level in ('phase', 'operation_phase'):
            total = self.report()[level]['all']
            self.assertEqual((total['episodes'], total['without_version']), (1, 1))

    def test_wrong_version_or_non_singleton_never_receives_credit(self):
        self.use['operation_version'] = 2
        self.assertEqual(self.counts(), (1, 0))
        self.row['operation_binding']['operation_version'] = 2
        self.assertEqual(self.counts(), (0, 0))
        self.row['operation_binding']['operation_version'] = 1
        self.row['phases'] = ['q0', 'q3']
        self.assertEqual(self.counts(), (0, 0))

    def test_first_successful_use_can_follow_an_earlier_receipt(self):
        slot = self.key, 20
        self.rows[slot] = dict(self.row, tick_ns=20, issued_ns=21)
        self.receipts[slot] = dict(received_ns=22)
        self.uses[slot] = dict(self.use, consumer_ns=23)
        self.use['outcome'] = 'not_used'
        original = deepcopy(self.rows)
        cell = self.report()['phase']['all']
        self.assertEqual(cell['received']['timely_delay_sum_ns'], 9)
        self.assertEqual(cell['used']['timely_delay_sum_ns'], 21)
        self.assertEqual(self.counts(budget=21), (1, 0))
        self.assertEqual(self.rows, original)
        self.rows.pop(self.slot)
        self.assertEqual(self.counts(), (1, 1))
        self.assertEqual(self.report()['phase']['all']['received']['timely_delay_sum_ns'], 20)

    def test_joint_start_does_not_invent_a_phase_onset(self):
        self.labels = [self.label(1, 42, confirmed=False)]
        report = self.report()
        self.assertEqual(report['phase']['all']['unconfirmed_start'], 1)
        self.assertEqual(self.counts(), (0, 0))
        self.assertEqual(report['operation_phase']['all']['used']['timely_correct'], 1)
        self.labels = [self.label(4, 42, confirmed=False)]
        self.assertEqual(self.report()['operation_phase']['all']['used']['timely_correct'], 0)

    def test_change_of_version_does_not_restart_the_phase_budget(self):
        self.rows.clear()
        self.receipts.clear()
        self.uses.clear()
        self.timeline[self.key].append(12)
        self.windows[self.key, 1] = (2, 12)
        self.windows[self.key, 2] = (12, 42)
        self.op['end'] = 12
        observer = lineage.TaskPhaseObserver(self.key, lineage.SOURCES, measured_work=True)
        for i in (1, 2):
            lineage.feed(observer, lineage.sample('q0', i), 10*i - 1)
            result = observer.decide(10*i)
        slot = self.key, 20
        claim = result['operation_binding']
        self.versions[self.key, 2] = dict(start=12, end=42, context=claim['context_sha256'],
                                           token=claim['operation_id'], ref=claim['evidence_id'])
        self.rows[slot] = dict(result, issued_ns=20, type='decision',
                               observer_profile=lineage.task_stream.WORK_VERSION)
        self.receipts[slot] = dict(received_ns=21)
        self.uses[slot] = dict(self.use, consumer_ns=22, operation_version=2,
                               operation_id=claim['operation_id'])
        report = self.report(budget=11)
        whole = report['phase']['all']
        self.assertEqual((whole['episodes'], whole['received']['correct_outside_budget']), (1, 1))
        parts = report['operation_phase']['all']
        self.assertEqual((parts['episodes'], parts['used']['timely_correct']), (2, 1))


class SealedApplication(unittest.TestCase):
    def test_sealed_fixture_keeps_original_verdict_and_hides_task_details(self):
        case = fixture.ApplicationTests()
        self.addCleanup(case.doClassCleanups)
        case.setUpClass()
        case.setUp()
        predictions = case.archive.root / 'predictions.jsonl'
        original = predictions.read_bytes()
        result = case.score()
        self.assertEqual(result['status'], 'observed_application_criteria_met')
        self.assertEqual(result['application']['all']['timely_correct'], 7)
        report = result['application']['first_correct']
        self.assertFalse(report['affects_verdict'])
        self.assertEqual(report['budget_ns'], 9)
        whole = report['phase']['all']
        self.assertEqual((whole['episodes'], whole['unconfirmed_start']), (6, 1))
        self.assertEqual((whole['received']['timely_correct'], whole['used']['timely_correct']), (3, 0))
        self.assertEqual(whole['received']['timely_delay_max_ns'], 8)
        parts = report['operation_phase']['all']
        self.assertEqual((parts['episodes'], parts['received']['timely_correct']), (7, 7))
        self.assertEqual(parts['used']['correct_outside_budget'], 7)
        self.assertIsNone(parts['used']['timely_delay_max_ns'])
        self.assertEqual(predictions.read_bytes(), original)
        for private in ('external-one', 'nonpublic-actor', 'op-first', 'journal-', 'host', 'epoch'):
            self.assertNotIn(private, json.dumps(report))
