"""Synthetic cohort checks for session-wide operation ownership."""
import unittest

from . import test_external_gate as fixtures
from .task_replay import QUEUE, TaskPhaseObserver


class ClockBindingTests(unittest.TestCase):
    def cohort(self, *, token='control-directory', session='ordinary', epoch='epoch'):
        sample = fixtures.ExternalCohortTests()
        sample.setUp()
        self.addCleanup(sample.doCleanups)
        sample.matched_sample()
        sample.confirm_onsets()
        # The fixture derives group IDs from task IDs. A second resource
        # and clock give a separate task key inside the same control group.
        binding = ['entity', session, epoch, 'parallel-resource', 'other-clock']
        key = dict(binding=binding, task_id='control')
        sample.roster.append(dict(key, origin_ns=0, period_ns=10, tick_count=1))
        observer = TaskPhaseObserver((*binding, 'control'), sample.sources, measured_work=True)
        item = dict(operation_id=token, resource_kind='directory', admitted_units=3, remaining_units=1)
        sample.observe(observer, key, 'parallel-queue', QUEUE, 5, complete=True, items=[item])
        return sample

    def test_second_clock_cannot_hide_parallel_use_of_control_token(self):
        sample = self.cohort()
        result = sample.score_cohort(profile=fixtures.TRANSITION_PROFILE)
        sample.assert_ineligible(result, 'q3:unmatched_ordinary_operations')
        self.assertEqual(result['control_matching']['q3']['eligible_control_ticks'], 0)
        self.assertEqual(result['control_matching']['q5']['matched_ticks'], 1)

    def test_distinct_operations_and_distinct_session_epochs_remain_eligible(self):
        for change in (dict(token='different'), dict(session='another'), dict(epoch='another')):
            with self.subTest(change=change):
                result = self.cohort(**change).score_cohort(profile=fixtures.TRANSITION_PROFILE)
                self.assertEqual(result['status'], 'observed_cohort_meets_criteria')
                self.assertEqual(result['control_matching']['q3']['matched_ticks'], 1)

    def test_legacy_matching_keeps_clock_scoped_tokens(self):
        result = self.cohort().score_cohort(profile=fixtures.MATCHED_PROFILE)
        self.assertEqual(result['status'], 'observed_cohort_meets_criteria')
        self.assertEqual(result['control_matching']['q3']['matched_ticks'], 1)
