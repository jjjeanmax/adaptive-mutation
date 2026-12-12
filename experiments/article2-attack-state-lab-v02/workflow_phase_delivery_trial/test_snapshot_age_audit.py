import unittest

from .snapshot_age_audit import audit, threshold_curve


class SnapshotAgeAuditTest(unittest.TestCase):
    def test_equal_ages_enter_the_curve_together_including_zero(self):
        curve = threshold_curve([(0, True), (5, True), (5, False)])
        self.assertEqual(curve, [
            {'threshold_from_ns': 0, 'active_kept': 1, 'ended_kept': 0},
            {'threshold_from_ns': 5, 'active_kept': 2, 'ended_kept': 1},
        ])

    def test_archive_curve_uses_actual_use_and_both_independent_endpoints(self):
        result = audit()
        all_sessions = result['service_reference']
        self.assertEqual(all_sessions['active'], 8)
        self.assertEqual(all_sessions['ended'], 16)
        self.assertEqual(all_sessions['max_active_kept_with_zero_ended_kept'], 0)
        self.assertEqual(all_sessions['threshold_curve'], result['caller_reference_curve'])
        self.assertEqual(result['same_truth_at_use'], 24)
        self.assertEqual(result['planned_snapshot_to_use_ns'], 14_000_000)
        by_pacing = result['service_by_registered_pacing_ms']
        self.assertEqual([(g['active'], g['ended']) for g in by_pacing.values()],
                         [(0, 8), (0, 8), (8, 0)])
        for row in result['paired_sessions']:
            self.assertEqual(row['snapshot_age_at_use_ns'], row['use_qpc_ns'] - row['snapshot_qpc_ns'])
            self.assertEqual(row['tick_to_use_ns'], row['use_qpc_ns'] - row['prediction_tick_qpc_ns'])
