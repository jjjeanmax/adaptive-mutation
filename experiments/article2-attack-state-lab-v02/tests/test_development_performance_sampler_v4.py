"""Pure counter/schedule regressions; no guest access or real 60-second wait."""
import importlib.util
from pathlib import Path
import unittest
from unittest import mock

FILE = Path(__file__).resolve().parents[1] / 'deployment/eve-ng-operator/development_performance_sampler_v4.py'
SPEC = importlib.util.spec_from_file_location('dev_performance_sampler', FILE)
S = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(S)
BOOT = '551a3cb5-5671-4934-bb87-dd7b156c26cc'
REQUEST = {'asset': 'DMZ', 'expected_boot_id': BOOT, 'attachment_id': '6261fea1-3f9d-451d-8a08-a48bb731e5b8', 'source_rotation_receipt_sha256_raw': 'a' * 64}


class Counters(unittest.TestCase):
    def test_aggregate_cpu_and_missing_counters(self):
        result = S.proc_stat('cpu 1 2 3 4 5 6 7 8 9 10\ncpu0 9 9 9 9\nctxt 22\n')
        self.assertEqual(result['cpu_ticks_in_kernel_field_order'], list(range(1, 11)))
        self.assertEqual(result['ctxt'], 22)
        self.assertIsNone(result['procs_blocked'])

    def test_unsigned_counter_bounds(self):
        for value in ('-1', 'nan', '1.5', str(2**64), True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                S.unsigned(value)

    def test_vmstat_missing_is_unknown(self):
        result = S.proc_vmstat('pgmajfault 3\npswpin 0\nunrelated 99\n')
        self.assertEqual(result['pgmajfault'], 3)
        self.assertEqual(result['pswpin'], 0)
        self.assertIsNone(result['pswpout'])

    def test_PSI_totals_and_unsupported_full(self):
        result = S.proc_pressure('some avg10=0.20 avg60=0.10 avg300=0.00 total=1200\n')
        self.assertEqual(result['some']['total_microseconds'], 1200)
        self.assertIsNone(result['full'])
        with self.assertRaises(ValueError):
            S.proc_pressure('some avg10=nan avg60=0 avg300=0 total=0\n')

    def test_diskstats_only_bound_devices(self):
        row = '253 1 vda1 ' + ' '.join(str(x) for x in range(11)) + '\n'
        result = S.proc_diskstats(row + '2 0 fd0 ' + '0 ' * 11 + '\n', {'253:1': {}, '253:0': {}})
        self.assertEqual(set(result), {'253:1', '253:0'})
        self.assertEqual(result['253:1']['name'], 'vda1')
        self.assertIsNone(result['253:0'])

    def test_closed_public_request(self):
        S.validate_request(dict(REQUEST))
        for extra in ({'password': 'refused'}, {'duration_seconds': 3}, {'expected_root_device': True}):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                S.validate_request(dict(REQUEST, **extra))

    def test_schedule_marks_missed_slots_without_sampling_burst(self):
        now = [0]
        calls = []
        def sample():
            calls.append(now[0])
            if len(calls) == 1:
                now[0] += 2_400_000_000
            return {'counter': len(calls)}
        rows = []
        S.scheduled_samples(sample, rows, mono=lambda: now[0], wall=lambda: now[0], sleep=lambda sec: now.__setitem__(0, now[0] + round(sec * 1e9)), duration_seconds=3)
        self.assertEqual([row['missing'] for row in rows], [False, True, False, False])
        self.assertEqual(calls, [0, 2_400_000_000, 3_000_000_000])
        self.assertNotIn('counters', rows[1])

    def test_unit_change_is_diagnostic_without_fabricated_clock_proof(self):
        binding = {'root_device': '253:1', 'devices': {}, 'status': 'fixture'}
        with mock.patch.object(S.os, 'geteuid', return_value=0, create=True), mock.patch.object(S, 'bounded_text', return_value=BOOT), mock.patch.object(S, 'device_binding', return_value=binding), mock.patch.object(S, 'unit_identities', side_effect=[{'PID': 1}, {'PID': 2}]), mock.patch.object(S, 'scheduled_samples', return_value=10):
            result = {}
            S.collect(dict(REQUEST), result)
        self.assertEqual(result['status'], 'complete_diagnostic_observer_NOT_source_qualification')
        self.assertTrue(result['unit_identities_changed'])
        self.assertFalse(result['independent_clock_proof'])
        self.assertFalse(result['detector_features_or_state_truth'])

    def test_boot_change_cannot_be_hidden_by_unit_diagnostics(self):
        binding = {'root_device': '253:1', 'devices': {}, 'status': 'fixture'}
        with mock.patch.object(S.os, 'geteuid', return_value=0, create=True), mock.patch.object(S, 'bounded_text', side_effect=[BOOT, 'different-boot']), mock.patch.object(S, 'device_binding', return_value=binding), mock.patch.object(S, 'unit_identities', return_value={}), mock.patch.object(S, 'scheduled_samples', return_value=0):
            with self.assertRaisesRegex(ValueError, 'boot_or_root_device_changed'):
                S.collect(dict(REQUEST), {})


if __name__ == '__main__':
    unittest.main()
