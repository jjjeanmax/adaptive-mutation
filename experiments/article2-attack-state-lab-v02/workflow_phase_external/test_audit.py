import json
import unittest

from .audit import summarize_ait


LABELS = b'scenario,attack,start,end\nfox,alpha,1,2\nfox,beta,2,3\nother,gamma,1,3\n'


def alert(event_time, detector_time):
    return json.dumps({'LogData': {'Timestamps': [event_time], 'DetectionTimestamp': [detector_time]}}).encode()


class ExternalSourceAuditTests(unittest.TestCase):
    def test_adjacent_windows_and_distinct_clocks(self):
        source = b'\n'.join([alert(2, 1.5), alert(3, 2.5), alert(1, 3)])
        report = summarize_ait(LABELS, source)
        self.assertEqual(report['overlapping_within_scenario_pairs'], 0)
        self.assertEqual(report['fox']['intervals_with_any_alert_by_log_timestamp'], 2)
        self.assertEqual(report['fox']['alerts_in_any_interval_by_log_timestamp'], 2)
        self.assertEqual(report['fox']['alerts_in_any_interval_by_forensic_detection_timestamp'], 2)
        self.assertEqual(report['fox']['detector_timestamp_equals_log_event'], 0)

    def test_overlapping_windows_in_same_scenario(self):
        with self.assertRaisesRegex(ValueError, 'overlap'):
            summarize_ait(LABELS + b'fox,delta,1,3\n', alert(1, 1))

    def test_invalid_or_multiple_times(self):
        for field in ('Timestamps', 'DetectionTimestamp'):
            for value in (1, [], [True], [1, 2], [float('nan')]):
                with self.subTest(field=field, value=value):
                    record = {'Timestamps': [1], 'DetectionTimestamp': [1], field: value}
                    with self.assertRaisesRegex(ValueError, 'valid log-event time'):
                        summarize_ait(LABELS, json.dumps({'LogData': record}).encode())
