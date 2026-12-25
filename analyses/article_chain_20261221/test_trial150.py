import unittest

import prefix150
from trial150 import forecast, SECOND, summary


class TrialAudit(unittest.TestCase):
    def setUp(self):
        self.rows = [
            dict(block='x', event='accept', read_perf_ns=SECOND),
            dict(block='x', event='count', seq=2, count_id='f', request_perf_ns=2*SECOND,
                 window_ns=SECOND, accepts=1),
            dict(block='x', event='count_answer', count_id='f', count_seq=2, reply_written=True,
                 replied_perf_ns=3*SECOND),
            dict(block='x', event='accept', read_perf_ns=3*SECOND),
            dict(block='x', event='accept', read_perf_ns=4*SECOND),
        ]
        self.fc = dict(count_id='f', count_seq=2, forecast_id='a', capacity_accepts=100,
                       horizon_ms=1000, side='low', threshold_permille=500, value_permille=10,
                       point_accepts=1, accepts=1, interval_low_accepts=0, interval_high_accepts=3)
        self.received = dict(forecast_id='a', seq=4, reply_status='ok', value_permille=10)
        self.decision = dict(block='x', seq=5, inputs=['a'])

    def measure(self):
        return forecast(self.rows, self.fc, self.received, self.decision, 'low')

    def test_half_open(self):
        self.assertEqual(self.measure()['actual'], 1)

    def test_missing_end(self):
        self.rows.pop()
        with self.assertRaises(ValueError):
            self.measure()

    def test_forecast_after_decision(self):
        self.received['seq'] = 6
        with self.assertRaises(ValueError):
            self.measure()

    def test_link(self):
        self.fc['count_id'] = 'another'
        with self.assertRaises(ValueError):
            self.measure()

    def test_interval(self):
        self.fc['interval_high_accepts'] = 4
        with self.assertRaises(ValueError):
            self.measure()

    def test_no_role_or_task_in_events(self):
        line = dict(bytes=8, occurred_ns=0, received_ns=2, task='B', seq=4, phase='active')
        p = prefix150.packet(800000000, [[line], []])
        self.assertEqual(p['tasks'][0]['events'], [dict(bytes=8, occurred_ns=0, received_ns=2)])
        self.assertNotIn('B', str(p))

    def test_empty_results(self):
        with self.assertRaises(ValueError):
            summary([])
