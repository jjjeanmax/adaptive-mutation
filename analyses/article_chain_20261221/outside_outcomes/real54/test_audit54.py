import json
from unittest import TestCase

from audit54 import HERE, audit


class Timings(TestCase):
    def setUp(self):
        self.data = json.loads((HERE/'anchors.json').read_bytes())

    def test_overlapping_operations_do_not_make_a_transition(self):
        result = audit(self.data)
        branch = result['provider_minutes']
        self.assertEqual(branch['overlap'], branch['first_processing_window'])
        self.assertEqual((branch['read_window'], branch['overlap']), (74, 32))
        self.assertEqual((branch['correction_to_start'], branch['end_discrepancy']), (45, 1))
        self.assertEqual(branch['evidence_window_after_read_end'], [124, 237])
        self.assertEqual((result['autonomous_task_ids'], result['matched_labels']), (0, 0))
        self.assertIsNone(result['score'])

    def test_independent_monitor_not_investigation(self):
        result = audit(self.data)
        customer = result['customer_ms']
        self.assertEqual(customer['automatic_monitor'], 11740736)
        self.assertEqual(customer['incident_card'] - customer['automatic_monitor'], 44529670)
        self.assertIsNone(result['customer_compromise_confirmed'])
        self.assertIsNone(result['customer_role_in_attack'])

    def test_missing_source(self):
        del self.data['customer']
        with self.assertRaises(ValueError):
            audit(self.data)

    def test_clock_not_utc(self):
        self.data['customer']['stamps']['up'] = ['2026-10-22T08:07:58.175+02:00']
        with self.assertRaises(ValueError):
            audit(self.data)

    def test_reversed_customer_monitoring(self):
        times = self.data['customer']['stamps']
        times['up'], times['down'] = times['down'], times['up']
        with self.assertRaises(ValueError):
            audit(self.data)

    def test_unrelated_alert(self):
        self.data['preliminary']['stamps']['first_alert'] = ['2026-10-21T13:58:00.000Z']
        with self.assertRaises(ValueError):
            audit(self.data)
