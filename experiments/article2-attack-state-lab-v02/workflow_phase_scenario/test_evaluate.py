import json
import unittest

from .evaluate import predict, protocol, read_reference, score


PARAMS = protocol()


def stream(times):
    return b'\n'.join(json.dumps({'LogData': {'Timestamps': [t]}}).encode() for t in times)


class ScenarioTests(unittest.TestCase):
    def test_strictly_prior_and_empty_windows(self):
        events = stream([0, 0, 1, 60, 60, 60, 180])
        points, span, count = predict(events, PARAMS)
        self.assertEqual(points, {60: True, 120: False, 180: False})
        self.assertEqual((span, count), ((0, 180), 7))

    def test_partial_first_window_and_order(self):
        first, _, _ = predict(stream([181, 90, 60.5, 1.2]), PARAMS)
        second, _, _ = predict(stream([60.5, 1.2, 181, 90]), PARAMS)
        self.assertEqual(first, {120: False, 180: False})
        self.assertEqual(first, second)

    def test_nonfinite_ambiguous_and_empty(self):
        for raw in (b'', stream([None]), stream([True]), stream([float('nan')]),
                    b'{"LogData":{"Timestamps":[43,44]}}', b'{"LogData":{"Timestamps":43}}'):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    predict(raw, PARAMS)

    def test_overlap_intervals_without_opportunity_and_comparators(self):
        intervals = [('network_scans', 60, 120), ('service_scans', 55, 75),
                     ('service_scans', 15, 20), ('network_scans', 300, 400)]
        res = score({60: True, 120: True, 180: False}, (0, 200), intervals, PARAMS['positive_step_labels'])
        self.assertEqual(res['methods']['burst']['balanced_accuracy'], 0.75)
        self.assertEqual(res['methods']['always_negative']['balanced_accuracy'], 0.5)
        self.assertEqual(res['methods']['always_positive']['balanced_accuracy'], 0.5)
        self.assertEqual(res['intervals_by_step']['network_scans']['outside_first_last_alert'], 1)
        self.assertEqual(res['intervals_by_step']['service_scans']['with_grid'], 1)
        self.assertEqual(res['intervals_by_step']['service_scans']['first_burst_grid_offset_s'], [5])
        self.assertEqual(res['scored_ticks'], 3)

    def test_absent_positive_support(self):
        res = score({60: True}, (0, 61), [], PARAMS['positive_step_labels'])
        self.assertIsNone(res['methods']['burst']['balanced_accuracy'])
        self.assertIsNone(res['methods']['always_negative']['ppv'])

    def test_reference_fields_are_scoped_by_scenario_and_target(self):
        rows = (b'scenario,attack,start,end\nfox,network_scans,3.0,6.0\n'
                b'shaw,network_scans,3.0,6.0\nshaw,other,7.0,8.0\n')
        refs = read_reference(rows, PARAMS)
        self.assertNotIn('fox', refs)
        self.assertEqual(refs['shaw'], [('network_scans', 3, 6)])
