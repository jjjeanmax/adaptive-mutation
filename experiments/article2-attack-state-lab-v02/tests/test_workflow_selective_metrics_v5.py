"""Explicit SOFTWARE examples; these numbers are not estimator accuracy."""
import copy
from pathlib import Path
import sys
import unittest

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB/'deployment/corporate-services-v4'))
import workflow_selective_metrics_v5 as m


def rows(truth_values, prediction_values, *, eligible=None):
    codes = ['inventory', 'collection']
    eligible = [True] * len(truth_values) if eligible is None else eligible
    registered, truths, predictions = [], [], []
    for i, (ys, ps) in enumerate(zip(truth_values, prediction_values)):
        tick = {'tick_id': 'SOFTWARE-tick-' + str(i), 'reference_epoch': 10. + i}
        registered.append(dict(tick))
        truths.append(dict(tick, values=dict(zip(codes, ys))))
        predictions.append(dict(tick, values=dict(zip(codes, ps)), source_eligible=eligible[i],
            refusal_reasons={c: 'SOFTWARE_explicit_refusal' if p is None else None for c, p in zip(codes, ps)}))
    return dict(codes=codes, registered_ticks=registered, truths=truths, predictions=predictions)


class WorkflowMetricsTests(unittest.TestCase):
    def test_concurrent_targets_are_separate_and_refusal_is_a_miss(self):
        result = m.score_software_fixture(**rows(
            [[1, 1], [0, 0], [1, 0], [0, 1]],
            [[1, 1], [0, 0], [None, 0], [0, None]]))
        for code in ('inventory', 'collection'):
            c = result['per_code'][code]
            self.assertEqual(c['binary_class_metrics']['1']['recall_with_refusal_as_miss'], .5)
            self.assertEqual(c['binary_class_metrics']['1']['F1_with_refusal_as_miss'], 2/3)
            self.assertEqual(c['accuracy_all_known_GT_refusal_as_error'], .75)
            self.assertEqual(c['decision_coverage_on_known_GT'], .75)
            self.assertEqual(c['selective_risk_on_accepted_known_GT'], 0.)
        self.assertIsNone(result['threat_alarm_FPR'])
        self.assertIsNone(result['malicious_intent_accuracy'])

    def test_negative_refusal_lowers_absent_class_F1_not_positive_FP(self):
        r = m.score_software_fixture(**rows([[0, 1], [1, 0]], [[None, 1], [1, None]]))
        c = r['per_code']['inventory']
        self.assertEqual(c['binary_class_metrics']['0']['F1_with_refusal_as_miss'], 0.)
        self.assertEqual(c['binary_class_metrics']['1']['F1_with_refusal_as_miss'], 1.)
        self.assertEqual(c['binary_macro_F1_with_refusal_as_miss'], .5)
        self.assertEqual(c['confusion_rows_true_0_1_columns_predicted_0_1_refused']['0']['1'], 0)

    def test_unknown_GT_is_not_known_absence_and_source_gap_cannot_remove_miss(self):
        r = m.score_software_fixture(**rows([[None, 0], [1, None]], [[1, 0], [None, 1]], eligible=[False, False]))
        c = r['per_code']['inventory']
        self.assertEqual(c['known_GT_ticks'], 1)
        self.assertEqual(c['uncertain_GT_ticks'], 1)
        self.assertEqual(c['independent_GT_coverage'], .5)
        self.assertEqual(c['accepted_predictions_on_uncertain_GT_not_scored'], 1)
        self.assertEqual(c['source_eligible_known_GT_ticks'], 0)
        self.assertEqual(c['accuracy_all_known_GT_refusal_as_error'], 0.)
        self.assertEqual(c['binary_class_metrics']['1']['recall_with_refusal_as_miss'], 0.)

    def test_no_filtered_duplicate_extra_or_retimed_tick_is_accepted(self):
        original = rows([[0, 1], [1, 0]], [[0, 1], [1, 0]])
        variants = []
        v = copy.deepcopy(original); v['predictions'].pop(); variants.append(v)
        v = copy.deepcopy(original); v['truths'].pop(); variants.append(v)
        v = copy.deepcopy(original); v['predictions'].append(copy.deepcopy(v['predictions'][0])); variants.append(v)
        v = copy.deepcopy(original); v['predictions'][0]['tick_id'] = 'unregistered'; variants.append(v)
        v = copy.deepcopy(original); v['predictions'][0]['reference_epoch'] += 100; variants.append(v)
        for value in variants:
            with self.subTest(value=value), self.assertRaises(m.MetricContractError):
                m.score_software_fixture(**value)

    def test_bool_missing_code_and_silent_refusal_rejected(self):
        original = rows([[0, 1]], [[0, 1]])
        variants = []
        v = copy.deepcopy(original); v['truths'][0]['values']['inventory'] = True; variants.append(v)
        v = copy.deepcopy(original); del v['predictions'][0]['values']['collection']; variants.append(v)
        v = copy.deepcopy(original); v['predictions'][0]['values']['collection'] = None; variants.append(v)
        v = copy.deepcopy(original); v['predictions'][0]['source_eligible'] = 1; variants.append(v)
        for value in variants:
            with self.subTest(value=value), self.assertRaises(m.MetricContractError):
                m.score_software_fixture(**value)

    def test_no_supported_absent_or_present_class_is_not_invented_as_perfect(self):
        r = m.score_software_fixture(**rows([[0, None]], [[0, None]]))
        self.assertIsNone(r['per_code']['inventory']['binary_macro_F1_with_refusal_as_miss'])
        self.assertIsNone(r['macro_over_declared_workflow_codes_binary_macro_F1'])
        self.assertIsNone(r['per_code']['collection']['accuracy_all_known_GT_refusal_as_error'])
        with self.assertRaisesRegex(m.MetricContractError, 'ADMISSION_UNCONFIGURED'):
            m.score_actual()


if __name__ == '__main__':
    unittest.main(verbosity=2)
