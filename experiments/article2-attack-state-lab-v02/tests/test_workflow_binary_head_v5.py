"""Numerical SOFTWARE checks, never measured W training or accuracy."""
import copy
from dataclasses import replace
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

import numpy as np
from scipy.special import expit
from sklearn.linear_model import LogisticRegression

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB/'deployment/corporate-services-v4'))
import workflow_dev_dataset_v5 as datasets
import workflow_binary_head_v5 as m

NAMES = ('event_count', 'dispersion')
CODES = ('inventory', 'read_fixture')
SOURCE = 'SOFTWARE_native_source_contract_v5'
TARGET = 'SOFTWARE_current_workflow_target_contract_v5'
FEATURES = 'SOFTWARE_numeric_head_features_v5'


def config(**changes):
    return replace(m.WorkflowBinaryConfigurationV5(
        profile_id='SOFTWARE-head-profile', configuration_origin='explicit numerical test fixture',
        source_contract_version=SOURCE, target_contract_version=TARGET, feature_schema_id=FEATURES,
        feature_names=NAMES, codes=CODES, C=2., max_iter=2000, tolerance=1e-10,
        min_components=3, min_positive_components=2, min_negative_components=2,
        min_positive_ticks=4, min_negative_ticks=4, training_source_eligibility='eligible_only'), **changes)


def temperature(**changes):
    return replace(m.WorkflowTemperatureConfigurationV5(
        profile_id='SOFTWARE-temperature-profile', configuration_origin='explicit separate CAL fixture',
        minimum_temperature=.2, maximum_temperature=8., optimizer_tolerance=1e-9,
        min_components=3, min_positive_components=2, min_negative_components=2,
        min_positive_ticks=4, min_negative_ticks=4), **changes)


def rows(partition='TRAIN', *, prefix=None, start=10., unknown=True):
    prefix = prefix or partition
    result = []
    for i in range(12 + int(unknown)):
        group = i // 4
        x = [0., .2, 1.8, 2.][i % 4]
        y = int(x > 1.) if i < 12 else None
        result.append({'tick_id': f'SOFTWARE-{prefix}-tick-{i}', 'reference_epoch': start+i,
            'identity': {'source_family': 'native', 'initiating_entity_id': 'SOFTWARE-entity',
                'parent_server_session_id': f'SOFTWARE-{prefix}-parent-{group}',
                'session_epoch_id': f'SOFTWARE-{prefix}-epoch-{group}', 'target_scope_id': 'SOFTWARE-scope',
                'experiment_run_id': f'SOFTWARE-{prefix}-run-{group}',
                'reference_clock_id': 'SOFTWARE-common-clock'},
            'component_id': f'SOFTWARE-{prefix}-component-{group}',
            'dependency_group_id': f'SOFTWARE-{prefix}-dependency-{group}',
            'source_family': 'native', 'split': partition,
            'X': {'event_count': x, 'dispersion': None if i % 4 == 1 else x / 2},
            'availability': {'event_count': True, 'dispersion': i % 4 != 1},
            'Y': {c: y for c in CODES}, 'm_GT': {c: y is not None for c in CODES},
            'source_eligible': True, 'source_gaps': [], 'security_context': {}})
    return result


def fixture(value=None, *, partition='TRAIN', **metadata):
    value = rows(partition) if value is None else value
    intervals = {}
    for row in value:
        group = row['component_id']
        bounds = intervals.setdefault(group, [row['reference_epoch'] - .25, row['reference_epoch'] + 1.])
        bounds[0] = min(bounds[0], row['reference_epoch'] - .25)
        bounds[1] = max(bounds[1], row['reference_epoch'] + 1.)
    return datasets.build_software_numerical_fixture(
        rows=value,
        feature_names=NAMES, codes=CODES, feature_schema_id=metadata.get('feature_schema_id', FEATURES),
        source_contract_version=metadata.get('source_contract_version', SOURCE),
        target_contract_version=metadata.get('target_contract_version', TARGET),
        provenance={'kind': 'SOFTWARE_numerical_head_fixture_not_actual_source_or_GT',
                    'reference_clock_id': value[0]['identity']['reference_clock_id'],
                    'component_reference_intervals': metadata.get('component_reference_intervals', intervals)})


def trained(value=None, **changes):
    return m.fit(fixture(value), config(**changes), allow_software_fixture=True)


class WorkflowBinaryHeadTests(unittest.TestCase):
    def test_unconfigured_and_insufficient_support_never_start_any_head_fit(self):
        data = fixture()
        with patch.object(m.LogisticRegression, 'fit', side_effect=AssertionError('fit must not run')):
            with self.assertRaisesRegex(m.HeadNotReadyError, 'UNCONFIGURED'):
                m.fit(data, m.WorkflowBinaryConfigurationV5(), allow_software_fixture=True)
            value = rows()
            for row in value:
                row['Y']['read_fixture'], row['m_GT']['read_fixture'] = None, False
            with self.assertRaises(m.HeadNotReadyError) as error:
                m.fit(fixture(value), config(), allow_software_fixture=True)
            self.assertEqual(error.exception.report['per_code']['read_fixture']['known_eligible_ticks'], 0)
            with self.assertRaisesRegex(m.HeadNotReadyError, 'INSUFFICIENT_TRAIN_FEATURE'):
                value = rows()
                for row in value:
                    row['X']['dispersion'], row['availability']['dispersion'] = None, False
                m.fit(fixture(value), config(), allow_software_fixture=True)

    def test_coefficients_equal_unweighted_masked_binary_LR_not_six_class_or_balanced(self):
        value = rows()
        # Deliberate class imbalance, preserving both labels in each group.
        for i, row in enumerate(value[:12]):
            for code in CODES:
                row['Y'][code] = int(i % 4 == 3)
        model = trained(value, min_positive_ticks=3)
        artifact = model.record()
        selected = [r for r in value if r['m_GT']['inventory']]
        x = m._matrix(selected, NAMES, artifact['TRAIN_medians'])
        x = (x - artifact['scaler']['mean']) / artifact['scaler']['scale']
        y = [r['Y']['inventory'] for r in selected]
        expected = LogisticRegression(C=2., class_weight=None, solver='lbfgs', max_iter=2000, tol=1e-10).fit(x, y)
        balanced = LogisticRegression(C=2., class_weight='balanced', solver='lbfgs', max_iter=2000, tol=1e-10).fit(x, y)
        np.testing.assert_allclose(artifact['heads']['inventory']['coefficients'], expected.coef_[0], atol=1e-12)
        self.assertAlmostEqual(artifact['heads']['inventory']['intercept'], expected.intercept_[0], places=12)
        self.assertGreater(abs(expected.intercept_[0] - balanced.intercept_[0]), .05)
        self.assertIsNone(artifact['classifier']['class_weight'])
        self.assertIsNone(artifact['classifier']['sample_weight'])
        self.assertFalse(artifact['classifier']['old_six_class_model_used'])
        self.assertEqual(artifact['TRAIN_support']['inventory']['unknown_GT_ticks'], 1)

    def test_preprocessing_is_TRAIN_only_and_independent_of_unknown_target_fill(self):
        value = rows()
        model = trained(value)
        artifact = model.record()
        expected_median = float(np.median([r['X']['dispersion'] for r in value if r['availability']['dispersion']]))
        self.assertEqual(artifact['TRAIN_medians']['dispersion'], expected_median)
        self.assertEqual(artifact['scaler']['fitted_rows'], len(value))
        altered = copy.deepcopy(artifact)
        altered['TRAIN_medians']['dispersion'] = 99999
        self.assertEqual(model.record()['TRAIN_medians']['dispersion'], expected_median)
        with self.assertRaises(AttributeError):
            model._raw = b'caller_mutation'
        cal = rows('CALIBRATION', start=100., unknown=False)
        for row in cal:
            row['X']['event_count'] *= 20
        scaled = m.calibrate(model, fixture(cal), temperature(), allow_software_fixture=True)
        self.assertEqual(scaled.record()['TRAIN_medians'], artifact['TRAIN_medians'])
        self.assertEqual(scaled.record()['scaler'], artifact['scaler'])
        self.assertEqual(scaled.record()['heads'], artifact['heads'])
        self.assertIsNone(model.record()['calibration'])

    def test_explicit_source_filter_keeps_registry_counts_and_never_fills_unknown_GT(self):
        value = rows()
        value[0]['source_eligible'] = False
        value[0]['source_gaps'] = ['SOFTWARE_source_gap']
        model = trained(value)
        counts = model.record()['TRAIN_support']['inventory']
        self.assertEqual(counts['registered_ticks'], 13)
        self.assertEqual(counts['known_eligible_ticks'], 11)
        self.assertEqual(counts['unknown_GT_ticks'], 1)
        self.assertEqual(counts['source_ineligible_ticks'], 1)
        scores = model.predict(fixture(value), allow_software_fixture=True)['rows']
        self.assertEqual(len(scores), 13)
        self.assertIsNone(scores[0]['scores']['inventory']['r_known_uncalibrated'])
        self.assertEqual(scores[0]['scores']['inventory']['refusal_reason'], 'source_ineligible')
        all_rows_model = trained(value, training_source_eligibility='all_registered')
        self.assertEqual(all_rows_model.record()['TRAIN_support']['inventory']['known_eligible_ticks'], 12)
        self.assertNotIn('source_eligible=1', all_rows_model.record()['estimand'])

    def test_partitions_versions_and_wrong_dataset_authority_are_rejected(self):
        for partition in ('CALIBRATION', 'POLICY', 'TEST'):
            with self.subTest(partition=partition), patch.object(m.LogisticRegression, 'fit', side_effect=AssertionError):
                with self.assertRaisesRegex(m.HeadContractError, 'only_TRAIN'):
                    m.fit(fixture(rows(partition)), config(), allow_software_fixture=True)
        for key in ('source_contract_version', 'target_contract_version', 'feature_schema_id'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                m.fit(fixture(**{key: 'SOFTWARE_wrong_version'}), config(), allow_software_fixture=True)
        with self.assertRaisesRegex(m.HeadContractError, 'checked_workflow_dataset'):
            m.fit(fixture().record(), config(), allow_software_fixture=True)
        with self.assertRaisesRegex(m.HeadContractError, 'explicit_fixture'):
            m.fit(fixture(), config())
        with self.assertRaisesRegex(m.HeadContractError, 'fit_or_calibrate_authority'):
            m.WorkflowBinaryHeadV5({'kind': 'fake'})

    def test_closed_feature_schema_rejects_renamed_target_alias_and_unregistered_schema(self):
        with patch.object(m.LogisticRegression, 'fit', side_effect=AssertionError):
            with self.assertRaisesRegex(m.HeadContractError, 'closed_feature_schema'):
                m.fit(fixture(), config(feature_names=('event_count', 'label_alias')),
                      allow_software_fixture=True)
            with self.assertRaisesRegex(m.HeadContractError, 'not_in_closed_reviewed_registry'):
                m.fit(fixture(), config(feature_schema_id='SOFTWARE_unreviewed_user_schema'),
                      allow_software_fixture=True)

    def test_support_counts_dependency_groups_not_fresh_component_names(self):
        value = rows()
        for row in value:
            row['dependency_group_id'] = 'SOFTWARE_shared_actor_material_dependency'
        with patch.object(m.LogisticRegression, 'fit', side_effect=AssertionError):
            with self.assertRaises(m.HeadNotReadyError) as error:
                m.fit(fixture(value), config(), allow_software_fixture=True)
        counts = error.exception.report['per_code']['inventory']
        self.assertEqual(counts['components'], 1)
        self.assertEqual(counts['distinct_component_ids'], 3)

    def test_calibration_rejects_shared_groups_early_time_or_POLICY_TEST_before_optimizer(self):
        model = trained()
        with patch.object(m, 'minimize_scalar', side_effect=AssertionError('optimizer must not run')):
            for partition in ('TRAIN', 'POLICY', 'TEST'):
                with self.subTest(partition=partition), self.assertRaisesRegex(m.HeadContractError, 'only_CALIBRATION'):
                    m.calibrate(model, fixture(rows(partition)), temperature(), allow_software_fixture=True)
            for what in ('component', 'dependency', 'time', 'clock'):
                value = rows('CALIBRATION', start=100., unknown=False)
                if what == 'component':
                    for i, row in enumerate(value):
                        row['component_id'] = f'SOFTWARE-TRAIN-component-{i//4}'
                elif what == 'dependency':
                    for i, row in enumerate(value):
                        row['dependency_group_id'] = f'SOFTWARE-TRAIN-dependency-{i//4}'
                elif what == 'time':
                    for i, row in enumerate(value):
                        row['reference_epoch'] = float(i)
                else:
                    for row in value:
                        row['identity']['reference_clock_id'] = 'SOFTWARE_another_clock'
                with self.subTest(what=what), self.assertRaises(m.HeadContractError):
                    m.calibrate(model, fixture(value), temperature(), allow_software_fixture=True)

    def test_component_horizon_can_block_CAL_even_after_last_TRAIN_tick(self):
        train = rows()
        intervals = {row['component_id']: [0., 150.] for row in train}
        model = m.fit(fixture(train, component_reference_intervals=intervals), config(),
                      allow_software_fixture=True)
        self.assertLess(model.record()['TRAIN_max_epoch'], 100.)
        with patch.object(m, 'minimize_scalar', side_effect=AssertionError):
            with self.assertRaisesRegex(m.HeadContractError, 'complete_TRAIN_components'):
                m.calibrate(model, fixture(rows('CALIBRATION', start=100., unknown=False)),
                            temperature(), allow_software_fixture=True)

    def test_final_score_temperature_is_separate_unweighted_CAL_NLL_not_population_calibration(self):
        model = trained()
        value = rows('CALIBRATION', start=100., unknown=False)
        # The wrong-but-known CAL labels deliberately challenge overconfidence.
        for row in value:
            for code in CODES:
                row['Y'][code] = 1 - row['Y'][code]
        calibrated = m.calibrate(model, fixture(value), temperature(), allow_software_fixture=True)
        artifact = calibrated.record()
        cal = artifact['calibration']
        for code in CODES:
            self.assertLessEqual(cal['objectives'][code]['after_NLL'], cal['objectives'][code]['before_NLL'])
            self.assertTrue(.2 <= cal['temperatures'][code] <= 8.)
        self.assertFalse(cal['population_calibration_or_MNAR_correction_established'])
        self.assertFalse(cal['joint_set_probability_calibrated'])
        self.assertFalse(cal['POLICY_or_TEST_used'])
        scores = calibrated.predict(fixture(value), allow_software_fixture=True)['rows']
        x = m._matrix(value, NAMES, artifact['TRAIN_medians'])
        x = (x - artifact['scaler']['mean']) / artifact['scaler']['scale']
        logit = x[0] @ artifact['heads']['inventory']['coefficients'] + artifact['heads']['inventory']['intercept']
        self.assertAlmostEqual(scores[0]['scores']['inventory']['r_known_temperature_scaled'], expit(logit/cal['temperatures']['inventory']))
        with self.assertRaisesRegex(m.HeadContractError, 'one_separate'):
            m.calibrate(calibrated, fixture(value), temperature(), allow_software_fixture=True)

    def test_unknown_CAL_support_and_unconfigured_temperature_never_optimize(self):
        model = trained()
        with patch.object(m, 'minimize_scalar', side_effect=AssertionError):
            with self.assertRaisesRegex(m.HeadNotReadyError, 'UNCONFIGURED'):
                m.calibrate(model, fixture(rows('CALIBRATION', start=100.)),
                            m.WorkflowTemperatureConfigurationV5(), allow_software_fixture=True)
            value = rows('CALIBRATION', start=100.)
            for row in value:
                row['m_GT']['inventory'], row['Y']['inventory'] = False, None
            with self.assertRaisesRegex(m.HeadNotReadyError, 'INSUFFICIENT_SUPPORT'):
                m.calibrate(model, fixture(value), temperature(), allow_software_fixture=True)

    def test_TEST_target_changes_do_not_change_scores_and_concurrent_codes_do_not_softmax(self):
        model = trained()
        value = rows('TEST', start=200., unknown=False)
        first = model.predict(fixture(value), allow_software_fixture=True)
        for row in value:
            for code in CODES:
                row['Y'][code] = 1 - row['Y'][code]
            row['security_context'] = {'role': 'SOFTWARE_adversarial_role_not_a_feature'}
        second = model.predict(fixture(value), allow_software_fixture=True)
        self.assertEqual(first['rows'], second['rows'])
        self.assertGreater(sum(s['r_known_uncalibrated'] for s in first['rows'][3]['scores'].values()), 1.)
        self.assertFalse(first['TEST_labels_used'])
        self.assertFalse(first['joint_set_probability_calibrated'])
        for row in first['rows']:
            for score in row['scores'].values():
                self.assertIsNone(score['decision'])
                self.assertIsNone(score['all_stream_probability_p_star'])
                self.assertIsNone(score['r_known_temperature_scaled'])


if __name__ == '__main__':
    unittest.main()
