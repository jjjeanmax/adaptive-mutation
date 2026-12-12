"""Per-code current-workflow heads, with a deliberately limited estimand.

The unweighted masked loss fits r_known, conditional on known independent GT
and the explicitly configured source-eligibility rule. It does not identify
P(W=1|F) under selective/MNAR GT. Temperature scaling uses a later, disjoint
CALIBRATION set; it neither repairs that selection nor calibrates a joint set.
No old six-state estimator, policy threshold, actual-data CLI or TEST fit is
provided. SOFTWARE coefficients remain SOFTWARE artifacts.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import math
from pathlib import Path

import numpy as np
from scipy.optimize import minimize_scalar
from scipy.special import expit
from sklearn import __version__ as sklearn_version
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

import workflow_dev_dataset_v5 as datasets

KIND = 'per_code_masked_binary_workflow_head_v5'
MODULE_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
_TOKEN = object()
_FORBIDDEN = frozenset(('Y', 'm_GT', 'role', 'intent', 'attack_label', 'planned_label',
    'case_id', 'scenario_id', 'load_arm', 'controller_tick', 'scheduled_phase',
    'security_context', 'q0', 'q1', 'q2', 'q3', 'q4', 'q5'))
# This is a closed reviewed registry, not a user-registerable name blacklist.
# New actual extractors need their own admission, schema entry and code review.
_FEATURE_SCHEMAS = {
    datasets.FD_SCHEMA_ID: datasets.FD_SCHEMA,
    'W5-native-finite-positive-prefix-count-and-age-v1': {
        'feature_names': ('observed_fact_count', 'observed_inventory_count',
            'observed_collection_count', 'latest_fact_age_upper_s',
            'latest_inventory_age_upper_s', 'latest_collection_age_upper_s'),
        'source_contract_version': 'native-V3-positive-prefix/SOFTWARE-W5-DEV-v1',
        'target_contract_version': 'current-workflow-lifecycle-v5/SOFTWARE-interval-v2',
        'source_families': ('native_v3',),
        'dataset_origins': ('SOFTWARE_original_native_V3_factories_retrospective_prefix_simulation',),
        'software_only': True,
        'semantics': 'finite admitted native positive-prefix fact counts and occurrence ages; no GT, role or security context'},
    'SOFTWARE_numeric_head_features_v5': {
        'feature_names': ('event_count', 'dispersion'),
        'source_contract_version': 'SOFTWARE_native_source_contract_v5',
        'target_contract_version': 'SOFTWARE_current_workflow_target_contract_v5',
        'source_families': ('native',),
        'dataset_origins': ('SOFTWARE_numerical_rows_NOT_source_admission',),
        'software_only': True,
        'semantics': 'explicit numerical equation fixture; never actual source or actual training admission'}
}


class HeadContractError(ValueError):
    pass


class HeadNotReadyError(HeadContractError):
    """No numerical fit has occurred when configuration/support fails."""
    def __init__(self, reason, report=None):
        super().__init__(reason)
        self.report = json.loads(_canonical(report or {'status': reason}))


def need(value, reason):
    if not value:
        raise HeadContractError(reason)


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def _sha(value):
    return hashlib.sha256(_canonical(value)).hexdigest()


def _finite(value):
    return type(value) in (int, float) and math.isfinite(value)


def _positive_int(value):
    return type(value) is int and value > 0


@dataclass(frozen=True)
class WorkflowBinaryConfigurationV5:
    """None is UNCONFIGURED; component minima count connected dependency groups."""
    profile_id: str | None = None
    configuration_origin: str | None = None
    source_contract_version: str | None = None
    target_contract_version: str | None = None
    feature_schema_id: str | None = None
    feature_names: tuple[str, ...] | None = None
    codes: tuple[str, ...] | None = None
    C: float | None = None
    max_iter: int | None = None
    tolerance: float | None = None
    min_components: int | None = None
    min_positive_components: int | None = None
    min_negative_components: int | None = None
    min_positive_ticks: int | None = None
    min_negative_ticks: int | None = None
    training_source_eligibility: str | None = None


@dataclass(frozen=True)
class WorkflowTemperatureConfigurationV5:
    profile_id: str | None = None
    configuration_origin: str | None = None
    minimum_temperature: float | None = None
    maximum_temperature: float | None = None
    optimizer_tolerance: float | None = None
    min_components: int | None = None
    min_positive_components: int | None = None
    min_negative_components: int | None = None
    min_positive_ticks: int | None = None
    min_negative_ticks: int | None = None


def _configuration(config, temperature=False):
    cls = WorkflowTemperatureConfigurationV5 if temperature else WorkflowBinaryConfigurationV5
    need(type(config) is cls, 'exact_explicit_configuration_type_required')
    value = asdict(config)
    if any(v is None for v in value.values()):
        raise HeadNotReadyError('UNCONFIGURED_no_fit', {'status': 'UNCONFIGURED',
            'missing_fields': sorted(k for k, v in value.items() if v is None)})
    need(all(type(value[n]) is str and value[n] for n in ('profile_id', 'configuration_origin')),
         'configuration_id_and_origin_required')
    for n in ('min_components', 'min_positive_components', 'min_negative_components',
              'min_positive_ticks', 'min_negative_ticks'):
        need(_positive_int(value[n]), 'explicit_positive_support_limits_required')
    if temperature:
        lo, hi = value['minimum_temperature'], value['maximum_temperature']
        need(_finite(lo) and _finite(hi) and 0 < lo < hi,
             'finite_positive_prospective_temperature_bounds_required')
        need(_finite(value['optimizer_tolerance']) and value['optimizer_tolerance'] > 0,
             'explicit_temperature_optimizer_tolerance_required')
    else:
        need(_finite(value['C']) and value['C'] > 0 and
             _positive_int(value['max_iter']) and _finite(value['tolerance']) and value['tolerance'] > 0,
             'explicit_positive_LR_numerical_configuration_required')
        need(value['training_source_eligibility'] in ('eligible_only', 'all_registered'),
             'explicit_source_eligibility_rule_required')
        for n in ('source_contract_version', 'target_contract_version', 'feature_schema_id'):
            need(type(value[n]) is str and value[n], 'fixed_source_target_feature_versions_required')
        for n in ('feature_names', 'codes'):
            need(type(getattr(config, n)) is tuple and bool(value[n]) and
                 all(type(v) is str and v for v in value[n]) and len(set(value[n])) == len(value[n]),
                 'explicit_ordered_unique_feature_names_and_codes_required')
        need(not set(value['feature_names']) & _FORBIDDEN, 'target_or_context_feature_forbidden')
        need(value['feature_schema_id'] in _FEATURE_SCHEMAS, 'feature_schema_not_in_closed_reviewed_registry')
        schema = _FEATURE_SCHEMAS[value['feature_schema_id']]
        need(tuple(value['feature_names']) == schema['feature_names'] and
             all(value[n] == schema[n] for n in ('source_contract_version', 'target_contract_version')),
             'closed_feature_schema_names_and_source_target_binding_required')
    return value


def _dataset(dataset, config, partition=None, allow_software_fixture=False, *, validate_targets=True):
    need(type(dataset) is datasets.WorkflowDevDatasetV5, 'checked_workflow_dataset_required')
    need(hashlib.sha256(Path(datasets.__file__).read_bytes()).hexdigest() == datasets.MODULE_SHA,
         'loaded_workflow_dataset_code_and_disk_pin_must_match')
    record = dataset.record()
    schema = _FEATURE_SCHEMAS[config['feature_schema_id']]
    need(type(dataset.software_fixture) is bool and
         (not dataset.software_fixture or allow_software_fixture is True),
         'software_dataset_requires_explicit_fixture_permission')
    need((not schema['software_only'] or dataset.software_fixture) and
         record.get('origin') in schema['dataset_origins'],
         'dataset_origin_not_admitted_by_closed_feature_schema')
    for name in ('source_contract_version', 'target_contract_version', 'feature_schema_id'):
        need(record[name] == config[name], 'model_dataset_' + name + '_mismatch')
    need(tuple(record['feature_names']) == tuple(config['feature_names']) and
         tuple(record['codes']) == tuple(config['codes']), 'exact_feature_and_code_order_required')
    need(type(record['rows']) is list and bool(record['rows']), 'original_registered_rows_required')
    ticks, component_groups, clocks = set(), {}, set()
    for row in record['rows']:
        need(type(row['tick_id']) is str and row['tick_id'] and row['tick_id'] not in ticks,
             'unique_original_tick_required')
        ticks.add(row['tick_id'])
        need(_finite(row['reference_epoch']) and row['reference_epoch'] >= 0,
             'finite_original_tick_time_required')
        need(row['split'] in ('TRAIN', 'CALIBRATION', 'POLICY', 'TEST'), 'reserved_partition_required')
        if partition is not None:
            need(row['split'] == partition, 'only_' + partition + '_rows_allowed_no_TEST_or_POLICY_fit')
        for name in ('component_id', 'dependency_group_id'):
            need(type(row[name]) is str and bool(row[name]), 'explicit_component_and_dependency_group_required')
        need(type(row['source_family']) is str and bool(row['source_family']),
             'explicit_source_family_required')
        need(row['source_family'] in schema['source_families'], 'feature_schema_source_family_mismatch')
        old = component_groups.setdefault(row['component_id'], row['dependency_group_id'])
        need(old == row['dependency_group_id'], 'component_dependency_group_must_be_stable')
        clock = row['identity'].get('reference_clock_id')
        need(type(clock) is str and bool(clock), 'explicit_common_reference_clock_required')
        clocks.add(clock)
        need(type(row['source_eligible']) is bool, 'explicit_source_eligibility_required')
        need(set(row['X']) == set(config['feature_names']) == set(row['availability']),
             'exact_declared_X_and_availability_only')
        for name in config['feature_names']:
            x, available = row['X'][name], row['availability'][name]
            need(type(available) is bool and ((available and _finite(x)) or
                 (not available and x is None)), 'finite_feature_or_explicit_missing_required')
        if validate_targets:
            need(set(row['Y']) == set(config['codes']) == set(row['m_GT']), 'all_codes_and_masks_required')
            for code in config['codes']:
                known, y = row['m_GT'][code], row['Y'][code]
                need(type(known) is bool and ((known and type(y) is int and y in (0, 1)) or
                     (not known and y is None)), 'unknown_GT_cannot_be_filled_or_reweighted')
    need(len(clocks) == 1, 'one_qualified_reference_domain_required_for_chronology')
    return record, next(iter(clocks))


def _component_intervals(data):
    """Complete component spans are external metadata, not inferred from ticks."""
    values = data['provenance'].get('component_reference_intervals')
    components = {r['component_id'] for r in data['rows']}
    need(type(values) is dict and set(values) == components,
         'explicit_complete_component_reference_intervals_required')
    for bounds in values.values():
        need(type(bounds) in (tuple, list) and len(bounds) == 2 and
             all(_finite(v) and v >= 0 for v in bounds) and bounds[0] <= bounds[1],
             'finite_ordered_complete_component_intervals_required')
    need(all(values[r['component_id']][0] <= r['reference_epoch'] <= values[r['component_id']][1]
             for r in data['rows']), 'registered_tick_outside_declared_component_interval')
    return values


def _eligible(row, config):
    return config['training_source_eligibility'] == 'all_registered' or row['source_eligible']


def _support(rows, codes, config):
    report, failures = {}, []
    for code in codes:
        selected = [r for r in rows if _eligible(r, config) and r['m_GT'][code]]
        positive = [r for r in selected if r['Y'][code] == 1]
        negative = [r for r in selected if r['Y'][code] == 0]
        counts = {'registered_ticks': len(rows), 'known_eligible_ticks': len(selected),
            'unknown_GT_ticks': sum(not r['m_GT'][code] for r in rows),
            'source_ineligible_ticks': sum(not r['source_eligible'] for r in rows),
            'positive_ticks': len(positive), 'negative_ticks': len(negative),
            'components': len({r['dependency_group_id'] for r in selected}),
            'positive_components': len({r['dependency_group_id'] for r in positive}),
            'negative_components': len({r['dependency_group_id'] for r in negative})}
        counts['support_unit'] = 'distinct externally supplied connected dependency groups, not windows'
        counts['distinct_component_ids'] = len({r['component_id'] for r in selected})
        report[code] = counts
        for metric in ('components', 'positive_components', 'negative_components',
                       'positive_ticks', 'negative_ticks'):
            if counts[metric] < config['min_' + metric]:
                failures.append({'code': code, 'metric': metric, 'actual': counts[metric],
                                 'required': config['min_' + metric]})
    if failures:
        raise HeadNotReadyError('INSUFFICIENT_SUPPORT_no_fit',
            {'status': 'INSUFFICIENT_SUPPORT', 'per_code': report, 'failed_limits': failures})
    return report


def _matrix(rows, names, medians):
    return np.asarray([[v for name in names for v in
        (float(r['X'][name]) if r['availability'][name] else medians[name],
         float(r['availability'][name]))] for r in rows], dtype=float)


class WorkflowBinaryHeadV5:
    __slots__ = ('_raw', '_sha', '_authority')

    def __init__(self, payload, *, _authority=None):
        need(_authority is _TOKEN, 'fit_or_calibrate_authority_required')
        raw = _canonical(payload)
        object.__setattr__(self, '_raw', raw)
        object.__setattr__(self, '_sha', hashlib.sha256(raw).hexdigest())
        object.__setattr__(self, '_authority', _TOKEN)

    def __setattr__(self, name, value):
        raise AttributeError('workflow binary head is immutable')

    @property
    def sha256(self):
        need(self._authority is _TOKEN and hashlib.sha256(self._raw).hexdigest() == self._sha,
             'workflow_head_authority_or_numeric_bytes_changed')
        return self._sha

    def record(self):
        need(self._authority is _TOKEN and hashlib.sha256(self._raw).hexdigest() == self._sha,
             'workflow_head_authority_or_numeric_bytes_changed')
        need(hashlib.sha256(Path(__file__).read_bytes()).hexdigest() == MODULE_SHA,
             'workflow_head_implementation_changed')
        value = json.loads(self._raw)
        need(hashlib.sha256(Path(datasets.__file__).read_bytes()).hexdigest() == value['dataset_module_sha256'],
             'workflow_dataset_implementation_changed')
        return value

    @classmethod
    def restore_fd_model(cls, raw, expected_sha256):
        """Reload a trusted, independently pinned calibrated FD study artifact."""
        need(isinstance(raw, bytes) and hashlib.sha256(raw).hexdigest() == expected_sha256,
             'pinned_model_file_required')
        value = json.loads(raw)
        need(value['kind'] == KIND and value['software_fixture'] is False
             and value['configuration']['feature_schema_id'] == datasets.FD_SCHEMA_ID
             and value['module_sha256'] == MODULE_SHA and value['calibration'] is not None
             and value['closed_feature_schema_sha256'] == _sha(datasets.FD_SCHEMA)
             and value['feature_names'] == list(datasets.FD_SCHEMA['feature_names'])
             and value['codes'] == ['A', 'B'], 'unexpected_FD_model_format_or_implementation')
        restored = cls(value, _authority=_TOKEN)
        restored.record()
        return restored

    def predict(self, dataset, *, allow_software_fixture=False):
        artifact = self.record()
        need(not artifact['software_fixture'] or allow_software_fixture is True,
             'software_model_cannot_be_presented_as_actual')
        record, _ = _dataset(dataset, artifact['configuration'],
                             allow_software_fixture=allow_software_fixture, validate_targets=False)
        need(dataset.software_fixture == artifact['software_fixture'],
             'model_dataset_software_actual_scope_mismatch')
        need({r['source_family'] for r in record['rows']} <= set(artifact['TRAIN_source_families']),
             'prediction_source_family_not_supported_in_TRAIN')
        x = _matrix(record['rows'], artifact['feature_names'], artifact['TRAIN_medians'])
        x = (x - np.asarray(artifact['scaler']['mean'])) / np.asarray(artifact['scaler']['scale'])
        need(bool(np.isfinite(x).all()), 'finite_transformed_prediction_features_required')
        rows = []
        for i, row in enumerate(record['rows']):
            scores = {}
            for code in artifact['codes']:
                fit = artifact['heads'][code]
                allowed = _eligible(row, artifact['configuration'])
                logit = float(x[i] @ np.asarray(fit['coefficients']) + fit['intercept'])
                need(math.isfinite(logit), 'finite_prediction_logit_required')
                temp = artifact['calibration']['temperatures'][code] if artifact['calibration'] else 1.0
                scores[code] = {'r_known_uncalibrated': float(expit(logit)) if allowed else None,
                    'r_known_temperature_scaled': float(expit(logit / temp)) if allowed and artifact['calibration'] else None,
                    'refusal_reason': None if allowed else 'source_ineligible',
                    'decision': None, 'all_stream_probability_p_star': None}
            rows.append({'tick_id': row['tick_id'], 'reference_epoch': row['reference_epoch'],
                         'source_eligible': row['source_eligible'], 'scores': scores})
        return {'kind': KIND + '_scores', 'model_sha256': self.sha256,
            'dataset_sha256': dataset.sha256, 'software_fixture': artifact['software_fixture'],
            'rows': rows, 'POLICY_threshold_selected': False, 'TEST_labels_used': False,
            'joint_set_probability_calibrated': False, 'measured_accuracy_claimed': False}


def fit(dataset, configuration, *, allow_software_fixture=False):
    """Fit only original TRAIN rows, after every configuration/support check."""
    config = _configuration(configuration)
    data, clock = _dataset(dataset, config, 'TRAIN', allow_software_fixture)
    component_intervals = _component_intervals(data)
    rows, names, codes = data['rows'], config['feature_names'], config['codes']
    counts = _support(rows, codes, config)
    preprocessing_rows = [r for r in rows if _eligible(r, config)]
    medians, missing = {}, []
    for name in names:
        observed = [r['X'][name] for r in preprocessing_rows if r['availability'][name]]
        if observed:
            medians[name] = float(np.median(observed))
        else:
            missing.append(name)
    if missing:
        raise HeadNotReadyError('INSUFFICIENT_TRAIN_FEATURE_SUPPORT_no_fit',
            {'status': 'INSUFFICIENT_TRAIN_FEATURE_SUPPORT', 'all_missing_features': missing})
    scaler = StandardScaler().fit(_matrix(preprocessing_rows, names, medians))
    need(bool(np.isfinite(scaler.mean_).all()) and bool(np.isfinite(scaler.scale_).all()) and
         bool((scaler.scale_ > 0).all()), 'finite_TRAIN_scaler_required')
    heads = {}
    for code in codes:
        selected = [r for r in rows if _eligible(r, config) and r['m_GT'][code]]
        x = scaler.transform(_matrix(selected, names, medians))
        need(bool(np.isfinite(x).all()), 'finite_transformed_TRAIN_features_required')
        y = [r['Y'][code] for r in selected]
        model = LogisticRegression(C=config['C'], class_weight=None, solver='lbfgs',
            max_iter=config['max_iter'], tol=config['tolerance']).fit(x, y)
        need(int(model.n_iter_.max()) < config['max_iter'], 'masked_binary_LR_did_not_converge')
        need(model.classes_.tolist() == [0, 1], 'two_binary_classes_required')
        logits = model.decision_function(x)
        heads[code] = {'coefficients': model.coef_[0].tolist(),
            'intercept': float(model.intercept_[0]), 'iterations': int(model.n_iter_.max()),
            'unweighted_known_eligible_log_loss': float(np.mean(np.logaddexp(0, logits) - np.asarray(y) * logits))}
    payload = {'kind': KIND, 'schema_version': 1, 'module_sha256': MODULE_SHA,
        'dataset_module_sha256': hashlib.sha256(Path(datasets.__file__).read_bytes()).hexdigest(),
        'software_fixture': dataset.software_fixture, 'configuration': config,
        'configuration_sha256': _sha(config), 'feature_names': list(names), 'codes': list(codes),
        'closed_feature_schema': _FEATURE_SCHEMAS[config['feature_schema_id']],
        'closed_feature_schema_sha256': _sha(_FEATURE_SCHEMAS[config['feature_schema_id']]),
        'feature_vector_order': [[n, 'TRAIN_median_filled_value', 'observed_availability'] for n in names],
        'TRAIN_dataset_sha256': dataset.sha256, 'TRAIN_support': counts,
        'TRAIN_source_families': sorted({r['source_family'] for r in preprocessing_rows}),
        'TRAIN_reference_clock_id': clock, 'TRAIN_min_epoch': min(r['reference_epoch'] for r in rows),
        'TRAIN_max_epoch': max(r['reference_epoch'] for r in rows),
        'TRAIN_component_reference_intervals': {_sha(k): v for k, v in component_intervals.items()},
        'TRAIN_min_component_epoch': min(v[0] for v in component_intervals.values()),
        'TRAIN_max_component_epoch': max(v[1] for v in component_intervals.values()),
        'TRAIN_component_hashes': sorted({_sha(r['component_id']) for r in rows}),
        'TRAIN_dependency_group_hashes': sorted({_sha(r['dependency_group_id']) for r in rows}),
        'TRAIN_medians': medians,
        'scaler': {'mean': scaler.mean_.tolist(), 'scale': scaler.scale_.tolist(),
                   'fitted_rows': len(preprocessing_rows), 'partition': 'TRAIN'},
        'heads': heads, 'classifier': {'kind': 'independent_binary_L2_logistic_regression',
            'class_weight': None, 'sample_weight': None, 'solver': 'lbfgs',
            'sklearn_version': sklearn_version, 'old_six_class_model_used': False},
        'estimand': 'r_known=P(W_k=1|F,m_GT_k=1)' +
            (',source_eligible=1' if config['training_source_eligibility'] == 'eligible_only' else ''),
        'selection_assumptions_for_all_stream_p_star_established': False,
        'calibration': None, 'POLICY_or_TEST_fit': False,
        'joint_set_probability_calibrated': False, 'measured_accuracy_claimed': False}
    return WorkflowBinaryHeadV5(payload, _authority=_TOKEN)


def calibrate(model, calibration_dataset, configuration, *, allow_software_fixture=False):
    """New immutable model with final-logit temperature fit on CALIBRATION only."""
    need(type(model) is WorkflowBinaryHeadV5, 'typed_fitted_workflow_head_required')
    config = _configuration(configuration, temperature=True)
    artifact = model.record()
    need(artifact['calibration'] is None, 'one_separate_prospective_CALIBRATION_stage_only')
    need(not artifact['software_fixture'] or allow_software_fixture is True,
         'software_model_requires_explicit_fixture_permission')
    data, clock = _dataset(calibration_dataset, artifact['configuration'],
                           'CALIBRATION', allow_software_fixture)
    need(calibration_dataset.software_fixture == artifact['software_fixture'],
         'calibration_model_software_actual_scope_mismatch')
    rows = data['rows']
    component_intervals = _component_intervals(data)
    need({r['source_family'] for r in rows} <= set(artifact['TRAIN_source_families']),
         'CALIBRATION_source_family_not_supported_in_TRAIN')
    need(clock == artifact['TRAIN_reference_clock_id'], 'CALIBRATION_reference_domain_mismatch')
    need(not {_sha(r['component_id']) for r in rows} & set(artifact['TRAIN_component_hashes']) and
         not {_sha(r['dependency_group_id']) for r in rows} & set(artifact['TRAIN_dependency_group_hashes']),
         'CALIBRATION_components_and_dependency_groups_must_be_disjoint_from_TRAIN')
    need(min(v[0] for v in component_intervals.values()) > artifact['TRAIN_max_component_epoch'],
         'CALIBRATION_components_must_follow_complete_TRAIN_components')
    support_config = dict(artifact['configuration'], **{k: v for k, v in config.items() if k.startswith('min_')})
    counts = _support(rows, artifact['codes'], support_config)
    matrix = _matrix(rows, artifact['feature_names'], artifact['TRAIN_medians'])
    matrix = (matrix - np.asarray(artifact['scaler']['mean'])) / np.asarray(artifact['scaler']['scale'])
    need(bool(np.isfinite(matrix).all()), 'finite_transformed_CALIBRATION_features_required')
    temperatures, objectives = {}, {}
    for code in artifact['codes']:
        ids = [i for i, row in enumerate(rows) if _eligible(row, artifact['configuration']) and row['m_GT'][code]]
        h = artifact['heads'][code]
        logits = matrix[ids] @ np.asarray(h['coefficients']) + h['intercept']
        y = np.asarray([rows[i]['Y'][code] for i in ids])
        def loss(t):
            z = logits / t
            return float(np.mean(np.logaddexp(0, z) - y * z))
        lo, hi = config['minimum_temperature'], config['maximum_temperature']
        result = minimize_scalar(loss, bounds=(lo, hi), method='bounded',
                                 options={'xatol': config['optimizer_tolerance']})
        need(bool(result.success) and math.isfinite(float(result.x)) and math.isfinite(float(result.fun)),
             'temperature_optimizer_did_not_converge')
        candidates = [(float(result.x), float(result.fun)), (lo, loss(lo)), (hi, loss(hi))]
        if lo <= 1.0 <= hi:
            candidates.append((1.0, loss(1.0)))
        t, objective = min(candidates, key=lambda item: (item[1], item[0]))
        temperatures[code] = t
        objectives[code] = {'before_NLL': loss(1.0), 'after_NLL': objective}
    artifact['calibration'] = {'kind': 'per_code_final_logit_temperature_CALIBRATION_only',
        'configuration': config, 'configuration_sha256': _sha(config),
        'CALIBRATION_dataset_sha256': calibration_dataset.sha256,
        'CALIBRATION_support': counts, 'CALIBRATION_min_epoch': min(r['reference_epoch'] for r in rows),
        'CALIBRATION_max_epoch': max(r['reference_epoch'] for r in rows),
        'CALIBRATION_component_reference_intervals': {_sha(k): v for k, v in component_intervals.items()},
        'temperatures': temperatures, 'objectives': objectives,
        'base_uncalibrated_model_sha256': model.sha256,
        'population_calibration_or_MNAR_correction_established': False,
        'joint_set_probability_calibrated': False, 'POLICY_or_TEST_used': False}
    return WorkflowBinaryHeadV5(artifact, _authority=_TOKEN)
