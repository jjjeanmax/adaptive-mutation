"""SOFTWARE-only scoring of the current-workflow target on all registered ticks.

This measures neither attacker intent nor automatic defence. Every code is a
binary task-presence target; concurrent codes need not sum to one. Refusal is
an explicit third prediction, never an observed absent task. Actual label and
prediction admission remain unconfigured. No measured series is loaded here.
"""
from __future__ import annotations

import math


class MetricContractError(ValueError):
    pass


def need(value, reason):
    if not value:
        raise MetricContractError(reason)


def ratio(a, b):
    return a / b if b else None


def mean_if_defined(values):
    return sum(values) / len(values) if values and all(v is not None for v in values) else None


def score_software_fixture(*, codes, registered_ticks, truths, predictions):
    """Pure equations only. Exact key matching prevents dropping hard ticks.

    A truth None is uncertain independent GT, not a source gap. A prediction
    None is refusal. Eligibility is reported on ALL ticks and cannot remove
    ticks from the primary denominator of known independent GT.
    """
    need(type(codes) in (tuple, list) and len(codes) > 0 and
         all(type(c) is str and c for c in codes) and len(set(codes)) == len(codes),
         'nonempty_unique_workflow_codes_required')
    codes = tuple(codes)
    need(type(registered_ticks) is list and type(truths) is list and
         type(predictions) is list, 'explicit_registered_tick_truth_prediction_lists_required')
    registry = {}
    for row in registered_ticks:
        need(type(row) is dict and set(row) == {'tick_id', 'reference_epoch'},
             'exact_tick_registration_fields_required')
        key, epoch = row['tick_id'], row['reference_epoch']
        need(type(key) is str and key and key not in registry, 'unique_registered_tick_id_required')
        need(type(epoch) in (int, float) and math.isfinite(epoch) and epoch >= 0,
             'finite_nonnegative_original_tick_required')
        registry[key] = epoch

    def index(rows, is_truth):
        result = {}
        fields = {'tick_id', 'reference_epoch', 'values'} if is_truth else {
            'tick_id', 'reference_epoch', 'values', 'source_eligible', 'refusal_reasons'}
        for row in rows:
            need(type(row) is dict and set(row) == fields, 'exact_metric_row_fields_required')
            key = row['tick_id']
            need(type(key) is str and key in registry and key not in result,
                 'unique_existing_registered_tick_required')
            epoch = row['reference_epoch']
            need(type(epoch) in (int, float) and math.isfinite(epoch) and epoch == registry[key],
                 'original_tick_epoch_must_match_no_retiming')
            need(type(row['values']) is dict and set(row['values']) == set(codes),
                 'every_workflow_code_must_be_explicit')
            for value in row['values'].values():
                need(value is None or (type(value) is int and value in (0, 1)),
                     'binary_task_value_or_explicit_unknown_required')
            if not is_truth:
                need(type(row['source_eligible']) is bool, 'explicit_source_eligibility_required')
                need(type(row['refusal_reasons']) is dict and set(row['refusal_reasons']) == set(codes),
                     'per_code_refusal_reason_required')
                for code, value in row['values'].items():
                    reason = row['refusal_reasons'][code]
                    need((value is None and type(reason) is str and bool(reason)) or
                         (value is not None and reason is None), 'refusal_and_reason_must_agree')
            result[key] = row
        need(set(result) == set(registry), 'all_registered_ticks_required_no_selection_by_outcome_or_quality')
        return result

    truth_by_id, prediction_by_id = index(truths, True), index(predictions, False)
    per_code = {}
    for code in codes:
        counts = {str(y): {'0': 0, '1': 0, 'refused': 0} for y in (0, 1)}
        unknown_truth = accepted_unknown = eligible_known = 0
        for key in registry:
            y, p = truth_by_id[key]['values'][code], prediction_by_id[key]['values'][code]
            if y is None:
                unknown_truth += 1
                accepted_unknown += p is not None
                continue
            eligible_known += prediction_by_id[key]['source_eligible']
            counts[str(y)]['refused' if p is None else str(p)] += 1
        known = sum(sum(row.values()) for row in counts.values())
        refused = counts['0']['refused'] + counts['1']['refused']
        correct = counts['0']['0'] + counts['1']['1']
        accepted = known - refused
        per_class = {}
        for y in (0, 1):
            tp = counts[str(y)][str(y)]
            fp = counts[str(1-y)][str(y)]
            fn = counts[str(y)][str(1-y)] + counts[str(y)]['refused']
            per_class[str(y)] = {'support': sum(counts[str(y)].values()),
                'precision': ratio(tp, tp+fp), 'recall_with_refusal_as_miss': ratio(tp, tp+fn),
                'F1_with_refusal_as_miss': ratio(2*tp, 2*tp+fp+fn)}
        per_code[code] = {
            'registered_ticks': len(registry), 'known_GT_ticks': known, 'uncertain_GT_ticks': unknown_truth,
            'independent_GT_coverage': ratio(known, len(registry)),
            'source_eligible_known_GT_ticks': eligible_known,
            'accepted_known_GT_ticks': accepted, 'refused_known_GT_ticks': refused,
            'decision_coverage_on_known_GT': ratio(accepted, known),
            'accepted_predictions_on_uncertain_GT_not_scored': accepted_unknown,
            'confusion_rows_true_0_1_columns_predicted_0_1_refused': counts,
            'accuracy_all_known_GT_refusal_as_error': ratio(correct, known),
            'selective_risk_on_accepted_known_GT': ratio(accepted-correct, accepted),
            'binary_class_metrics': per_class,
            'binary_macro_F1_with_refusal_as_miss': mean_if_defined([
                per_class['0']['F1_with_refusal_as_miss'], per_class['1']['F1_with_refusal_as_miss']])}
    return {
        'kind': 'SOFTWARE_current_workflow_selective_metrics_v5_equation_check',
        'actual_data_or_training': False, 'registered_ticks': len(registry), 'codes': list(codes),
        'source_eligible_all_registered_ticks': sum(row['source_eligible'] for row in predictions),
        'per_code': per_code,
        'macro_over_declared_workflow_codes_binary_macro_F1': mean_if_defined([
            per_code[code]['binary_macro_F1_with_refusal_as_miss'] for code in codes]),
        'threat_alarm_FPR': None, 'malicious_intent_accuracy': None,
        'legacy_six_class_accuracy_comparison_is_same_estimand': False,
        'actual_factory_status': 'UNCONFIGURED_requires_independent_GT_and_prediction_admission'}


def score_actual(*args, **kwargs):
    raise MetricContractError('ACTUAL_V5_WORKFLOW_METRIC_ADMISSION_UNCONFIGURED')
