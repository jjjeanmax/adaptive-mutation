"""Pure DEV diagnostics in exact Root QPC ns; not an actual GT factory.

The caller must independently review the actual controller/transport witnesses.
This arithmetic does not authenticate a JSON boundary or establish custody.
No source events, model outputs, old phase labels or planned starts fill bounds.
"""
from __future__ import annotations
import copy


def need(value, reason):
    if not value:
        raise ValueError(reason)


def interval(value):
    if value is None:
        return None
    need(type(value) is list and len(value) == 2 and
         all(type(x) is int and x >= 0 for x in value) and value[0] <= value[1],
         'closed_ordered_exact_nonnegative_QPC_ns_interval_required')
    return tuple(value)


def instance(t, begin, end):
    if begin is not None and t < begin[0]:
        return 0, 'before_independent_begin_lower'
    if end is not None and t >= end[1]:
        return 0, 'after_independent_end_upper'
    if begin is not None and end is not None and begin[1] <= t < end[0]:
        return 1, 'inside_independently_bounded_instrumented_controller_body'
    return None, ('end_missing_not_filled_from_CLOSE_or_plan' if end is None else
                  'begin_missing_not_filled_from_plan' if begin is None else 'boundary_uncertainty')


def derive(plan, *, Q0_ns, bounds, roster_complete, custody_review_ref):
    need(type(Q0_ns) is int and Q0_ns >= 0, 'one_original_exact_Root_anchor_required')
    need(type(roster_complete) is bool, 'explicit_finite_namespace_roster_completeness_required')
    need(type(custody_review_ref) is str and custody_review_ref,
         'independent_custody_review_reference_required_but_not_attested_by_this_function')
    tasks = plan['tasks']
    task_ids = [item['workflow_instance_id'] for item in tasks]
    operation_ids = [item['operation_instance_id'] for item in tasks]
    need(tasks and all(type(x) is str and x for x in task_ids + operation_ids)
         and len(set(operation_ids)) == len(operation_ids),
         'unique_nonempty_text_workflow_and_operation_identities_required')
    need(len(set(task_ids)) == len(task_ids) and type(bounds) is dict and set(bounds) == set(task_ids),
         'retain_every_registered_instance_including_unattempted_and_failed')
    original_offsets = plan['registered_tick_offsets_ns']
    need(all(type(t) is int and t >= 0 for t in original_offsets) and
         original_offsets == sorted(set(original_offsets)), 'original_unique_tick_offsets_required')
    parsed = {}
    for task in tasks:
        wid = task['workflow_instance_id']; row = bounds[wid]
        need(type(row) is dict and set(row) == {'operation_instance_id', 'begin_QPC_ns', 'end_QPC_ns'},
             'closed_independently_reviewed_interval_fields_required')
        need(type(row['operation_instance_id']) is str and row['operation_instance_id']
             and row['operation_instance_id'] == task['operation_instance_id'],
             'stable_operation_identity_differs')
        begin, end = interval(row['begin_QPC_ns']), interval(row['end_QPC_ns'])
        need(begin is None or end is None or begin[0] <= end[1], 'end_definitely_before_begin')
        parsed[wid] = (begin, end)
    rows = []
    for index, offset in enumerate(original_offsets):
        t = Q0_ns + offset
        assessments = [{'workflow_instance_id': wid, 'value': instance(t, *parsed[wid])[0],
                        'reason': instance(t, *parsed[wid])[1]} for wid in task_ids]
        values = [a['value'] for a in assessments]
        value = 1 if 1 in values else (0 if roster_complete and all(x == 0 for x in values) else None)
        rows.append({'tick_id': 'DEV3-tick-%02d' % index, 'scheduled_offset_ns': offset,
                     'scheduled_QPC_ns': t, 'value': value, 'known': value is not None,
                     'reason': 'OR_definitely_active' if value == 1 else
                               'finite_complete_roster_all_definitely_inactive' if value == 0 else
                               'unknown_boundary_or_finite_roster_incomplete',
                     'instances': assessments})
    operational = [r for r in rows if r['scheduled_offset_ns'] in (2000000000,4000000000,6000000000)]
    def counts(items):
        return {'registered': len(items), 'known_present': sum(r['value'] == 1 for r in items),
                'known_absent': sum(r['value'] == 0 for r in items),
                'unknown': sum(r['value'] is None for r in items)}
    by_instance = {}
    for wid, (begin, end) in parsed.items():
        by_instance[wid] = {'begin_interval_width_ns': None if begin is None else begin[1] - begin[0],
                            'end_interval_width_ns': None if end is None else end[1] - end[0],
                            'original_ticks_definitely_inside': sum(instance(r['scheduled_QPC_ns'], begin, end)[0] == 1
                                                                      for r in rows)}
    return {'kind': 'DEV3_exact_QPC_interval_arithmetic_diagnostics_NOT_actual_GT_admission',
            'finite_controller_namespace_only': True, 'custody_review_ref': custody_review_ref,
            'dense_250ms_grid': counts(rows), 'fixed_2s_subset': counts(operational),
            'registered_tick_rows': rows, 'per_instance': by_instance,
            'bounds': copy.deepcopy(bounds), 'Q0_ns': Q0_ns,
            'source_events_or_predictions_used': False, 'actual_formal_GT_factory': 'UNCONFIGURED',
            'benign_or_attack_or_old_q0_interpretation': False}
