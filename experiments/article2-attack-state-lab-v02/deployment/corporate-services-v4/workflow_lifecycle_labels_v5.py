"""Pure SOFTWARE V5 lifecycle interval labels, not an actual GT admission path.

Actual controller hooks, operation/mode registry, clock conversion and custody
are UNCONFIGURED. Historical source events never define these boundaries.
"""
from __future__ import annotations

import hashlib
import json
import math

IDENTITY_KEYS = ('source_family', 'initiating_entity_id', 'parent_server_session_id',
                 'session_epoch_id', 'target_scope_id', 'experiment_run_id', 'reference_clock_id')
EVENT_TYPES = frozenset({'request_recorded', 'ACK_requested', 'ACK_observed',
    'mechanism_actual_begin', 'mechanism_actual_end', 'task_timeout', 'controller_exited'})
BEGIN_BASIS = 'controller_entered_first_actual_operation_of_this_mechanism'
END_BASIS = 'controller_left_this_mechanism_body_after_last_operation_or_handled_failure'


class LifecycleContractError(ValueError):
    pass


def need(value, reason):
    if not value:
        raise LifecycleContractError(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def _number(value):
    need(type(value) in (int, float) and math.isfinite(value) and value >= 0,
         'finite_nonnegative_reference_time_required')
    return float(value)


def _text(value):
    need(type(value) is str and value != '', 'nonempty_text_required')
    return value


def _interval(value):
    need(type(value) is dict and set(value) == {'lower_epoch', 'upper_epoch'},
         'closed_reference_interval_required')
    lower, upper = _number(value['lower_epoch']), _number(value['upper_epoch'])
    need(lower <= upper, 'reference_interval_reversed')
    return lower, upper


def _identity(value, clock_id):
    need(type(value) is dict and set(value) == set(IDENTITY_KEYS), 'exact_parent_session_scope_identity_required')
    for item in value.values():
        need(item is None or (type(item) is str and item), 'identity_value_must_be_text_or_explicit_null')
    need(value['reference_clock_id'] in (None, clock_id), 'identity_reference_clock_differs')
    return dict(value)


def _potential_match(workflow_identity, query_identity):
    return all(value is None or value == query_identity[key] for key, value in workflow_identity.items())


def software_fixture_record(previous, *, event_type, workflow_instance_id, reference_interval,
                            controller_wall_ns, controller_monotonic_ns, activity_code=None,
                            operation_instance_id=None, boundary_basis=None, outcome=None):
    """Construct a SOFTWARE hash-chain row. It cannot attest physical execution."""
    row = {'ordinal':len(previous), 'event_type':event_type,
        'workflow_instance_id':workflow_instance_id, 'activity_code':activity_code,
        'operation_instance_id':operation_instance_id, 'boundary_basis':boundary_basis,
        'outcome':outcome, 'reference_interval':reference_interval,
        'controller_wall_ns':controller_wall_ns, 'controller_monotonic_ns':controller_monotonic_ns,
        'clock_support':'SOFTWARE_interval_fixture_not_actual_clock_admission',
        'previous_record_sha256':None if not previous else previous[-1]['record_sha256']}
    row['record_sha256'] = digest(row)
    return row


def _instance_value(begin, end, t):
    if begin is not None and t < begin[0]:
        return 0, 'before_actual_start_lower_bound'
    if end is not None and t >= end[1]:
        return 0, 'after_verified_actual_end_upper_bound'
    if begin is not None and end is not None and begin[1] <= t < end[0]:
        return 1, 'definitely_inside_independently_bounded_workflow_task_interval'
    if begin is None:
        return None, 'actual_start_missing_request_or_ACK_is_not_start'
    if end is None:
        return None, 'verified_actual_end_missing_timeout_is_not_end'
    return None, 'independent_boundary_uncertainty'


def build_actual_interval_labels(*args, **kwargs):
    raise LifecycleContractError('ACTUAL_V5_LIFECYCLE_JOURNAL_UNCONFIGURED_NO_GT_FACTORY')


def build_software_interval_labels(journal):
    """Label ALL registered ticks using independent SOFTWARE controller intervals.

    This pure builder never samples a clock, reads source events, runs a task,
    predicts a state, reuses old labels or creates actual GT authority.
    """
    need(type(journal) is dict and journal.get('schema_version') == 1
         and type(journal.get('schema_version')) is int
         and journal.get('kind') == 'SOFTWARE_controller_lifecycle_journal_v5'
         and journal.get('software_fixture') is True, 'explicit_SOFTWARE_lifecycle_journal_required')
    clock_id = _text(journal['reference_clock_id'])
    need(clock_id.startswith('SOFTWARE-'), 'SOFTWARE_reference_clock_domain_required')
    codes = journal['activity_codes']
    need(type(codes) is list and codes and all(type(c) is str and c for c in codes)
         and len(set(codes)) == len(codes), 'unique_registered_activity_codes_required')
    workflows = {}
    for item in journal['workflows']:
        workflow_id = _text(item['workflow_instance_id'])
        need(workflow_id not in workflows, 'duplicate_workflow_instance')
        allowed = item['potential_activity_codes']
        need(type(allowed) is list and allowed and len(set(allowed)) == len(allowed)
             and all(c in codes for c in allowed), 'workflow_registered_mechanism_codes_required')
        need(item['temporal_semantics'] in ('operation_bounded_task', 'prospectively_declared_held_mode'),
             'declared_physical_task_or_held_mode_semantics_required')
        workflows[workflow_id] = {'identity':_identity(item['initiator_identity'], clock_id),
            'codes':tuple(allowed), 'temporal_semantics':item['temporal_semantics']}

    bounds = {}
    previous_hash = None
    last_monotonic = None
    earliest_nondecreasing_reference = None
    for ordinal, row in enumerate(journal['records']):
        need(type(row) is dict and type(row.get('ordinal')) is int and row['ordinal'] == ordinal,
             'controller_ordinal_must_be_contiguous')
        hashed = {key:value for key, value in row.items() if key != 'record_sha256'}
        need(row['record_sha256'] == digest(hashed) and row['previous_record_sha256'] == previous_hash,
             'controller_hash_chain_or_original_record_changed')
        previous_hash = row['record_sha256']
        need(row['event_type'] in EVENT_TYPES and row['workflow_instance_id'] in workflows,
             'registered_controller_event_and_workflow_required')
        need(row['clock_support'] == 'SOFTWARE_interval_fixture_not_actual_clock_admission',
             'actual_clock_or_GT_admission_not_available')
        for key in ('controller_wall_ns', 'controller_monotonic_ns'):
            need(type(row[key]) is int and row[key] >= 0, 'raw_controller_clock_must_be_nonnegative_integer')
        need(last_monotonic is None or row['controller_monotonic_ns'] >= last_monotonic,
             'controller_monotonic_time_regressed')
        last_monotonic = row['controller_monotonic_ns']
        boundary = _interval(row['reference_interval'])
        # Feasible physical chronology in one controller clock domain. Keep
        # original intervals; do not select their midpoint or rewrite them.
        earliest_nondecreasing_reference = max(boundary[0], earliest_nondecreasing_reference
            if earliest_nondecreasing_reference is not None else boundary[0])
        need(earliest_nondecreasing_reference <= boundary[1],
             'controller_reference_chronology_has_no_nondecreasing_selection')
        if row['event_type'] not in ('mechanism_actual_begin', 'mechanism_actual_end'):
            need(row['activity_code'] is None and row['operation_instance_id'] is None
                 and row['boundary_basis'] is None, 'request_ACK_timeout_or_process_exit_cannot_be_mechanism_boundary')
            continue
        workflow_id, code = row['workflow_instance_id'], row['activity_code']
        need(code in workflows[workflow_id]['codes'], 'actual_marker_for_registered_mechanism_required')
        operation_id = _text(row['operation_instance_id'])
        key = (workflow_id, code)
        entry = bounds.setdefault(key, {})
        is_begin = row['event_type'] == 'mechanism_actual_begin'
        side = 'begin' if is_begin else 'end'
        need(side not in entry, 'duplicate_mechanism_boundary_requires_new_instance')
        need(row['boundary_basis'] == (BEGIN_BASIS if is_begin else END_BASIS),
             'actual_first_operation_or_actual_body_exit_marker_required')
        if is_begin:
            need(row['outcome'] is None, 'start_marker_has_no_terminal_outcome')
        else:
            need(row['outcome'] in ('success', 'handled_failure', 'verified_abort_after_body_exit'),
                 'actual_task_terminal_outcome_required_not_timeout')
        entry[side] = {'interval':boundary, 'operation_id':operation_id, 'ordinal':ordinal}
    for entry in bounds.values():
        if 'begin' in entry and 'end' in entry:
            need(entry['begin']['operation_id'] == entry['end']['operation_id'],
                 'same_mechanism_instance_first_operation_binding_required')
            need(entry['begin']['ordinal'] < entry['end']['ordinal'], 'actual_end_record_precedes_actual_begin')
            need(entry['begin']['interval'][0] <= entry['end']['interval'][1],
                 'actual_end_definitely_before_actual_start')

    roster = journal['roster']
    need(type(roster['complete']) is bool and set(roster['workflow_instance_ids']) == set(workflows)
         and len(roster['workflow_instance_ids']) == len(workflows), 'independent_roster_must_enumerate_every_declared_instance')
    horizon = _interval(roster['registered_horizon'])
    covered = [_identity(identity, clock_id) for identity in roster['covered_identities']]
    need(all(all(v is not None for v in identity.values()) for identity in covered),
         'complete_roster_coverage_needs_resolved_identity')
    need(len({digest(identity) for identity in covered}) == len(covered), 'duplicate_roster_identity')
    covered_codes = roster['covered_activity_codes']
    need(type(covered_codes) is list and len(set(covered_codes)) == len(covered_codes)
         and all(c in codes for c in covered_codes), 'registered_roster_activity_coverage_required')

    labels = []
    tick_ids = set()
    for tick in journal['registered_ticks']:
        tick_id = _text(tick['tick_id'])
        need(tick_id not in tick_ids, 'original_registered_tick_must_be_unique')
        tick_ids.add(tick_id)
        t = _number(tick['scheduled_decision_epoch'])
        identity = _identity(tick['identity'], clock_id)
        resolved = all(value is not None for value in identity.values())
        row = {'tick_id':tick_id, 'scheduled_decision_epoch':t, 'identity':identity, 'by_activity_code':{}}
        for code in codes:
            entries = []
            if resolved:
                for workflow_id, workflow in workflows.items():
                    if code not in workflow['codes'] or not _potential_match(workflow['identity'], identity):
                        continue
                    entry = bounds.get((workflow_id, code), {})
                    value, reason = _instance_value(entry.get('begin', {}).get('interval'),
                                                    entry.get('end', {}).get('interval'), t)
                    if any(value is None for value in workflow['identity'].values()) and value != 0:
                        value, reason = None, 'potential_workflow_identity_or_scope_unresolved'
                    entries.append({'workflow_instance_id':workflow_id, 'value':value, 'reason':reason})
            complete_here = (resolved and roster['complete'] and horizon[0] <= t < horizon[1]
                and canonical(identity) in [canonical(i) for i in covered] and code in covered_codes)
            if not resolved:
                value, reason = None, 'query_identity_or_scope_unresolved'
            elif any(entry['value'] == 1 for entry in entries):
                value, reason = 1, 'OR_of_definitely_active_resolved_workflows'
            elif complete_here and all(entry['value'] == 0 for entry in entries):
                value, reason = 0, 'complete_roster_and_all_potential_workflows_definitely_inactive'
            else:
                value, reason = None, ('potential_workflow_or_boundary_unknown' if any(
                    entry['value'] is None for entry in entries) else 'independent_complete_roster_not_available_for_this_cell')
            row['by_activity_code'][code] = {'value':value, 'known':value is not None,
                'label':'unknown' if value is None else ('present' if value else 'absent_verified'),
                'reason':reason, 'instance_assessments':entries}
        labels.append(row)
    return {'kind':'SOFTWARE_V5_current_workflow_interval_labels_v1', 'software_fixture':True,
        'journal_canonical_sha256':digest(journal), 'reference_clock_id':clock_id,
        'labels':labels, 'denominator_registered_ticks':len(labels),
        'known_ticks_by_code':{code:sum(row['by_activity_code'][code]['known'] for row in labels) for code in codes},
        'actual_journal_status':'UNCONFIGURED_NO_ACTUAL_GT_FACTORY',
        'historical_facts_or_receipt_times_used_as_current_labels':False,
        'experimental_role_or_intent_used':False, 'source_quality_used_to_change_GT':False,
        'old_six_class_labels_changed':False, 'fit_or_predictions_or_actual_GT_created':False}
