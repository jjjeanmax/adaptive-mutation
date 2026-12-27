"""Passive holder grading with separate onset, snapshot, emission and use clocks.

Only strict, independently matched uses enter the timing counters. All reference
operations, including those without a usable observation, remain in their order.
"""
import judge239 as base
import judge240 as prior


APPLICATION = 'session token main task version attempt emitted received used'
CHECKS = ('no_application emission_order_unproven receipt_order_unproven '
          'use_order_unproven application_owner_mismatch application_mask_mismatch '
          'missing_validity expired_binding request_deadline phase_deadline '
          'operation_deadline attempt_deadline admitted')
COMMON = ('missing_forecast signature_mismatch no_phase phase_boundary '
          'snapshot_order_unproven snapshot_window_mismatch snapshot_boundary '
          'snapshot_outside_operation snapshot_outside_attempt unverified_attempt '
          'no_source forecast_owner_mismatch invalid_snapshot excluded_on_invalid_snapshot')


def _applications(data, live):
    base._require(type(data) is list and (live or not data))
    rows = {}
    for row in data:
        base._schema(row, APPLICATION)
        k = base._id(row['session']), base._id(row['token'])
        base._require(k not in rows)
        base._require(base._number(row['main'], 1) <= 63)
        for name in ('task', 'attempt'):
            base._id(row[name])
        base._number(row['version'], 1)
        for name in ('emitted', 'received', 'used'):
            base._number(row[name])
        rows[k] = row
    return rows


def _check(op, pred, use, span, start, lifetime, margin, live):
    flags = set()
    begin = op['at']
    if span is None:
        flags.add('no_phase')
    elif begin - margin <= span['begin'] or begin + margin >= span['end']:
        flags.add('phase_boundary')
    if prior._fits(op, start, margin) != 'verified':
        flags.add('unverified_attempt')
    if pred is None:
        flags.add('missing_forecast')
    else:
        snapshot = pred['at']
        if any(pred[name] != op[name] for name in ('method', 'service')):
            flags.add('signature_mismatch')
        if pred['binding'] != 'source':
            flags.add('no_source')
        elif prior._attempt(op) != prior._attempt(pred):
            flags.add('forecast_owner_mismatch')
        if begin + margin >= snapshot and (live or begin != snapshot):
            flags.add('snapshot_order_unproven')
        if span is None or not span['begin'] <= snapshot < span['end']:
            flags.add('snapshot_window_mismatch')
        elif snapshot - margin <= span['begin'] or snapshot + margin >= span['end']:
            flags.add('snapshot_boundary')
        if op['end'] is not None and snapshot + margin >= op['end']:
            flags.add('snapshot_outside_operation')
        if start is not None and (snapshot - margin <= start['begin'] or
                start['end'] is not None and snapshot + margin >= start['end']):
            flags.add('snapshot_outside_attempt')
    if not live:
        return flags
    if use is None:
        flags.add('no_application')
        return flags
    used = use['used']
    if prior._attempt(use) != prior._attempt(op):
        flags.add('application_owner_mismatch')
    if pred is not None:
        if use['main'] != pred['main']:
            flags.add('application_mask_mismatch')
        if pred['at'] + margin >= use['emitted']:
            flags.add('emission_order_unproven')
    if use['emitted'] + margin >= use['received']:
        flags.add('receipt_order_unproven')
    if use['received'] + margin >= used:
        flags.add('use_order_unproven')
    if lifetime is None:
        flags.add('missing_validity')
    elif used + margin >= lifetime:
        flags.add('expired_binding')
    if used + margin >= begin + base.LIMIT_NS:
        flags.add('request_deadline')
    if span is None or used + margin >= span['end']:
        flags.add('phase_deadline')
    if op['end'] is None or used + margin >= op['end']:
        flags.add('operation_deadline')
    if start is None or start['end'] is None or used + margin >= start['end']:
        flags.add('attempt_deadline')
    return flags


def audit(plan, forecasts, reference, applications, *, valid_until=None):
    """Same controls as 240, with one common chain of proof for all timely hits."""
    base._validate(plan)
    base._schema(reference, 'intervals operations starts')
    live = plan['clock'] == 'original'
    margin = 2 * plan['uncertainty_ns']
    starts = prior._starts(reference['starts'])
    index = base._intervals(reference['intervals'])
    rows = base._records(reference['operations'], 'operations')
    predictions = base._records(forecasts, 'forecasts')
    uses = _applications(applications, live)
    base._require(predictions.keys() <= rows.keys() and uses.keys() <= rows.keys())
    if valid_until is not None:
        base._require(type(valid_until) is dict and valid_until.keys() <= predictions.keys())
        for deadline in valid_until.values():
            base._number(deadline)

    def counters():
        return base._cell('n ' + COMMON, CHECKS, live)

    total = counters()
    phases = {f'q{i}': counters() for i in range(6)}
    extra_exclusions = dict.fromkeys(phases, 0)
    aligned, admitted = [], []
    for k, op in rows.items():
        pred, use = predictions.get(k), uses.get(k)
        _, span = prior._locate(index, op, op['at'])
        limit = None if valid_until is None else valid_until.get(k)
        flags = _check(op, pred, use, span, starts.get(prior._attempt(op)), limit, margin, live)
        if pred is not None:
            if any(reason.startswith('snapshot_') for reason in flags):
                flags.add('invalid_snapshot')
                # Time-invalid masks must never become hits. Keep a separate
                # exclusion tally so a late issue cannot improve the 5% bound.
                if (span is not None and 'phase_boundary' not in flags
                        and 'signature_mismatch' not in flags
                        and not pred['main'] & (1 << span['phase'])):
                    flags.add('excluded_on_invalid_snapshot')
                    if prior._eligible(span):
                        extra_exclusions[f"q{span['phase']}"] += 1
            else:
                aligned.append(dict(pred, at=op['at']))
        if live and not flags:
            admitted.append({name: use[name] for name in ('session', 'token', 'main', 'received', 'used')})
            flags.add('admitted')
        flags.add('n')
        counts = dict.fromkeys(flags, 1)
        base._add(total, counts)
        if span:
            base._add(phases[f"q{span['phase']}"], counts)

    # Do not shift reference clocks, remove requests, pick a later first answer,
    # or change a simultaneous group. Keep every independently logged onset.
    out = prior.audit(plan, aligned, reference, admitted, valid_until=valid_until)
    if live:
        # Count actual late uses including the ones barred from timely credit.
        out['end_checks'] = prior._end_checks(rows, starts, uses, margin)
    for q, checks in phases.items():
        for field, additional in (('phases', checks['excluded_on_invalid_snapshot']),
                                  ('autonomous_phases', extra_exclusions[q])):
            cell = out[field][q]
            cell['excluded_for_threshold'] = cell['excluded'] + additional
            for flag in ('numeric_thresholds_met', 'mask_thresholds_met'):
                if flag not in cell:
                    continue
                if valid_until is None:
                    cell[flag] = None
                elif cell[flag] is not None and 20 * cell['excluded_for_threshold'] > cell['n']:
                    cell[flag] = False
    for flag in ('numeric_thresholds_met', 'mask_thresholds_met', 'autonomous_thresholds_met'):
        selected = flag == 'autonomous_thresholds_met'
        field = 'autonomous_phases' if selected else 'phases'
        per_phase = 'numeric_thresholds_met' if selected else flag
        if valid_until is None:
            out[flag] = None
        elif out[flag] is not None:
            out[flag] = all(c[per_phase] for c in out[field].values())
    out['chronology'] = dict(total=total, phases=phases)
    return out
