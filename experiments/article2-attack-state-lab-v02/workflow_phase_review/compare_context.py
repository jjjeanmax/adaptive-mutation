"""Compare scoped phase sets with and without queue evidence on one enrolled grid."""
from bisect import bisect_right
from collections import Counter

from .delivery_endpoint import arm_times
from .evaluate import (PHASES, binding, binding_fields, evaluate, evaluate_indexed, names, pred_index,
                       require, roster_index, truth_index)


def compare(roster, records, truth, *, timing_mode='live', task_bound=False, layout=None):
    """Records carry both causal sets. Independent truth is opened only for scoring."""
    enrollment = roster_index(roster, task_bound=task_bound)
    require(timing_mode in ('live', 'retrospective'), 'invalid timing mode')
    if layout is None:
        # All rows in the study use the same delivery layout. Historic combined
        # messages have no branch stamps; one split stamp identifies a split archive.
        layout = 'separate' if any('branch_issued_ns' in row for row in records) else 'paired_envelope'
    require(layout in ('paired_envelope', 'separate'), 'invalid issue layout')
    points, online_refs = pred_index(records, enrollment, timing_mode, task_bound=task_bound)
    intervals = truth_index(truth, enrollment, online_refs, task_bound=task_bound)
    context_points = {}
    by_tick = {}
    for row in records:
        plain = row['context_only_phases']
        require(names(plain) and set(plain) <= set(PHASES) and set(row['phases']).issubset(plain),
                'work evidence must only narrow the context set')
        key = (binding(row, task_bound=task_bound), row['tick_ns'])
        times = arm_times(row, layout)
        context_points[key] = (tuple(plain), times['context'], points[key][2])
        by_tick[key] = row
    context = evaluate_indexed(enrollment, context_points, intervals, timing_mode, task_bound=task_bound)
    combined = evaluate_indexed(enrollment, points, intervals, timing_mode, task_bound=task_bound)
    oracle_rows = []
    paired = Counter()
    for key, (origin, period, count, _) in enrollment.items():
        windows = intervals[key]
        starts = [w[0] for w in windows]
        for i in range(1, count+1):
            tick = origin+i*period
            j = bisect_right(starts, tick)-1
            if j < 0 or tick >= windows[j][1]:
                continue
            true_phase = windows[j][3]
            if true_phase is None:
                continue
            row = by_tick.get((key,tick))
            c, w = (row['context_only_phases'], row['phases']) if row else ([], [])
            pattern = (c == [true_phase], w == [true_phase])
            paired[{(False,False):'neither', (True,False):'only_context',
                    (False,True):'only_context_and_work', (True,True):'both'}[pattern]] += 1
            if true_phase in c and true_phase not in w:
                paired['truth_excluded_by_work'] += 1
            # The known phase is a retrospective reference with no measured delivery time.
            oracle_rows.append({**binding_fields(key), 'tick_ns': tick, 'issued_ns': None,
                                'phases': [true_phase], 'evidence_ids': []})
    return {'context_only': context, 'context_and_work': combined,
            'known_phase_reference': evaluate(roster, oracle_rows, truth, timing_mode='retrospective', task_bound=task_bound),
            'all_known_ticks': len(oracle_rows),
            'paired_correct_singleton': {k:paired[k] for k in ('both','only_context','only_context_and_work','neither')},
            'truth_excluded_by_work': paired['truth_excluded_by_work'],
            'truth_exclusion_fraction_from_adding_work':
                paired['truth_excluded_by_work']/len(oracle_rows) if oracle_rows else None}
