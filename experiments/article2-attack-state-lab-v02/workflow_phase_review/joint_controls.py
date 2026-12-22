"""Prospective /7 matching of two incident phases to ordinary file operations."""
from bisect import bisect_right
from collections import Counter, defaultdict

from .evaluate import binding, natural, require
from .task_changes import continuous_labels


INCIDENT = ('q3', 'q5')


def _strata(controls, labels, membership, groups):
    """Partition the causal queue samples without inspecting predictions or outcomes.

    QueueControls.observe already requires a complete, fresh, single-item census.
    Recheck ownership after the entire sealed stream, including later collisions.
    """
    cells = defaultdict(lambda: {'q0': {}, 'q3': {}, 'q5': {}})
    for key, samples in controls.samples.items():
        epochs = continuous_labels(sorted(labels.get(key, ())))
        require(all(a[1] <= b[0] for a, b in zip(epochs, epochs[1:])), 'overlapping reference intervals')
        starts = [item[0] for item in epochs]
        role = groups[membership[key]]
        seen = {}
        for tick, snapshot, operation, signature in samples:
            sample = snapshot, operation, signature
            require(seen.setdefault(tick, sample) == sample, 'conflicting queue samples at one tick')
            i = bisect_right(starts, tick) - 1
            if i < 0 or controls.owners.get(operation) != {key}:
                continue
            start, end, context, phase, _ = epochs[i]
            code, admitted, remaining = signature
            if (code != 'B' or not natural(admitted) or not natural(remaining)
                    or not 0 < remaining <= admitted or not natural(snapshot)
                    or not start <= snapshot < tick < end):
                continue
            if ((phase == 'q0' and role == 'ordinary_control' and context == 'benign')
                    or (phase in INCIDENT and role == 'autonomous_incident' and context == 'incident')):
                cells[key[3], signature][phase][key, tick] = operation
    return cells


def joint_slots(controls, labels, membership, groups):
    """Return all q0 ticks on shared support once, plus eligible incident slots.

    Each ordinary tick informs both phase-specific risk diagnostics, even in a
    stratum with surplus or insufficient supply. Capacity is checked separately.
    Signatures exclude scope, which is already present in the task key.
    """
    comparable, incidents = {}, {}
    for (_, signature), cell in _strata(controls, labels, membership, groups).items():
        for phase in INCIDENT:
            for slot in cell[phase]:
                incidents[slot] = signature
        if all(cell[p] for p in INCIDENT):
            for slot in cell['q0']:
                comparable[slot] = (INCIDENT, signature)
    return comparable, incidents


def compare_joint(controls, intervals, membership, groups, endpoints):
    """Require q0 supply for every q3 and q5 tick on exactly the same support.

    In a deficient stratum the minimum guaranteed for phase p over maximum
    matchings is min(n_p, max(0, n_0 - n_other)). The sum of the two guaranteed
    minima can be smaller than the joint maximum. No phase gets priority, and
    no ordinary slot can supply two pairs. Only strata containing both incident
    phases can contribute matches. Unrelated ordinary strata are not required.
    """
    labels = defaultdict(list)
    for row in intervals:
        labels[binding(row, task_bound=True)].append(
            (row['start_ns'], row['end_ns'], row['context'], row['phase'], False))
    cells = _strata(controls, labels, membership, groups)
    operations = defaultdict(set)
    observed, guaranteed, outside = Counter(), Counter(), Counter()
    common = missing_phase = deficient = available = capacity = 0
    for cell in cells.values():
        n3, n5 = (len(cell[p]) for p in INCIDENT)
        if not n3 + n5:
            continue
        for phase in INCIDENT:
            observed[phase] += len(cell[phase])
            operations[phase].update(cell[phase].values())
        if not n3 or not n5:
            missing_phase += 1
            for phase in INCIDENT:
                outside[phase] += len(cell[phase])
            continue
        n0 = len(cell['q0'])
        common += int(n0 > 0)
        deficient += int(n0 < n3 + n5)
        available += n0
        capacity += min(n0, n3 + n5)
        operations['q0'].update(cell['q0'].values())
        guaranteed['q3'] += min(n3, max(0, n0 - n5))
        guaranteed['q5'] += min(n5, max(0, n0 - n3))

    reasons, result = [], {}
    for phase in INCIDENT:
        n = endpoints[phase]['known_phase_ticks']
        count, matched = observed[phase], guaranteed[phase]
        require(natural(n) and matched <= count <= n, 'inconsistent observed work denominator')
        if not n:
            reasons.append(phase + ':no_known_ticks')
        elif count < n:
            reasons.append(phase + ':unverified_file_work')
        result[phase] = dict(code='B', known_phase_ticks=n, matched_ticks=matched, unmatched_ticks=n-matched,
                             unverified_work_ticks=n-count, missing_control_ticks=count-matched,
                             missing_counterpart_ticks=outside[phase], eligible_control_ticks=available,
                             incident_operations=len(operations[phase]), control_operations=len(operations['q0']))
    if missing_phase:
        reasons.append('missing_incident_phase_in_stratum')
    if deficient:
        reasons.append('insufficient_disjoint_controls')
    result['summary'] = dict(status='not_evaluable' if reasons else 'matched', reasons=reasons,
                             common_strata=common, missing_phase_strata=missing_phase,
                             insufficient_control_strata=deficient, eligible_control_ticks=available,
                             max_matched_ticks=capacity)
    return result
