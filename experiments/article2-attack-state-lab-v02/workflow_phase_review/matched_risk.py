"""Descriptive /5 endpoints and registered /6 and /7 controls after a sealed replay."""
from bisect import bisect_right
from collections import Counter, defaultdict

from .delivery_endpoint import ARMS, PHASE_FIELD, arm_times, receiver_index, tick_outcome
from .evaluate import PHASES, binding, ratio
from .matched_controls import WORK_PHASES
from .joint_controls import joint_slots
from .secondary_controls import audit_use
from .shared_operations import audit_shared_operations
from .task_changes import Episode, continuous_labels


MIN_CURRENT = (4, 5)
MAX_EXCLUSION = (1, 20)


def _summary(counts):
    n = counts['ticks']
    good = counts['current']
    possible = good + counts['unresolved']
    excluded = counts['excluded']
    risk_upper = excluded + counts['missing']
    minimum = n * MIN_CURRENT[0]
    maximum = n * MAX_EXCLUSION[0]
    if not n or not counts['received']:
        status = 'not_evaluable'
    elif possible * MIN_CURRENT[1] < minimum or excluded * MAX_EXCLUSION[1] > maximum:
        status = 'criteria_not_met'
    elif good * MIN_CURRENT[1] >= minimum and risk_upper * MAX_EXCLUSION[1] <= maximum:
        status = 'meets_targets'
    else:
        status = 'not_evaluable'
    return dict(status=status, known_phase_ticks=n, receipts_known=counts['received'],
                missing_predictions_known=counts['missing'], wrong_singletons=counts['wrong'],
                ambiguous=counts['ambiguous'], empty_sets=counts['empty'],
                current_correct_count_bounds=[good, possible],
                current_correct_fraction_bounds=[ratio(good, n), ratio(possible, n)],
                truth_exclusion_count_bounds=[excluded, risk_upper],
                truth_exclusion_fraction_bounds=[ratio(excluded, n), ratio(risk_upper, n)])


def _comparable(controls, labels, membership, groups):
    """Use all ordinary ticks on common support. Never pick pairs by outcome."""
    demand = defaultdict(set)
    candidates = {}
    incident_slots = {}
    for key, samples in controls.samples.items():
        epochs = labels.get(key, [])
        starts = [item[0] for item in epochs]
        role = groups[membership[key]]
        for tick, snapshot, operation, signature in samples:
            i = bisect_right(starts, tick) - 1
            if i < 0 or controls.owners.get(operation) != {key}:
                continue
            start, end, context, phase, _ = epochs[i]
            if not start <= snapshot < tick < end:
                continue
            if role == 'ordinary_control' and context == 'benign' and phase == 'q0':
                candidates[key, tick] = signature
            elif (role == 'autonomous_incident' and context == 'incident'
                  and WORK_PHASES.get(phase) == signature[0]):
                demand[signature].add((membership[key],phase,key[3]))
                incident_slots[key,tick] = signature
    comparable = {}
    for slot, sig in candidates.items():
        if sig not in demand:
            continue
        # A and B have disjoint support. Each global control counts just once.
        matches = demand[sig]
        comparable[slot] = (next(iter(matches))[1], sig, matches)
    return comparable, incident_slots


class IncidentUse:
    """Keep distinct incident needs and all ordinary units on their exact support.

    The global disjoint matching remains mandatory. A control on common
    support can inform two incident-specific risks but never doubles either
    denominator. No matching on prediction, delivery or reference outcome.
    """
    def __init__(self):
        self.need = defaultdict(Counter)
        self.ordinary = defaultdict(Counter)

    def add(self, group, phase, pattern, values):
        if phase=='q0':
            self.ordinary[pattern].update(values)
        elif phase in WORK_PHASES:
            self.need[group,phase][pattern] += 1

    def pool(self, group, phase):
        outcomes = Counter()
        demand = self.need[group,phase]
        matched = 0
        for pattern,n in demand.items():
            controls = self.ordinary[pattern]
            outcomes.update(controls)
            matched += min(n,controls['ticks'])
        return outcomes, sum(demand.values()), matched

    def report(self, group, counts):
        result = {}
        for p in WORK_PHASES:
            total = counts[p]['ticks']
            if total:
                values, eligible, matched = self.pool(group,p)
                result[p] = dict(_summary(values), incident_ticks=total,
                                 eligible_incident_ticks=eligible, matched_incident_ticks=matched,
                                 unmatched_incident_ticks=total-matched)
        return result


class ScopeComparison:
    """Same published scope token, code, initial depth and remaining units.

    An ordinary tick can be eligible for multiple incidents, but only once per
    incident. This never contributes additional samples to the registered gate.
    """
    def __init__(self):
        self.demand = defaultdict(Counter)
        self.supply = defaultdict(Counter)
        self.outcomes = defaultdict(Counter)

    def incident(self, group, phase, scope, signature):
        self.demand[group,phase][scope,signature] += 1

    def ordinary(self, scope, comparison, values):
        phase, signature, matches = comparison
        for group, target, resource in matches:
            if target == phase and scope == resource:
                self.supply[group,phase][scope,signature] += 1
                self.outcomes[group,phase].update(values)

    def report(self, group, counts, *, joint_outcomes=None):
        result = {}
        for phase in WORK_PHASES:
            key = group,phase
            needed, supplied = self.demand[key], self.supply[key]
            outcomes = self.outcomes[key]
            if joint_outcomes is not None:
                # Count a stratum's full ordinary pool once per relevant
                # incident/phase, independent of how many demands it contains.
                supplied = Counter()
                outcomes = Counter()
                for sig in needed:
                    values = joint_outcomes.get(sig, {})
                    outcomes.update(values)
                    supplied[sig] = values.get('ticks', 0)
                # Guaranteed local coverage under every maximum pairing. The
                # registered global capacity is computed in compare_joint.
                other = 'q5' if phase == 'q3' else 'q3'
                supplied = supplied - self.demand[group,other]
            covered = sum((needed & supplied).values())
            total = counts[phase]['ticks']
            result[phase] = dict(_summary(outcomes),
                                 incident_ticks=total, eligible_incident_ticks=sum(needed.values()),
                                 matched_incident_ticks=covered, unmatched_incident_ticks=total-covered)
        return result


def audit_matched_controls(controls, annotated, roster, membership, groups, records, truth,
                           policy, receiver, timing, matching, *, joint=False, operations=None):
    """Report combined-arm errors by incident, phase and comparable q0 operations.

    Called after input validation and reproduction. A control matches on the full
    queue signature (code, admitted, remaining) at the scheduled tick. All such
    controls count once, including surplus controls and missing predictions.
    The gate's separate one-to-one matching remains the coverage requirement.
    In /7 the same scope must support both incident phases. Each eligible
    ordinary tick enters both subgroup diagnostics and the pooled risk once.
    """
    rows = {(binding(r, task_bound=True), r['tick_ns']): r for r in records}
    arrivals = receiver_index(receiver, policy, rows, truth, timing, task_bound=True, strict_stream=True)
    labels = {key: continuous_labels(sorted(values)) for key, values in annotated.items()}
    select = joint_slots if joint else _comparable
    comparable, incident_slots = select(controls, labels, membership, groups)
    if joint:
        use_slots, use_report = audit_use(controls, comparable, incident_slots, membership, groups, labels)
        use_counts = defaultdict(Counter)
    joint_outcomes = defaultdict(Counter) if joint else None
    exact = IncidentUse() if joint and operations is not None else None
    scoped = ScopeComparison()
    phases = defaultdict(Counter)
    incidents = defaultdict(lambda: defaultdict(Counter))
    ordinary = defaultdict(Counter)
    for key, intervals in labels.items():
        origin, period, count, _ = roster[key]
        group = membership[key]
        for start, end, context, phase, _ in intervals:
            if phase is None:
                continue
            episode = Episode(start, end, context, phase)
            first = max(1, (start - origin + period - 1) // period)
            last = min(count, (end - 1 - origin) // period)
            for index in range(first, last + 1):
                tick = origin + index * period
                row = rows.get((key, tick))
                issued = (arm_times(row, policy['layout']) if row is not None and timing == 'live'
                          else dict.fromkeys(ARMS))
                received = {a: arrivals.get((key, tick, a)) for a in ARMS}
                outcomes = {a: tick_outcome(row, a, issued[a], received[a], phase,
                                            tick + policy['deadline_ns'], end) for a in ARMS}
                current = episode.observe(row, tick, period, outcomes, received, PHASE_FIELD, issued,
                                          operations=operations, key=key)['combined']
                prediction = row['phases'] if row is not None else []
                values = dict(ticks=1, received=received['combined'] is not None,
                              current=current == 1, unresolved=current < 0, missing=row is None,
                              wrong=len(prediction) == 1 and prediction != [phase],
                              ambiguous=len(prediction) > 1, empty=row is not None and not prediction,
                              excluded=row is not None and phase not in prediction)
                # Counter.update on its first dictionary preserves booleans.
                # A one-tick cell must still export integer counts in JSON.
                values = {k:int(v) for k,v in values.items()}
                if operations is not None:
                    operations.observe(key, tick, phase, row, issued['combined'], received['combined'], values)
                phases[phase].update(values)
                if groups[group] == 'autonomous_incident' and context == 'incident' and phase != 'q0':
                    incidents[group][phase].update(values)
                    incidents[group]['all'].update(values)
                if (key, tick) in incident_slots:
                    scoped.incident(group, phase, key[3], incident_slots[key,tick])
                if exact is not None:
                    slot = key,tick
                    pattern = controls.uses.get(slot)
                    signature = (comparable[slot][1] if slot in comparable else incident_slots.get(slot))
                    if signature and pattern:
                        exact.add(group,phase,(key[3],signature,pattern),values)
                if (key, tick) in comparable:
                    comparison = comparable[key, tick]
                    ordinary['all'].update(values)
                    if joint:
                        for label in use_slots.get((key,tick), ()):
                            use_counts[label].update(values)
                        covered, signature = comparison
                        joint_outcomes[key[3], signature].update(values)
                        for target in covered:
                            ordinary[target].update(values)
                    else:
                        ordinary[comparison[0]].update(values)
                        scoped.ordinary(key[3], comparison, values)

    per_phase = {p: _summary(phases[p]) for p in PHASES}
    per_incident = {g: dict(all=_summary(incidents[g]['all']),
                            same_scope_q0=scoped.report(g, incidents[g], joint_outcomes=joint_outcomes),
                            per_phase={p: _summary(incidents[g][p]) for p in PHASES if p != 'q0'})
                    for g, role in groups.items() if role == 'autonomous_incident'}
    if exact is not None:
        for group, entry in per_incident.items():
            entry['same_use_q0'] = exact.report(group, incidents[group])
    controls_by_phase = {p: dict(_summary(ordinary[p]), code=matching[p]['code'] if joint else code,
                                 matched_incident_ticks=matching[p]['matched_ticks'],
                                 unmatched_incident_ticks=matching[p]['unmatched_ticks'])
                         for p, code in WORK_PHASES.items()}
    matched = dict(all=_summary(ordinary['all']), by_incident_phase=controls_by_phase)
    targets = [*per_phase.values(), matched['all'], *controls_by_phase.values()]
    if joint:
        use_report['ordinary_by_phase'] = {p:_summary(use_counts[p]) for p in WORK_PHASES}
        matched['same_secondary_use'] = use_report
        targets.extend(use_report['ordinary_by_phase'].values())
    if ((joint and matching['summary']['status'] != 'matched')
            or any(s['status'] == 'not_evaluable' for s in targets)
            or any(s['unmatched_incident_ticks'] for s in controls_by_phase.values())):
        status = 'not_evaluable'
    elif any(s['status'] == 'criteria_not_met' for s in targets):
        status = 'criteria_not_met'
    else:
        status = 'meets_targets'
    return dict(status=status, scope='descriptive_combined_arm_only', affects_gate_verdict=False,
                min_current_correct_fraction=list(MIN_CURRENT), max_truth_exclusion_fraction=list(MAX_EXCLUSION),
                per_phase=per_phase, per_incident=per_incident, matched_q0=matched,
                shared_operations=audit_shared_operations(controls, labels, roster, membership, groups,
                                                          rows, arrivals, policy, timing, audit=operations),
                same_scope_diagnostic=dict(affects_gate_verdict=False,
                    scope_field='binding[3]', shared_controls_across_incidents=True))
