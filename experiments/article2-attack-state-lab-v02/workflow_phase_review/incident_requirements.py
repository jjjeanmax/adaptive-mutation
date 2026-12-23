"""Additional prospective /9 checks on the already sealed combined-arm counts.

Membership, provenance and reference context are verified by external_gate.
This module receives no task records, predictions or independent annotations.
"""
from typing import NamedTuple

from .evaluate import PHASES, natural, require
from .matched_risk import MAX_EXCLUSION, MIN_CURRENT


class Counts(NamedTuple):
    n: int
    receipts: int
    current: int
    possible: int
    excluded: int
    risk_upper: int

    def checked(self):
        require(all(natural(x) for x in self) and self.current <= self.receipts <= self.n
                and self.current <= self.possible <= self.n
                and self.excluded <= self.risk_upper <= self.n,
                'invalid combined count bounds')
        return self

    def minus(self, other):
        # Both endpoints of each interval count events on disjoint ticks.
        # The difference of their lower (upper) counts is itself a lower
        # (upper) count on the remainder, including missed deliveries.
        return Counts(*(a - b for a, b in zip(self, other))).checked()


def _counts(row):
    arm = row.get('combined', row)
    return Counts(row['known_phase_ticks'], arm['receipts_known'],
                  *arm['current_correct_count_bounds'], *arm['truth_exclusion_count_bounds']).checked()


def _total(cells):
    return Counts(*(sum(x[i] for x in cells) for i in range(len(Counts._fields))))


def _transition(row):
    n, confirmed = row['transitions'], row['combined']['confirmed']
    require(natural(n) and natural(confirmed) and confirmed <= n, 'invalid transition counts')
    return n, confirmed


def assess(endpoint, plan, matched_risk, incident_transitions, *, require_use=False):
    """Return additional reasons and anonymous cell counts, without changing the input.

    Use after global checks. A group can contain ordinary ticks alongside
    incident ticks. The former must pass as a separate q0 cell. Shared ordinary
    controls are assessed per relevant incident and never summed into a sample.
    """
    missing, failed, unresolved = [], [], []
    summary = dict(incident_groups=0, control_groups=0, incident_phase_cells=0,
                   ordinary_cells=0, same_scope_cells=0, transition_groups=0,
                   unknown_phase_ticks=0)
    if require_use:
        summary['same_use_cells'] = 0

    def result():
        for label, reasons in (('failed_cells', failed), ('unresolved_cells', unresolved),
                               ('missing_cells', missing)):
            summary[label] = len({s.rsplit(':', 1)[0] for s in reasons})
        return dict(missing=missing, failed=failed, unresolved=unresolved, summary=summary)

    def check(name, counts):
        if not counts.n:
            missing.append(name + ':no_known_ticks')
            return
        if not counts.receipts:
            missing.append(name + ':no_receiver_evidence')
        target = counts.n * MIN_CURRENT[0]
        limit = counts.n * MAX_EXCLUSION[0]
        if counts.possible * MIN_CURRENT[1] < target:
            failed.append(name + ':current_correct')
        elif counts.current * MIN_CURRENT[1] < target:
            unresolved.append(name + ':current_correct')
        if counts.excluded * MAX_EXCLUSION[1] > limit:
            failed.append(name + ':truth_exclusion')
        elif counts.risk_upper * MAX_EXCLUSION[1] > limit:
            unresolved.append(name + ':truth_exclusion')

    if not endpoint.get('per_group'):
        missing.append('groups:no_group_audit')
    if not matched_risk or not matched_risk.get('per_incident'):
        missing.append('groups:no_incident_audit')
    if not incident_transitions or 'per_group' not in incident_transitions:
        missing.append('groups:no_transition_audit')
    if missing:
        return result()

    try:
        groups = endpoint['per_group']
        incidents = matched_risk['per_incident']
        changes = incident_transitions['per_group']
        if not (changes.keys() <= incidents.keys() <= groups.keys()):
            missing.append('groups:foreign_group')
            return result()
        require(tuple(plan['min_timely_singleton_fraction']) == MIN_CURRENT
                and tuple(plan['max_truth_exclusion_fraction']) == MAX_EXCLUSION,
                'unexpected per-group criteria')
        num, den = plan['min_confirmed_transition_fraction']
        require(natural(num) and natural(den) and 0 < num <= den
                and incident_transitions['max_transition_delay_ns'] == plan['max_transition_delay_ns'],
                'inconsistent transition criterion')
        cells = {p: [] for p in PHASES}
        transition_count = confirmed_count = 0
        for group in sorted(groups):
            entry = groups[group]
            unknown = entry['unknown_phase_ticks']
            require(natural(unknown), 'invalid unknown tick count')
            summary['unknown_phase_ticks'] += unknown
            counts = _counts(entry)
            if group not in incidents:
                summary['control_groups'] += 1
                label = 'control:' + str(summary['control_groups'])
                ordinary = counts
            else:
                summary['incident_groups'] += 1
                label = 'incident:' + str(summary['incident_groups'])
                report = incidents[group]
                phase_counts = {p: _counts(report['per_phase'][p]) for p in PHASES[1:]}
                observed = _counts(report['all'])
                require(_total(list(phase_counts.values())) == observed, 'inconsistent incident total')
                if not observed.n:
                    missing.append(label + ':no_incident_ticks')
                ordinary = counts.minus(observed)
                for phase, observed_phase in phase_counts.items():
                    if not observed_phase.n:
                        continue
                    summary['incident_phase_cells'] += 1
                    cells[phase].append(observed_phase)
                    check(label + ':' + phase, observed_phase)
                    if phase in ('q3', 'q5'):
                        for level in (('same_scope','same_use') if require_use else ('same_scope',)):
                            summary[level+'_cells'] += 1
                            name = label + ':' + level + '_q0:' + phase
                            scope = report[level+'_q0'][phase]
                            pool = _counts(scope)
                            if (scope['incident_ticks'] != observed_phase.n
                                    or scope['eligible_incident_ticks'] != observed_phase.n
                                    or scope['matched_incident_ticks'] != observed_phase.n
                                    or scope['unmatched_incident_ticks'] or pool.n < observed_phase.n):
                                missing.append(name + ':incomplete_matching')
                            check(name, pool)
                if group in changes:
                    n, confirmed = _transition(changes[group])
                    transition_count += n
                    confirmed_count += confirmed
                    if n:
                        summary['transition_groups'] += 1
                        if confirmed * den < n * num:
                            failed.append(label + ':transitions:confirmed')
            if ordinary.n or group not in incidents:
                summary['ordinary_cells'] += 1
                cells['q0'].append(ordinary)
                check(label + ':q0', ordinary)

        # Check that every independently labelled tick entered exactly one
        # non-overlapping group/phase cell, irrespective of matching eligibility.
        for phase in PHASES:
            if _total(cells[phase]) != _counts(endpoint['per_phase'][phase]):
                missing.append('groups:' + phase + ':inconsistent_counts')
        if summary['unknown_phase_ticks'] != endpoint['all']['unknown_phase_ticks']:
            missing.append('groups:inconsistent_unknown_ticks')
        if (transition_count, confirmed_count) != _transition(incident_transitions['all']):
            missing.append('groups:inconsistent_transitions')
    except (KeyError, AttributeError, ValueError, TypeError):
        # Missing fields and invalid denominators cannot confer eligibility.
        missing.append('groups:invalid_group_audit')
    return result()
