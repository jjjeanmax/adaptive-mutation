"""Descriptive q0/q3/q5 support on the same queue operation, independent of /6 admission.

After reproducing the sealed stream, call audit_shared_operations(controls, labels,
roster, membership, groups, rows, arrivals, policy, timing) with the local variables
in matched_risk.audit_matched_controls. No rows or arrivals enter support selection.
"""
from collections import Counter, defaultdict

from .delivery_endpoint import ARMS, PHASE_FIELD, accumulate, arm_times, summarize, tick_outcome
from .evaluate import require
from .matched_controls import QueueControls
from .task_changes import Episode, continuous_labels


PHASES = ('q0', 'q3', 'q5')
EXCLUSIONS = ('outside_cohort_role', 'missing_queue_sample', 'nonunique_owner', 'snapshot_outside_phase')


def _slots(controls, labels, roster, membership, groups):
    """Emit each scheduled, known q0/q3/q5 tick once, including unavailable work."""
    for key, (origin, period, count, _) in roster.items():
        group = membership[key]
        samples = {}
        for tick, snapshot, operation, signature in controls.samples.get(key, ()):
            sample = snapshot, operation, signature
            require(samples.setdefault(tick, sample) == sample, 'conflicting queue samples at one tick')
        previous_end = None
        for start, end, context, phase, _ in continuous_labels(sorted(labels.get(key, ()))):
            require(previous_end is None or start >= previous_end, 'overlapping reference intervals')
            previous_end = end
            if phase not in PHASES:
                continue
            first = max(1, (start - origin + period - 1) // period)
            last = min(count, (end - 1 - origin) // period)
            expected = ('ordinary_control', 'benign') if phase == 'q0' else ('autonomous_incident', 'incident')
            for index in range(first, last+1):
                tick = origin + period * index
                reason = sig = operation = None
                if (groups[group], context) != expected:
                    reason = 'outside_cohort_role'
                elif tick not in samples:
                    reason = 'missing_queue_sample'
                else:
                    snapshot, operation, signature = samples[tick]
                    if controls.owners.get(operation) != {key}:
                        reason = 'nonunique_owner'
                    elif not start <= snapshot < tick < end:
                        reason = 'snapshot_outside_phase'
                    else:
                        # Keep the actual code. Both incident phases may concern the same file.
                        sig = (key[3], *signature)
                yield group, key, tick, (start, end, context, phase), sig, operation, reason


def _measure(row, key, tick, episode, period, arrivals, policy, timing, audit=None):
    """Use the registered deadline and the original paired receipt, including missing output."""
    issue = (arm_times(row, policy['layout']) if row is not None and timing == 'live'
             else dict.fromkeys(ARMS))
    received = {a: arrivals.get((key, tick, a)) for a in ARMS}
    limit = tick + policy['deadline_ns']
    outcomes = {a: tick_outcome(row, a, issue[a], received[a], episode.phase, limit, episode.end)
                for a in ARMS}
    current = episode.observe(row, tick, period, outcomes, received, PHASE_FIELD, issue,
                              operations=audit, key=key)
    c = Counter()
    accumulate(c, row, episode.phase, outcomes, received, policy['layout'] == 'paired_envelope', current)
    c.update(episode.counters)
    for a in ARMS:
        c[a, 'after_deadline'] = int(received[a] is not None and received[a] > limit)
    return c


def _report(c, operations, policy):
    risk = summarize(c, policy['max_exclusion_risk'], strict_stream=True)
    for arm in ARMS:
        risk[arm].update(wrong_singletons=c[arm, 'wrong_singleton'], ambiguous=c[arm, 'ambiguous'],
                         empty_sets=c[arm, 'empty'], missing_receipts_for_predictions=c[arm, 'missing_receipt'],
                         received_after_deadline=c[arm, 'after_deadline'],
                         timely_but_not_current=c[arm, 'timely_but_not_current'])
    require(c['total'] == c['eligible'] + sum(c[r] for r in EXCLUSIONS)
            and c['known'] <= c['eligible'], 'inconsistent overlap denominator')
    return dict(known_phase_ticks=c['total'], unavailable={r:c[r] for r in EXCLUSIONS},
                eligible_ticks=c['eligible'], eligible_operations=len(operations['eligible']),
                outside_common_support=c['eligible'] - c['known'],
                common_support_ticks=c['known'], common_support_operations=len(operations['common']),
                outcomes_on_common_support=risk)


def audit_shared_operations(controls: QueueControls, labels, roster, membership, groups,
                            rows, arrivals, policy, timing, *, audit=None):
    """Count maximal disjoint triples of ticks, not independent tasks or incidents.

    Within an exact signature any q0, q3 and q5 slots can be joined. One triple
    consumes one distinct tick of each phase. Groups form a partition for reporting,
    not additional pools of controls. Outcomes include surplus ticks on shared support.
    """
    cells = defaultdict(Counter)
    totals, operations = defaultdict(Counter), defaultdict(lambda: defaultdict(set))
    eligible = []
    for group, key, tick, episode, signature, op, reason in _slots(
            controls, labels, roster, membership, groups):
        phase = episode[3]
        for tag in ((None, phase), (group, phase)):
            totals[tag]['total'] += 1
            if reason:
                totals[tag][reason] += 1
            else:
                totals[tag]['eligible'] += 1
                operations[tag]['eligible'].add(op)
        if reason is None:
            cells[signature][phase] += 1
            eligible.append((signature, group, key, tick, episode, op))

    # A tick has one signature. The pointwise minimum is attainable in each cell,
    # and adding those minima never spends a control in two groups.
    capacity = {sig: min(c[p] for p in PHASES) for sig, c in cells.items()}
    for sig, group, key, tick, episode, op in eligible:
        if not capacity[sig]:
            continue
        phase = episode[3]
        values = _measure(rows.get((key, tick)), key, tick, Episode(*episode),
                          roster[key][1], arrivals, policy, timing, audit)
        for tag in ((None, phase), (group, phase)):
            totals[tag].update(values)
            operations[tag]['common'].add(op)

    def partition(group):
        return {p:_report(totals[group,p], operations[group,p], policy) for p in PHASES}

    per_phase = partition(None)
    by_group = {g:dict(role=groups[g], per_phase=partition(g)) for g in groups}
    maximum = sum(capacity.values())
    for p, summary in per_phase.items():
        require(maximum <= summary['common_support_ticks'] == sum(
            r['per_phase'][p]['common_support_ticks'] for r in by_group.values()), 'shared tick reused')
    return dict(affects_gate_verdict=False, signature=['scope','code','admitted','remaining'],
                unit='scheduled_task_tick', eligible_signatures=len(cells),
                common_signatures=sum(n > 0 for n in capacity.values()),
                max_disjoint_triples=maximum, per_phase=per_phase, by_group=by_group,
                scope='Pooled across eligible groups with exact scope token and queue signature. '
                      'Outcomes include every eligible tick in a signature shared by all three phases. '
                      'No selection by delivery or correctness. No claim of independent tasks or shared intent.')
