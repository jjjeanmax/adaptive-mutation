"""Within-task incident transition coverage on the sealed consumer timeline."""
from collections import defaultdict
from itertools import pairwise

from .delivery_endpoint import ARMS, PHASE_FIELD, arm_times, receiver_index, tick_outcome
from .evaluate import binding
from .task_changes import Episode, continuous_labels


def _side(interval, key, grid, rows, arrivals, deadline, timing, operations=None):
    start, end, context, phase, confirmed = interval
    origin, period, count, _ = grid
    first = max(1, (start - origin + period - 1) // period)
    last = min(count, (end - 1 - origin) // period)
    episode = Episode(start, end, context, phase)
    final = dict.fromkeys(ARMS, 0)
    for index in range(first, last + 1):
        tick = origin + index * period
        row = rows.get((key, tick))
        issued = (arm_times(row, 'paired_envelope') if row is not None and timing == 'live'
                  else dict.fromkeys(ARMS))
        received = {arm: arrivals.get((key, tick, arm)) for arm in ARMS}
        outcome = {arm: tick_outcome(row, arm, issued[arm], received[arm], phase, tick + deadline, end)
                   for arm in ARMS}
        # Apply exactly the same live support, expiry and next-tick rules as /2.
        final = episode.observe(row, tick, period, outcome, received, PHASE_FIELD, issued,
                                operations=operations, key=key)
    return episode, final, confirmed


def _empty():
    return dict(transitions=0, both_have_ticks=0, onset_confirmed=0,
                **{arm: dict(previous_current=0, new_current=0, both_current=0,
                             first_new_delays_ns=[], confirmed=0) for arm in ARMS})


def _add(stats, before, after, max_delay):
    previous, final, _ = before
    current, _, onset = after
    stats['transitions'] += 1
    stats['both_have_ticks'] += int(previous.ticks > 0 and current.ticks > 0)
    stats['onset_confirmed'] += int(onset)
    for arm in ARMS:
        counts = stats[arm]
        # An earlier success cannot stand in for the last scheduled old tick.
        known_previous = final[arm] == 1
        known_new = arm in current.first
        counts['previous_current'] += int(known_previous)
        counts['new_current'] += int(known_new)
        counts['both_current'] += int(known_previous and known_new)
        if known_new and onset:
            delay = current.first[arm] - current.start
            counts['first_new_delays_ns'].append(delay)
            counts['confirmed'] += int(known_previous and delay <= max_delay)


def transition_report(annotated, roster, membership, groups, records, truth, policy,
                      receiver, timing, max_delay, *, operations=None):
    """Count every adjacent incident change, including unsampled or unconfirmed ones.

    Called after full interval and primary onset validation by the external gate.
    Never compare timestamps across tasks. The registered group is a reporting
    unit, not an alternative way of identifying the currently executing task.
    """
    rows = {(binding(row, task_bound=True), row['tick_ns']): row for row in records}
    arrivals = receiver_index(receiver, policy, rows, truth, timing, task_bound=True, strict_stream=True)
    total = _empty()
    by_group, by_change = defaultdict(_empty), defaultdict(_empty)
    for key, entries in annotated.items():
        group = membership[key]
        if groups[group] != 'autonomous_incident':
            continue
        states = (_side(interval, key, roster[key], rows, arrivals, policy['deadline_ns'], timing, operations)
                  if interval[2] == 'incident' and interval[3] not in (None, 'q0') else None
                  for interval in continuous_labels(sorted(entries)))
        for before, after in pairwise(states):
            if before is None or after is None:
                continue
            left, right = before[0], after[0]
            if left.end != right.start or left.phase == right.phase:
                continue
            change = left.phase + '->' + right.phase
            for stats in (total, by_group[group], by_change[change]):
                _add(stats, before, after, max_delay)
    for stats in (total, *by_group.values(), *by_change.values()):
        for arm in ARMS:
            stats[arm]['first_new_delays_ns'].sort()
    return dict(max_transition_delay_ns=max_delay, all=total,
                per_group=dict(by_group), per_change=dict(by_change))
