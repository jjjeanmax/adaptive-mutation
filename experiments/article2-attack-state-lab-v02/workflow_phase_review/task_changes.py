"""Receiver evidence for changes inside one enrolled task. Never joins across unknown labels."""
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .evaluate import natural
from .task_support import support_blocks


def continuous_labels(intervals):
    """Annotation cuts inside an identical known state are not new deadlines."""
    merged = []
    for start, end, context, phase, confirmed in intervals:
        if (phase is not None and merged and merged[-1][1] == start
                and merged[-1][2:4] == (context, phase)):
            previous = merged[-1]
            merged[-1] = (previous[0], end, context, phase, previous[4])
        else:
            merged.append((start, end, context, phase, confirmed))
    return merged


@dataclass
class Episode:
    start: int
    end: int
    context: str
    phase: str
    ticks: int = 0
    first: dict = field(default_factory=dict)
    counters: Counter = field(default_factory=Counter)

    def observe(self, row, tick, period, outcomes, arrivals, fields, issued=None,
                *, operations=None, key=None):
        self.ticks += 1
        current = outcomes.copy()
        # Preserve the descriptive metric for historical unprofiled rows.
        # Stream records must satisfy the same support checks as the bridge.
        unsupported = (row is not None and ('observer_profile' in row or 'type' in row)
                       and bool(support_blocks(row)))
        for arm, name in fields.items():
            arrived = arrivals[arm]
            if row is None:
                self.counters[arm, 'missing_prediction'] += 1
                continue
            phases = row[name]
            self.counters[arm, 'ambiguous'] += len(phases) > 1
            self.counters[arm, 'empty'] += not phases
            self.counters[arm, 'wrong_singleton'] += len(phases) == 1 and phases != [self.phase]
            self.counters[arm, 'missing_receipt'] += arrived is None
            sent = issued.get(arm) if issued else None
            # A missing receipt cannot rescue a decision already obsolete at issue.
            if (unsupported or not natural(row.get('valid_until_ns'))
                    or (operations is not None and not operations.current(key, tick, row, sent, arrived))
                    or 'input_error' in row or row.get('task_applicability') != 'unverified'
                    or (sent is not None and sent >= tick + period)
                    or (arrived is not None and arrived >= tick + period)):
                current[arm] = 0
            if phases != [self.phase] or arrived is None:
                continue
            self.counters[arm, 'received_after_state_end'] += arrived >= self.end
            if outcomes[arm] != 1:
                continue
            # Delivery may still be timely by the registered service budget when
            # the next tick has already superseded the decision at the consumer.
            if current[arm] != 1:
                self.counters[arm, 'timely_but_not_current'] += 1
                continue
            self.counters[arm, 'current_correct'] += 1
            self.first[arm] = min(self.first.get(arm, arrived), arrived)
        return current


class ChangeSummary:
    def __init__(self, arms):
        self.arms = arms
        self.total = Counter()
        self.by_pair = defaultdict(Counter)
        self.by_group = defaultdict(Counter)
        self.by_phase = defaultdict(Counter)

    def add_task(self, group, episodes):
        previous = None
        for current in episodes:
            for counts in (self.total, self.by_group[group], self.by_phase[current.phase]):
                counts.update(current.counters)
                counts['ticks'] += current.ticks
                counts['states'] += 1
                counts['states_without_tick'] += current.ticks == 0
            if previous and previous.end == current.start and previous.phase != current.phase:
                pair = previous.phase + '->' + current.phase
                for counts in (self.total, self.by_group[group], self.by_pair[pair]):
                    counts['changes'] += 1
                    counts['both_have_ticks'] += bool(previous.ticks and current.ticks)
                    for arm in self.arms:
                        counts[arm, 'both_current'] += arm in previous.first and arm in current.first
                        counts[arm, 'no_new_current'] += arm not in current.first
                        if arm in current.first:
                            delay = current.first[arm] - current.start
                            counts.setdefault((arm, 'delays'), []).append(delay)
            previous = current

    def report(self):
        def summarize(c, ticks=True, changes=True):
            out = {arm: {} for arm in self.arms}
            if ticks:
                out.update({k: c[k] for k in ('ticks', 'states', 'states_without_tick')})
                for arm in self.arms:
                    out[arm].update({k: c[arm, k] for k in (
                        'ambiguous', 'empty', 'wrong_singleton', 'missing_prediction', 'missing_receipt',
                        'received_after_state_end', 'timely_but_not_current', 'current_correct')})
            if changes:
                out.update(changes=c['changes'], both_have_ticks=c['both_have_ticks'])
                for arm in self.arms:
                    out[arm].update(both_current=c[arm, 'both_current'], no_new_current=c[arm, 'no_new_current'],
                                    first_observed_new_delays_ns=sorted(c.get((arm, 'delays'), [])))
            return out

        return {'all': summarize(self.total),
                'per_change': {k: summarize(v, ticks=False) for k, v in sorted(self.by_pair.items())},
                'per_group': {k: summarize(v) for k, v in sorted(self.by_group.items())},
                'per_phase': {k: summarize(v, changes=False) for k, v in sorted(self.by_phase.items())}}
