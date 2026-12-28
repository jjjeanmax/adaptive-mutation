"""Descriptive first correct receipt and use on sealed /10 intervals only."""
from bisect import bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass

from . import task_assignment
from .evaluate import PHASES, binding, natural
from .task_changes import continuous_labels
from .task_support import support_blocks


def matches_operation(row, version, op):
    claim = row.get('operation_binding')
    return (task_assignment.verified(row)
            and claim['operation_version'] == version and claim['operation_id'] == op['token']
            and claim['context_sha256'] == op['context'] and claim['asof_ns'] == op['start']
            and claim['evidence_id'] == op['ref'])


@dataclass
class _First:
    ticks: int = 0
    active_ticks: int = 0
    received: int | None = None
    used: int | None = None

    def include(self, other):
        self.active_ticks += other.active_ticks
        for field in ('received', 'used'):
            old, new = getattr(self, field), getattr(other, field)
            if new is not None and (old is None or new < old):
                setattr(self, field, new)


def _count(cell, first, start, budget, *, missing_version=False, missing_window=False):
    cell['episodes'] += 1
    cell['without_tick'] += not first.ticks
    cell['without_active_tick'] += not first.active_ticks
    cell['without_version'] += missing_version
    cell['missing_window'] += missing_window
    cell['unconfirmed_start'] += start is None
    for field in ('received', 'used'):
        when = getattr(first, field)
        if when is None or start is None:
            continue
        delay = when - start
        if delay >= budget:
            cell[field + '_outside_budget'] += 1
            continue
        cell[field + '_in_time'] += 1
        cell[field + '_delay_sum_ns'] += delay
        cell[field + '_delay_max_ns'] = max(cell[field + '_delay_max_ns'], delay)


def _summary(cell):
    result = {k: cell[k] for k in ('episodes', 'without_tick', 'without_active_tick',
                                   'without_version', 'missing_window', 'unconfirmed_start')}
    for field in ('received', 'used'):
        result[field] = dict(
            timely_correct=cell[field + '_in_time'],
            correct_outside_budget=cell[field + '_outside_budget'],
            timely_delay_sum_ns=cell[field + '_delay_sum_ns'],
            timely_delay_max_ns=cell.get(field + '_delay_max_ns'))
    return result


def _ticks(grid, begin, end):
    origin, period, count, _ = grid
    lo = max(1, (begin - origin + period - 1) // period)
    hi = min(count, (end - origin - 1) // period)
    return range(origin + lo * period, origin + (hi + 1) * period, period)


def _observe(slot, phase, limit, version, op, predictions, receipts, uses, withheld, lost):
    """The operation window and the version both cover this tick.

    The receipt needs no consumer record. A use requires this very receipt
    and must separately retain support until the consumer's decision.
    """
    first = _First(active_ticks=1)
    row, receipt = predictions.get(slot), receipts.get(slot)
    if (row is None or receipt is None or slot in withheld or row['phases'] != [phase]
            or not natural(row.get('valid_until_ns')) or support_blocks(row)
            or not matches_operation(row, version, op)):
        return first
    limit = min(limit, row['valid_until_ns'])
    if not slot[1] <= row['issued_ns'] <= receipt['received_ns'] < limit:
        return first
    first.received = receipt['received_ns']
    record = uses.get(slot)
    if (record and record['outcome'] == 'used' and slot not in lost
            and record['operation_version'] == version and record['operation_id'] == op['token']
            and first.received < record['consumer_ns'] < limit):
        first.used = record['consumer_ns']
    return first


def episode_report(grids, truth, timeline, versions, predictions, receipts, uses, windows,
                   deadline, budget, withheld, lost):
    """Retain the whole phase deadline even when its operation changes.

    A second denominator splits at registrations to measure each version.
    Neither table changes the pre-registered acceptance tests.
    """
    labels = defaultdict(list)
    for row in truth['intervals']:
        if row['phase'] is not None and row['context'] != 'unknown':
            labels[binding(row, task_bound=True)].append((
                row['start_ns'], row['end_ns'], row['context'], row['phase'],
                row.get('onset_confirmed', False)))
    phases, parts = defaultdict(Counter), defaultdict(Counter)
    for key, grid in grids.items():
        starts = timeline[key]
        for begin, end, _, phase, confirmed in continuous_labels(sorted(labels[key])):
            whole = _First(ticks=len(_ticks(grid, begin, end)))
            missing = False
            found = False
            for version in range(max(1, bisect_right(starts, begin)), len(starts) + 1):
                op = versions[key, version]
                if op['start'] >= end:
                    break
                left, right = max(begin, op['start']), min(end, op['end'])
                if left >= right:
                    continue
                found = True
                window = windows.get((key, version))
                missing |= window is None
                start = None
                first = _First(ticks=len(_ticks(grid, left, right)))
                if window is not None:
                    active, stop = max(left, window[0]), min(right, window[1])
                    # The lifetime record proves a new joint start only if
                    # it begins inside the label. Never impute a phase onset.
                    if active < stop and (confirmed or window[0] >= begin):
                        start = active
                    for tick in _ticks(grid, active, stop):
                        limit = min(stop, tick + grid[1], tick + deadline)
                        observation = _observe((key, tick), phase, limit, version, op,
                                               predictions, receipts, uses, withheld, lost)
                        first.include(observation)
                _count(parts[phase], first, start, budget, missing_window=window is None)
                whole.include(first)
            if not found:
                # Retain an unregistered episode as one unsuccessful unit.
                _count(parts[phase], whole, None, budget, missing_version=True)
            _count(phases[phase], whole, begin if confirmed else None, budget,
                   missing_version=not found, missing_window=missing)

    def table(cells):
        total = Counter()
        for cell in cells.values():
            for name, value in cell.items():
                if name.endswith('_max_ns'):
                    total[name] = max(total[name], value)
                else:
                    total[name] += value
        return dict(all=_summary(total),
                    per_phase={p: _summary(cells[p]) for p in PHASES})

    return dict(affects_verdict=False, budget_ns=budget, phase=table(phases),
                operation_phase=table(parts))
