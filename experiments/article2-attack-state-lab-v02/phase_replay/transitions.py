"""Retrospective transition counts at window ends, not measured delivery times."""
from bisect import bisect_left, bisect_right
from collections import Counter
from decimal import Decimal
from math import isfinite
from numbers import Integral, Real
from statistics import median


def _state(q, limit):
    if isinstance(q, bool) or not isinstance(q, Integral) or not 0 <= q <= limit:
        raise ValueError('invalid phase or call')
    return int(q)


def _time(t):
    if isinstance(t, bool) or not isinstance(t, Real) or not isfinite(t) or t < 0:
        raise ValueError('invalid time')
    return float(t)


def summarize(rows):
    """Pool runs without joining their boundaries. A call of 6 never hits.

    The label at end is the last state strictly before it. A transition at
    end belongs to the next window. For first-hit latency require an answer
    strictly before the next observed change. Include the last window end
    for censored phases, with separate counts strictly before the horizon.
    Paired accuracy requires a preceding window and one change in the current
    window. A change to or from unknown counts as a change of output.
    """
    out = dict(transitions=0, transition_correct=0, no_previous=0,
               eligible_pairs=0, correct_pairs=0, already_predicted=0,
               hits=0, missed=0, without_opportunity=0, with_next=0,
               hits_with_next=0, hits_before_horizon=0, hits_250ms=0,
               held_250ms=0, lost_after_hit=0, misses_before_hit=0,
               misses_after_hit=0, stable_pairs=0, stable_changes=0,
               unknown_calls=0)
    delays, lags = [], Counter()
    for truth, ends, calls in rows:
        ends = list(map(_time, ends))
        calls = [_state(q, 6) for q in calls]
        if (len(calls) != len(ends) or not ends or not ends[0]
                or any(a >= b for a, b in zip(ends, ends[1:]))):
            raise ValueError('one call per increasing window end required')
        timeline = sorted(((_time(x['time_s']), _state(x['state'], 5)) for x in truth),
                          key=lambda pair: pair[0])
        if not timeline or timeline[0][0] >= ends[0]:
            raise ValueError('reference state missing at first window end')
        changes = [(t, prev, q) for (_, prev), (t, q) in zip(timeline, timeline[1:])
                   if prev != q and t < ends[-1]]
        windows = [bisect_right(ends, t) for t, _, _ in changes]
        multiplicity = Counter(windows)
        out['unknown_calls'] += calls.count(6)
        for i in range(1, len(ends)):
            if not multiplicity[i]:
                out['stable_pairs'] += 1
                out['stable_changes'] += int(calls[i-1] != calls[i])
        for j, (onset, prev, q) in enumerate(changes):
            i = windows[j]
            has_next = j+1 < len(changes)
            stop = bisect_left(ends, changes[j+1][0]) if has_next else len(ends)
            out['transitions'] += 1
            out['with_next'] += int(has_next)
            out['no_previous'] += int(i == 0)
            if multiplicity[i] == 1:
                out['transition_correct'] += int(calls[i] == q)
                if i:
                    out['eligible_pairs'] += 1
                    out['correct_pairs'] += int(calls[i-1] == prev and calls[i] == q)
                    out['already_predicted'] += int(calls[i-1] == calls[i] == q)
            first = next((k for k in range(i, stop) if calls[k] == q), stop)
            out['misses_before_hit'] += first-i
            if first == stop:
                out['missed'] += 1
                out['without_opportunity'] += int(stop == i)
                continue
            out['hits'] += 1
            out['hits_with_next'] += int(has_next)
            out['hits_before_horizon'] += int(first < len(ends)-1)
            delay = (Decimal(str(ends[first])) - Decimal(str(onset))) * 1000
            delays.append(delay)
            lags[first-i] += 1
            later = sum(a != q for a in calls[first+1:stop])
            out['misses_after_hit'] += later
            out['lost_after_hit'] += int(later > 0)
            out['hits_250ms'] += int(delay <= 250)
            out['held_250ms'] += int(delay <= 250 and not later)
    delays.sort()
    out['delay_median_ms'] = float(median(delays)) if delays else None
    out['delay_p95_ms'] = float(delays[(95*len(delays)-1)//100]) if delays else None
    out['lag_histogram'] = {str(k): lags[k] for k in sorted(lags)}
    out['cumulative_hits_ms'] = {str(t): bisect_right(delays, t)
                                 for t in (100, 200, 250, 400, 600, 800, 1000, 2000)}
    return out
