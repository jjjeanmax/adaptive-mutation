"""Oracle limits for shortening accelerated 115 holds only. No predictive rule."""
from bisect import bisect_right
from collections import Counter
from decimal import Decimal, localcontext
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from score115 import b, read, require, stats
from join115 import frozen


DUE = 250_000_000
STOP = 24_000_000_000
STEP = 50_000_000
FIELDS = ('correct', 'wrong', 'uncertain', 'absent')


def moments(calls, stop=STOP):
    """Partition by arrivals; the greatest request index seen wins forever."""
    packets = {}
    for i, (cut, at, _, off, q) in enumerate(calls):
        require(cut == (i+4)*STEP and off in (0, 1, 2) and at >= cut + off*STEP
                and q in range(7), 'response')
        if at < stop:
            packets[at] = i
    last = -1
    for at in sorted(packets):
        i = packets[at]
        if i > last:
            last = i
            yield at, i


def spans(calls, ref, stop=STOP):
    """Emit positive-duration portions per active response, split at true transitions."""
    ts, qs = ref
    require(len(ts) == len(qs) and 0 <= ts[0] < 4*STEP
            and all(a < z for a, z in zip(ts, ts[1:]))
            and all(q in range(6) for q in qs), 'reference')
    schedule = [*moments(calls, stop), (stop, None)]
    for (at, i), (next_at, _) in zip(schedule, schedule[1:]):
        cut, _, _, _, q = calls[i]
        end = min(cut+DUE, next_at)
        if at >= end:
            continue
        j = bisect_right(ts, at)-1
        left = at
        pieces = []
        while left < end:
            right = min(end, ts[j+1]) if j+1 < len(ts) else end
            kind = 'uncertain' if q == 6 else 'correct' if qs[j] == q else 'wrong'
            pieces.append((qs[j], kind, left, right))
            j += 1
            left = right
        yield i, pieces


def table():
    return [Counter() for q in range(6)]


def recount(calls, ref, stop=STOP):
    ts, qs = ref
    totals = table()
    for start, end, q in zip(ts, [*ts[1:], stop], qs):
        if start < stop:
            totals[q]['absent'] += min(end, stop) - start
    windows = dict(spans(calls, ref, stop))
    for parts in windows.values():
        for q, kind, a, z in parts:
            totals[q][kind] += z-a
            totals[q]['absent'] -= z-a
    require(all(t['absent'] >= 0 for t in totals)
            and sum(t.total() for t in totals) == stop-ts[0], 'accounting')
    return totals, windows


def acceleration(base, new):
    selected = set()
    for i, (prev, curr) in enumerate(zip(base, new, strict=True)):
        if prev == curr:
            continue
        require(prev[0] == curr[0] and curr[1] < prev[1] and prev[3] in (1, 2)
                and curr[3] == 0 and curr[4] in (2, 3), 'not an advance')
        selected.add(i)
    return selected


def limit(parts, method):
    """Continuous prefixes only, including the empty prefix."""
    if method == 'no_wrong':
        return next((a for _, kind, a, _ in parts if kind == 'wrong'), parts[-1][3])
    if method == 'keep_correct':
        return max((z for _, kind, _, z in parts if kind == 'correct'), default=parts[0][2])
    if method == 'equal_cost':
        # Maximise retained correct minus retained wrong. Ties prefer less wrong.
        now = best = 0
        cutoff = parts[0][2]
        for _, kind, a, z in parts:
            now += z-a if kind == 'correct' else a-z
            if now > best:
                best = now
                cutoff = z
        return cutoff
    raise ValueError('unknown limit')


def diff(a, z):
    out = table()
    for row, x, y in zip(out, a, z, strict=True):
        row.update(y)
        row.subtract(x)
        require(row.total() == 0, 'duration delta')
    return out


def affected(delta, rows, method):
    result = [c.copy() for c in delta]
    count = 0
    for cut, parts in rows:
        at = parts[0][2]
        if isinstance(method, tuple):
            clock, duration = method
            require(clock in ('cut', 'receipt') and 0 <= duration <= DUE, 'cap')
            cutoff = (at if clock == 'receipt' else cut) + duration
        else:
            cutoff = limit(parts, method)
        count += cutoff < parts[-1][3]
        for q, kind, a, z in parts:
            require(kind in ('wrong', 'correct'), 'unexpected held code')
            lost = max(0, z-max(a, cutoff))
            result[q][kind] -= lost
            result[q]['absent'] += lost
    require(all(c.total() == 0 for c in result), 'unbalanced shortening')
    return result, count


def fixed(delta, rows, clock, protected):
    """Longest common integer-ns cap meeting aggregate wrong-duration constraints."""
    def passes(cap):
        candidate = affected(delta, rows, (clock, cap))[0]
        return (sum(c['wrong'] for c in candidate) <= 0
                and all(candidate[q]['wrong'] <= 0 for q in protected))
    if not passes(0):
        return None
    lo, hi = 0, DUE+1
    while lo+1 < hi:
        mid = (lo+hi)//2
        if passes(mid):
            lo = mid
        else:
            hi = mid
    require(passes(lo) and (lo == DUE or not passes(lo+1)), 'cap boundary')
    return lo


def exact(t):
    return format(Decimal(t), 'f')


def display(c):
    return {k: exact(c[k]) for k in FIELDS} | {'unknown': exact(c['uncertain']+c['absent'])}


def total(cells):
    x = Counter()
    for c in cells:
        x.update(c)
    return x


def show(cells, shortened=0):
    return dict(shortened=shortened, total=display(total(cells)), phases=[display(c) for c in cells])


def audit(root, mode):
    trace = read(mode+'115_trace')
    saved = read('common115_result')[mode]
    pin = b.sha(b.HERE/(mode+'115_trace.json'))
    require(pin == saved['trace'] == read(mode+'115_result')['trace'], 'trace')
    before, after = table(), table()
    counts, changes = Counter(), Counter()
    rows = []
    for r, _, _, _, base, new in frozen(root, mode, trace):
        require(len(base) == len(new) == 477, 'grid')
        selected = acceleration(base, new)
        ref = stats.reference(r)
        old, _ = recount(base, ref)
        linked, windows = recount(new, ref)
        for c, x, d, y in zip(before, old, after, linked, strict=True):
            c.update(x)
            d.update(y)
        delta = total(linked)['wrong'] - total(old)['wrong']
        changes['more' if delta > 0 else 'less' if delta < 0 else 'same'] += 1
        counts.update(streams=1, requests=len(base), accelerated=len(selected))
        for i in sorted(selected):
            if i not in windows:
                counts['never_held'] += 1
                continue
            parts = windows[i]
            rows.append((new[i][0], parts))
            counts['held'] += 1
            counts['held_q'+str(new[i][4])] += 1
            shape = [kind for _, kind, _, _ in parts]
            counts['first_'+shape[0]] += 1
            counts['mixed'] += len(set(shape)) > 1
            counts['wrong_before_correct'] += limit(parts, 'no_wrong') < limit(parts, 'keep_correct')
    require(counts['streams'] == 216 and counts['held'] == len(rows)
            and counts['held'] + counts['never_held'] == counts['accelerated']
            == read(mode+'115_result')['comparisons']['confirm']['edits']['total'], 'population')
    delta = diff(before, after)
    check = saved['comparison']['confirm']
    require(check['streams_wrong'] == changes, 'stream deltas')
    for c, d in zip([*delta, total(delta)], [*check['phases'], check['total']], strict=True):
        require(all(c[k] == Decimal(d['delta_ns'][k]) for k in FIELDS), 'common115 deltas')
    bounds = {name: show(*affected(delta, rows, name))
              for name in ('no_wrong', 'keep_correct', 'equal_cost')}
    caps = {}
    for clock in ('cut', 'receipt'):
        options = {}
        for name, protected in (('all', ()), ('all_q0_q4', (0, 4))):
            cap = fixed(delta, rows, clock, protected)
            options[name] = None if cap is None else dict(
                cap_ns=cap, **show(*affected(delta, rows, (clock, cap))))
        caps[clock] = options
    return dict(trace=pin, counts=counts, streams_wrong=changes, confirm_ns=show(before),
                linked_ns=show(after), linked_minus_confirm_ns=show(delta),
                oracle_minus_confirm_ns=bounds, zero_minus_confirm_ns=show(
                    *affected(delta, rows, ('receipt', 0))), fixed_minus_confirm_ns=caps)


def main():
    folder, *flags = sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec = 60
        result = {mode: audit(Path(folder), mode) for mode in ('single', 'bursts')}
    stats.write('ceiling116_result', result, flags)


if __name__ == '__main__':
    main()
