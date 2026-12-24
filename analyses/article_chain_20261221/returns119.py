"""Passive two-return availability on fixed synthetic archives. No use labels inferred."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from decimal import Decimal, localcontext
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ownership108 as source


OUTPUT = Path(__file__).with_name('returns119_result.json')
MS = 1_000_000
STOP = 24_000*MS
STEP = 50*MS
GRID = tuple(range(4*STEP, STOP+1, STEP))
LAGS = (0, 50, 150)
ROLES = ('legit', 'agent')


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def exact(seconds):
    value = Decimal(str(seconds))*1_000_000_000
    require(value.is_finite() and value >= 0, 'clock')
    return value


def strict_cut(stamp, lag):
    """Match measure114.returns: rounded wire stamp, then strict first grid time."""
    require(type(stamp) is int and stamp >= 0 and lag in LAGS, 'delivery')
    at = stamp+lag*MS
    index = bisect_right(GRID, at)
    cut = GRID[index] if index < len(GRID) else None
    formula = max(4, at//STEP+1)*STEP
    require(cut == (formula if formula <= STOP else None), 'strict grid')
    return at, cut


def adjacent(clients):
    """Scope fixed by caller within run. Record successor before joining the reference."""
    lanes = defaultdict(list)
    for row in clients:
        require(set(row) == source.FIELDS['clients'] and row['actor'] in ROLES, 'client fields')
        raw = row['time_s']
        lanes[row['actor']].append((exact(raw), round(raw*1_000_000_000)))
    for actor, seq in lanes.items():
        seq.sort()
        require(all(a[0] < z[0] and a[1] < z[1] for a, z in zip(seq, seq[1:])),
                'ambiguous ordering in caller')
        for i, (start, _) in enumerate(seq):
            if start >= STOP:
                break
            if i+1 == len(seq) or seq[i+1][0] >= STOP:
                yield actor, start, None, {}, 'tail' if i+1 < len(seq) else 'none'
            else:
                nxt, stamp = seq[i+1]
                yield actor, start, nxt, {
                    k: (*strict_cut(stamp, k), strict_cut(seq[i][1], k)[1]) for k in LAGS
                }, 'present'


def reference(truth):
    require(all(set(r) == source.FIELDS['truth'] for r in truth), 'truth fields')
    times = [exact(r['time_s']) for r in truth]
    labels = [r['state'] for r in truth]
    require(times and times[0] < STOP and all(a < z for a, z in zip(times, times[1:]))
            and all(type(q) is int and q in range(6) for q in labels)
            and all(a != z for a, z in zip(labels, labels[1:])), 'reference')
    return times, labels


def inspect(ref, start, nxt, deliveries, presence):
    ts, qs = ref
    i = bisect_right(ts, start)-1
    require(i >= 0 and start < STOP, 'unlabelled first return')
    q = qs[i]
    end = min(STOP, ts[i+1]) if i+1 < len(ts) else STOP
    if nxt is None:
        require(presence in ('tail', 'none') and not deliveries, 'missing pair')
        return q, 'missing_'+presence, {}
    require(start < nxt < STOP and presence == 'present', 'successor order')
    j = bisect_right(ts, nxt)-1
    rel = 'same' if i == j else 'reentry' if q == qs[j] else 'different'
    details = {}
    for lag in LAGS:
        at, cut, first_cut = deliveries[lag]
        require(cut is None or (first_cut is not None and first_cut <= cut), 'delivery order')
        # Keep the query at STOP in the wire audit, but it has no usable life.
        if cut is None:
            status = 'outside'
        elif cut == STOP:
            status = 'at_horizon'
        elif end == cut:
            status = 'at_transition'
        elif cut < end:
            status = 'ready'
        elif j != i:
            status = 'crossed_before_second'
        elif at >= end:
            status = 'crossed_in_transit'
        else:
            status = 'crossed_waiting_grid'
        if cut is None or cut >= STOP:
            verdict = 'unusable'
        else:
            h = bisect_left(ts, cut)-1
            require(h >= j, 'cut before successor')
            verdict = 'same_interval' if h == i else 'reentry' if q == qs[h] else 'different'
        details[lag] = status, verdict, i == j, cut == first_cut
    return q, rel, details


def bucket():
    return dict(n=0, next=Counter(), lag={str(k): dict(status=Counter(), cut=Counter(),
                same_at_second=Counter(), ready_by_packet=Counter()) for k in LAGS}, gaps=[])


def add(cell, rel, details, gap):
    cell['n'] += 1
    cell['next'][rel] += 1
    if gap is not None:
        cell['gaps'].append(gap)
    for lag, (status, verdict, same, together) in details.items():
        d = cell['lag'][str(lag)]
        d['status'][status] += 1
        d['cut'][verdict] += 1
        if same:
            d['same_at_second'][status] += 1
        if status == 'ready':
            d['ready_by_packet']['together' if together else 'later'] += 1


def finish(cell):
    gaps = sorted(cell.pop('gaps'))
    n = len(gaps)
    count = cell['next']
    require(count.total() == cell['n'] == n+count['missing_tail']+count['missing_none'],
            'missing first returns')
    cell['gap_ns'] = dict(n=n)
    if n:
        cell['gap_ns'].update(min=format(gaps[0], 'f'),
                              median=format((gaps[(n-1)//2]+gaps[n//2])/2, 'f'),
                              p95=format(gaps[(95*n-1)//100], 'f'), max=format(gaps[-1], 'f'))
    previous = count['same']
    for lag in LAGS:
        d = cell['lag'][str(lag)]
        success = d['status']['ready']
        require(n == d['status'].total() == d['cut'].total()
                and d['same_at_second'].total() == count['same']
                and success == d['ready_by_packet'].total()
                and success == d['same_at_second']['ready'] <= previous
                and success+d['status']['at_transition'] == d['cut']['same_interval'],
                'accounting')
        previous = success


def group():
    return dict(total=bucket(), phases=[bucket() for _ in range(6)])


def audit(folder, name):
    records = source.runs(folder, name)
    totals = {'all': group(), **{a: group() for a in ROLES}}
    coverage = Counter()
    for r in records:
        require(exact(r['observation_end_s']) == STOP <= exact(r['end_s'])
                and r['clock'] == 'common_monotonic_in_one_process', 'horizon')
        pairs = list(adjacent(r['clients']))
        ref = reference(r['truth'])
        coverage.update(streams=1, raw=len(r['clients']), until_stop=len(pairs),
                        tail=sum(exact(c['time_s']) >= STOP for c in r['clients']),
                        censored_episodes=sum(e['right_censored'] for e in r['episodes']),
                        labels_outside=sum(t >= STOP for t in ref[0]))
        for role, start, nxt, deliveries, presence in pairs:
            q, rel, details = inspect(ref, start, nxt, deliveries, presence)
            for view in (totals[role], totals['all']):
                for cell in (view['total'], view['phases'][q]):
                    add(cell, rel, details, None if nxt is None else nxt-start)
    require(coverage['raw'] == coverage['until_stop']+coverage['tail']
            and coverage['until_stop'] == totals['all']['total']['n']
            == sum(totals[a]['total']['n'] for a in ROLES), 'population')
    for view in totals.values():
        require(view['total']['n'] == sum(c['n'] for c in view['phases']), 'phase totals')
        for cell in (view['total'], *view['phases']):
            finish(cell)
    return dict(archive_sha256=source.ARCHIVES[name][1], coverage=coverage, **totals)


if __name__ == '__main__':
    folder, *flags = sys.argv[1:]
    require(flags in ([], ['--write']), 'arguments')
    with localcontext() as ctx:
        ctx.prec = 60
        data = {part: audit(Path(folder), part) for part in ('r05', 'r06')}
    if flags:
        with OUTPUT.open('x', encoding='utf8', newline='\n') as out:
            json.dump(data, out, sort_keys=True, indent=1, allow_nan=False)
            out.write('\n')
    else:
        require(data == json.loads(OUTPUT.read_text(encoding='utf8')), 'reproduction')
