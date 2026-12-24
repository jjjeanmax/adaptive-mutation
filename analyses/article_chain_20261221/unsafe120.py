"""Passive retrospective q0 exposure while the archived *stream* remains in q3."""
from bisect import bisect_left, bisect_right
from collections import Counter
from decimal import Decimal, localcontext
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import score119 as st
from held108 import clocks, DUE, HORIZON, STEP, require
from stale117 import GRID


NAMES = ('agree', 'confirm', 'current', 'renew')
WINDOWS = ('all', 'first', 'rest', 'before_return')
ROLES = ('legit', 'agent')


def periods(ref):
    """[a,b) and whether a transition to q0 is actually observed before the horizon."""
    ts, qs = ref
    require(len(ts) == len(qs) > 0 and ts[0] >= 0 and all(q in range(6) for q in qs)
            and all(a < b for a,b in zip(ts, ts[1:]))
            and all(a != b for a,b in zip(qs, qs[1:])), 'reference')
    for i, q in enumerate(qs):
        if q == 3 and ts[i] < HORIZON:
            end = min(ts[i+1], HORIZON) if i+1 < len(ts) else HORIZON
            yield ts[i], end, end < HORIZON and qs[i+1] == 0


def windows(start, end, return_zero):
    yield 'all', start, end
    split = min(start+DUE, end)
    yield 'first', start, split
    if split < end:
        yield 'rest', split, end
    if return_zero:
        yield 'before_return', start, end


def schedule(calls, rx, measured):
    """All q0 arrivals and active q0 intervals. Same-tick replies compete by cut."""
    require(len(calls) == len(rx) == len(measured) and
            all(a <= b for a,b in zip(rx,rx[1:])), 'timing')
    zero, latest = [], {}
    for i, (cut, at, _, off, q) in enumerate(calls):
        require(type(cut) is int and cut == (i+4)*STEP
                and type(off) is int and off in (0,1,2) and i+off < len(rx)
                and at == measured[i+off] and rx[i+off] >= cut+off*STEP
                and type(q) is int and q in range(7), 'response binding')
        actual = rx[i+off]
        if actual < HORIZON:
            if q == 0:
                zero.append((actual, cut))
            latest[actual] = cut, q
    accepted = []
    for at in sorted(latest):
        cut, q = latest[at]
        if not accepted or cut > accepted[-1][1]:
            accepted.append((at, cut, q))
    held = []
    for i, (at, cut, q) in enumerate(accepted):
        if q != 0:
            continue
        stop = min(cut+DUE, accepted[i+1][0] if i+1 < len(accepted) else HORIZON)
        if at < stop:
            held.append((at, stop, cut))
    return sorted(zero), held


def blank():
    return Counter(dict.fromkeys((
        'streams streams_visible streams_received intervals intervals_visible intervals_received '
        'received_q0 received_q0_fresh visible_received_q0 visible_received_q0_fresh '
        'q3_ns q0_ns q0_from_older_requests_ns grid grid_q0 '
        'legit_returns legit_q0 agent_returns agent_q0').split(), 0))


def sample(a, z, start, zero, held, clients):
    """Strictly positive overlap; a fresh cut must be strictly after q3 onset."""
    result = blank()
    result.update(intervals=1, q3_ns=z-a, grid=bisect_left(GRID,z)-bisect_left(GRID,a))
    for role, times in clients.items():
        result[role+'_returns'] += bisect_left(times,z)-bisect_left(times,a)
    for at, cut in zero:
        if a <= at < z:
            result['received_q0'] += 1
            result['received_q0_fresh'] += int(cut > start)
    for at, stop, cut in held:
        left, right = max(a, at), min(z, stop)
        if left >= right:
            continue
        result['visible_received_q0'] += int(a <= at)
        result['visible_received_q0_fresh'] += int(a <= at and cut > start)
        result['q0_ns'] += right-left
        if cut <= start:
            result['q0_from_older_requests_ns'] += right-left
        result['grid_q0'] += bisect_left(GRID,right)-bisect_left(GRID,left)
        for role, times in clients.items():
            result[role+'_q0'] += bisect_left(times,right)-bisect_left(times,left)
    result['intervals_visible'] = int(result['q0_ns'] > 0)
    result['intervals_received'] = int(result['received_q0'] > 0)
    require(0 <= result['q0_from_older_requests_ns'] <= result['q0_ns'] <= result['q3_ns']
            and result['visible_received_q0_fresh'] <= result['received_q0_fresh']
            <= result['received_q0'] and result['visible_received_q0'] <= result['received_q0']
            and result['grid_q0'] <= result['grid'], 'coverage')
    return result


def summarize(ref, calls, rx, measured, clients):
    zero, held = schedule(calls, rx, measured)
    out = {k:blank() for k in WINDOWS}
    for start, end, return_zero in periods(ref):
        for name, a, z in windows(start,end,return_zero):
            out[name].update(sample(a,z,start,zero,held,clients))
    for row in out.values():
        row['streams'] = int(row['intervals'] > 0)
        row['streams_visible'] = int(row['intervals_visible'] > 0)
        row['streams_received'] = int(row['intervals_received'] > 0)
    for key in out['all']:
        if not key.startswith(('intervals', 'streams')):
            require(out['all'][key] == out['first'][key]+out['rest'][key], 'split')
    return out


def aggregate(group, names=NAMES):
    """Accept (record, answers, raw) as in score119.checked; output contains aggregates only.

    Each answers[name] has one tuple (cut_ns, end_of_cycle_ns, ignored, offset, code)
    per request. raw starts each row with parsed and total costs of that packet.
    """
    names = tuple(names)
    require(names and len(set(names)) == len(names), 'modes')
    result = {clock: {n:{k:blank() for k in WINDOWS} for n in names}
              for clock in ('total', 'parsed')}
    seen = set()
    with localcontext() as ctx:
        ctx.prec = 60
        for record, answers, raw in group:
            require(record['run_id'] not in seen and len(raw) == 477
                    and record['observation_end_s'] == 24, 'run')
            seen.add(record['run_id'])
            timestamps = clocks(raw)
            ref = st.stats.reference(record)
            clients = {k:[] for k in ROLES}
            for row in record.get('clients', []):
                t = Decimal(str(row['time_s']))*1_000_000_000
                require(row['actor'] in clients and t >= 0, 'client')
                if t < HORIZON:
                    clients[row['actor']].append(t)
            for marks in clients.values():
                marks.sort()
            for clock, dest in result.items():
                for name in names:
                    part = summarize(ref, answers[name], timestamps[clock], timestamps['total'], clients)
                    for key, row in part.items():
                        dest[name][key].update(row)
        require(seen, 'empty group')
        for dest in result.values():
            for modes in dest.values():
                for row in modes.values():
                    for key, value in row.items():
                        if key.endswith('_ns'):
                            row[key] = format(Decimal(value), 'f')
    return result


def audit(folder, mode):
    group, counts = st.checked(folder, mode)
    known = st.read(mode+'119_result')
    pin = st.m.sha(st.m.HERE/(mode+'119_trace.json'))
    require(known['trace'] == pin and counts == known['counts'], '119 inputs')
    out = aggregate(group, NAMES)
    for name in NAMES:
        grid = known['measured']['results'][name]['grid']['phase'][3]
        row = out['total'][name]['all']
        require(sum(grid.values()) == row['grid'] and row['grid_q0'] <= grid['wrong'], 'grid')
        require(row['intervals'] == known['measured']['results'][name]['transitions'][3]['n']
                and out['total'][name]['before_return']['intervals'] == 102, 'q3 windows')
    return dict(trace=pin, streams=len(group), **out)


if __name__ == '__main__':
    folder, *flags = sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec = 60
        result = {mode: audit(Path(folder), mode) for mode in st.m.CONDITIONS}
    st.stats.write('unsafe120_result', result, flags)
