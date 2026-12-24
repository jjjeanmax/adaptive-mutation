"""Paired scoring after emission. No access to truth in measure95's worker."""
from bisect import bisect_left, bisect_right
from collections import Counter
from decimal import Decimal
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from audit91 import PROFILES, HORIZON, DUE, read
from horizon94 import MODES, START, STEP

RULES = ('instant', 'later', 'joint50', 'onset', 'strict')
BINS = ('joint50_top', 'joint50_change', 'onset_top', 'onset_change')
FIELDS = ('n hit wrong unknown late use_n use_wrong use_hit use_unknown '
          'false_routine false_active use_false_routine use_false_active '
          'fixed lost masked new_wrong hit_to_wrong gained change_before_receipt '
          'first first_hit first_wrong terminal deadline wholly_routine routine_alert '
          'wrong_to_late lost_to_late change_interpreted_as_current stable_wrong '
          'first_fixed use_late').split()


def require(ok, text):
    if not ok:
        raise ValueError(text)


def groups():
    return {m: [Counter(dict.fromkeys(FIELDS, 0)) for _ in range(6)] for m in RULES}


def schedule(log):
    require(len(log) == 477, 'grid')
    arrivals = []
    end = 0
    for i, row in enumerate(log):
        require(len(row)==10 and all(type(v) is int for v in row), 'response width')
        lag = row[0]
        require(lag > 0 and all(0 <= v <= 6 for v in row[1:4]), 'invalid response')
        for b, (j, top, change) in zip(row[2:4], (row[4:7], row[7:10]), strict=True):
            if j == -1:
                require(top == change == -1 and b == 6, 'missing posterior')
            else:
                require(0 <= j <= 6 and 0 <= change <= top <= 1000000 and
                        (b == 6 or b == j) and (j != 6 or top == change), 'joint posterior')
        end = max(end, START + i*STEP) + lag
        arrivals.append(end)
    return arrivals


def verdict(q, end, t, stop, call):
    if call == 6:
        return 'unknown'
    if call != q:
        return 'wrong'
    return 'hit' if end is not None and end < stop and end <= t+DUE else 'late'


def reference(record):
    ts, qs = [], []
    for row in sorted(record['truth'], key=lambda z: z['time_s']):
        if not qs or qs[-1] != row['state']:
            qs.append(row['state'])
            ts.append(Decimal(str(row['time_s'])) * 1_000_000_000)
    require(ts and ts[0] < START and ts == sorted(set(ts)) and all(q in range(6) for q in qs),
            'bad reference')
    return ts, qs


def evaluate(log, ts, qs, routine, cells, bins, latencies, pairs):
    arrivals = schedule(log)
    alerts = set()
    for i in range(0, len(log), 4):
        t = START + STEP*i
        k = bisect_left(ts, t)-1
        q = qs[k]
        stop = min(HORIZON, ts[k+1]) if k+1 < len(ts) else HORIZON
        first = k > 0 and t-ts[k] <= START
        delayed = i+1 < len(log)
        end = arrivals[i+1] if delayed else None
        row = log[i+1] if delayed else [0,6,6,6]+[-1]*6
        marks = []
        strict = row[3] if row[3] == row[1] else 6
        answers = ((arrivals[i], log[i][1]), (end, row[1]), (end, row[2]), (end, row[3]), (end, strict))
        for m, (at, call) in zip(RULES, answers, strict=True):
            c = cells[m][q]
            mark = verdict(q, at, t, stop, call)
            marks.append(mark)
            if at is not None:
                latencies[m].append(at-t)
                c['deadline'] += int(at > t+DUE)
                c['change_before_receipt'] += int(stop < HORIZON and at >= stop)
            else:
                c['terminal'] += 1
            c['n'] += 1
            c[mark] += 1
            c['first'] += int(first)
            c['first_hit'] += int(first and mark == 'hit')
            c['first_wrong'] += int(first and mark == 'wrong')
            c['false_routine'] += int(q != 0 and call == 0)
            c['false_active'] += int(q == 0 and call not in (0,6))
            c['wholly_routine'] += int(routine)
            if routine and call not in (0,6):
                alerts.add(m)
                c['routine_alert'] += 1
            if at is not None and at < HORIZON:
                actual = qs[bisect_right(ts, at)-1]
                use = cells[m][actual]
                use['use_n'] += 1
                use['use_wrong'] += int(call not in (actual,6))
                use['use_unknown'] += int(call == 6)
                use['use_hit'] += int(call == actual and at <= t+DUE)
                use['use_late'] += int(call == actual and at > t+DUE)
                use['use_false_routine'] += int(actual != 0 and call == 0)
                use['use_false_active'] += int(actual == 0 and call not in (0,6))
                c['change_interpreted_as_current'] += int(mark == 'wrong' and actual == call)
            old = marks[0]
            c['fixed'] += int(old == 'wrong' and mark == 'hit')
            c['first_fixed'] += int(first and old == 'wrong' and mark == 'hit')
            c['masked'] += int(old == 'wrong' and mark == 'unknown')
            c['stable_wrong'] += int(old == mark == 'wrong')
            c['wrong_to_late'] += int(old == 'wrong' and mark == 'late')
            c['lost'] += int(old == 'hit' and mark != 'hit')
            c['lost_to_late'] += int(old == 'hit' and mark == 'late')
            c['gained'] += int(old != 'hit' and mark == 'hit')
            c['new_wrong'] += int(old != 'wrong' and mark == 'wrong')
            c['hit_to_wrong'] += int(old == 'hit' and mark == 'wrong')
        pairs['/'.join(marks)] += 1
        for name, (j, top, change) in zip(('joint50','onset'),(row[4:7],row[7:10]),strict=True):
            if j == -1:
                continue
            changed = int(stop <= t + STEP + 3_000_000)
            truth = 6 if changed else q
            for field, value, right in [('change', change, changed), ('top', top, int(j == truth))]:
                b = bins[name+'_'+field][min(9, value//100000)]
                b['n'] += 1
                b['right'] += right
                b['ppm'] += value
                b['squared'] += (value - 1000000*right)**2
    return alerts


def finish(cells):
    summary = {}
    for m in RULES:
        total = Counter(dict.fromkeys(FIELDS, 0))
        for c in cells[m]:
            require(c['n'] == c['hit']+c['wrong']+c['unknown']+c['late'] and
                    c['use_n'] == c['use_wrong']+c['use_hit']+c['use_unknown']+c['use_late'], 'accounting')
            total.update(c)
            c['passed'] = bool(c['n'] and c['hit']*5 >= 4*c['n'] and c['wrong']*20 <= c['n'])
            c['pass_use'] = bool(c['use_n'] and c['use_hit']*5 >= 4*c['use_n']
                                 and c['use_wrong']*20 <= c['use_n'])
            c['pass_both'] = c['passed'] and c['pass_use']
        summary[m] = dict(total, **{k:sum(c[k] for c in cells[m])
                                     for k in ('passed','pass_use','pass_both')})
    for m, c in summary.items():
        ref = summary['instant']
        require(c['fixed'] + c['masked'] + c['stable_wrong'] + c['wrong_to_late'] == ref['wrong']
                and c['stable_wrong'] + c['new_wrong'] == c['wrong']
                and ref['hit'] + c['gained'] - c['lost'] == c['hit'], 'pair mismatch')
    return summary


def calibrate(bins):
    n = sum(b['n'] for b in bins)
    return dict(n=n, brier=sum(b['squared'] for b in bins)/(n*10**12) if n else None,
                ece=sum(abs(b['right']*1000000-b['ppm']) for b in bins)/(n*1e6) if n else None,
                bins=bins)


def score(root, mode):
    import measure95 as model
    from cadence85 import quantile
    require(mode in MODES, 'mode')
    trace = read(mode+'95_trace')
    digest = model.sha(HERE/(mode+'95_trace.json'))
    require(trace['selection'] == model.PIN and trace['mode'] == mode and
            trace['methods'] == list(model.METHODS) and
            trace['script'] == model.sha(Path(model.__file__)) and
            trace['protocol'] == model.sha(Path(model.measure93.__file__)) and
            trace['parent'] == model.sha(Path(model.measure93.measure90.__file__)) and
            trace['jitter'] == model.sha(HERE/'jitter89.py'), 'changed model or protocol')
    prior = read(mode+'93_trace')
    require(prior['selection'] == model.measure93.PIN and
            model.sha(HERE/(mode+'93_trace.json')) == read(mode+'93_result')['trace'], 'prior')
    profiles = {p: groups() for p in PROFILES}
    held = groups()
    bins = {name:[Counter(n=0, right=0, ppm=0, squared=0) for _ in range(10)]
            for name in BINS}
    lags = {m:[] for m in RULES}
    alerts = Counter(dict.fromkeys(RULES, 0))
    pairs = Counter()
    seen = 0
    families = {}
    for j, (record, (uid, log), (pid, old)) in enumerate(zip(
            model.data(root), trace['runs'], prior['runs'], strict=True)):
        require(record['run_id'] == uid == pid and len(log) == len(old) == 477 and
                all(a[1] == b[3] for a, b in zip(log, old, strict=True)), 'changed immediate answer')
        seen += len(log)
        ts, qs = reference(record)
        routine = record['scenario'] == 0
        if j < 36:
            evaluate(log, ts, qs, routine, held, {k:[Counter() for _ in range(10)] for k in bins},
                     {m:[] for m in RULES}, Counter())
            continue
        chunk = groups()
        alerts.update(evaluate(log, ts, qs, routine, chunk, bins, lags, pairs))
        profile = record['profile']
        key = (profile, record['family'])
        if key not in families:
            families[key] = groups()
        for m in RULES:
            for q, c in enumerate(chunk[m]):
                profiles[profile][m][q].update(c)
                families[key][m][q].update(c)
    require(seen == 120204 and sum(pairs.values()) == 25920, 'population')
    sums = [finish(p) for p in profiles.values()]
    all_counts = {m: {k:sum(v[m][k] for v in sums) for k in sums[0][m]} for m in RULES}
    family = {m: Counter(dict.fromkeys(('families','fixed','wrong_fewer','wrong_more',
                                        'hit_more','hit_fewer','both_improved'),0)) for m in RULES}
    for group in families.values():
        sub = finish(group)
        for m, obs in sub.items():
            dh = obs['hit'] - sub['instant']['hit']
            dw = obs['wrong'] - sub['instant']['wrong']
            family[m].update(families=1, fixed=int(obs['fixed']>0), wrong_fewer=int(dw<0),
                             wrong_more=int(dw>0), hit_more=int(dh>0), hit_fewer=int(dh<0),
                             both_improved=int(dh>0 and dw<0))
    return dict(mode=mode, selection=model.PIN, trace=digest, prior_classes_equal=seen,
                profiles=profiles, r06=all_counts, alert_runs=alerts, pairs=pairs, family=family,
                r05=finish(held), r05_by_phase=held, confidence={k:calibrate(b) for k,b in bins.items()},
                latency_ns={m:dict(n=len(v), median=quantile(v,50), p99=quantile(v,99), maximum=max(v))
                            for m,v in lags.items()})


if __name__ == '__main__':
    root, mode, *flags = sys.argv[1:]
    require(flags in ([], ['--write']), 'arguments')
    result = score(Path(root), mode)
    if flags:
        with (HERE/(mode+'95_result.json')).open('x', encoding='utf8', newline='\n') as f:
            json.dump(result, f, sort_keys=True, indent=1, allow_nan=False)
            f.write('\n')
    else:
        require(result == read(mode+'95_result'), 'inconsistent score')
    for method, row in result['r06'].items():
        print(mode, method, *(row[k] for k in ('pass_both','hit','wrong','unknown','use_wrong','fixed','lost')))
