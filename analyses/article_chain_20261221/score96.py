"""Scoring only after the learner and replay worker are closed."""
from bisect import bisect_left, bisect_right
from collections import Counter
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from score95 import (require, reference, verdict, calibrate, PROFILES, HORIZON, DUE, read,
                     MODES, START, STEP, FIELDS as PREVIOUS)

RULES = ('instant','duration','doubled','selective95','selective','strict')
BINS = RULES[:3]
FIELDS = PREVIOUS+['deferred','use_as_0','use_as_4','use_first','use_first_wrong']


def groups():
    return {m:[Counter(dict.fromkeys(FIELDS,0)) for _ in range(6)] for m in RULES}


def schedule(log):
    require(len(log)==477, 'grid')
    arrivals = []
    end = 0
    for i, row in enumerate(log):
        require(len(row)==23 and all(type(x) is int for x in row) and row[0]>0
                and all(v in range(7) for v in row[1:5]), 'response')
        for j in range(3):
            p = row[5+j*6:11+j*6]
            c = row[1+j]
            require((p==[-1]*6 and c==6) or
                    (min(p)>=0 and max(p)<=1000000 and abs(sum(p)-1000000)<=3
                     and (c==6 or p[c]==max(p))), 'probability vector')
        end = max(end,START+i*STEP)+row[0]
        arrivals.append(end)
    return arrivals


def replies(row,next_row):
    current,server,scaled,previous = row[1:5]
    fresh,second = next_row[1:3] if next_row is not None else (6,6)
    confirmed = current!=6 and current==server
    return ((0,current),(0,server),(0,scaled),
            (0,current) if current!=6 and current==previous else (1,fresh),
            (0,current) if confirmed else (1,second),
            (0,current) if confirmed else (1,second if fresh==second else 6))


def evaluate(log, ts, qs, routine, cells, bins, latencies, pairs):
    arrivals = schedule(log)
    alerts = set()
    for i in range(0, len(log), 4):
        t = START + STEP*i
        k = bisect_left(ts, t)-1
        q = qs[k]
        stop = min(HORIZON, ts[k+1]) if k+1 < len(ts) else HORIZON
        first = k > 0 and t-ts[k] <= START
        marks = []
        answers = replies(log[i],log[i+1] if i+1<len(log) else None)
        for m,(off,call) in zip(RULES,answers,strict=True):
            at = arrivals[i+off] if i+off<len(log) else None
            c = cells[m][q]
            c['deferred'] += off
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
                ix = bisect_right(ts, at)-1
                actual = qs[ix]
                use = cells[m][actual]
                use['use_n'] += 1
                use['use_as_0'] += int(call==0 and actual!=0)
                use['use_as_4'] += int(call==4 and actual!=4)
                early = ix>0 and at-ts[ix]<START
                use['use_first'] += int(early)
                use['use_first_wrong'] += int(early and call not in (actual,6))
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
        for j,name in enumerate(BINS):
            p = log[i][5+j*6:11+j*6]
            top = max(p)
            if top<0:
                continue
            right = int(p.index(top)==q)
            b = bins[name][min(9,top//100000)]
            b['n'] += 1
            b['right'] += right
            b['ppm'] += top
            b['squared'] += (top-1000000*right)**2
            b['six_squared'] += sum((v-1000000*(j==q))**2 for j,v in enumerate(p))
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
    import measure96 as model
    from cadence85 import quantile
    require(mode in MODES, 'mode')
    trace = read(mode+'96_trace')
    digest = model.sha(HERE/(mode+'96_trace.json'))
    require(trace['selection'] == model.PIN and trace['mode'] == mode and
            trace['methods'] == list(model.METHODS) and
            trace['script'] == model.sha(Path(model.__file__)) and
            trace['protocol'] == model.sha(Path(model.measure93.__file__)) and
            trace['parent'] == model.sha(Path(model.measure93.measure90.__file__)) and
            trace['jitter'] == model.sha(HERE/'jitter89.py'), 'changed model or protocol')
    prior = read(mode+'95_trace')
    require(prior['selection'] == model.measure95.PIN and
            model.sha(HERE/(mode+'95_trace.json')) == read(mode+'95_result')['trace'], 'prior')
    profiles = {p: groups() for p in PROFILES}
    held = groups()
    bins = {name:[Counter(n=0, right=0, ppm=0, squared=0, six_squared=0) for _ in range(10)]
            for name in BINS}
    lags = {m:[] for m in RULES}
    alerts = Counter(dict.fromkeys(RULES, 0))
    pairs = Counter()
    seen = 0
    families = {}
    for j, (record, (uid, log), (pid, old)) in enumerate(zip(
            model.data(root), trace['runs'], prior['runs'], strict=True)):
        require(record['run_id'] == uid == pid and len(log) == len(old) == 477 and
                all(a[1] == b[1] and a[4] == b[3] for a, b in zip(log, old, strict=True)), 'changed immediate answer')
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
                r05=finish(held), r05_by_phase=held, confidence={k:dict(calibrate(b),brier6=sum(v['six_squared'] for v in b)/
                    (10**12*sum(v['n'] for v in b))) for k,b in bins.items()},
                latency_ns={m:dict(n=len(v), median=quantile(v,50), p99=quantile(v,99), maximum=max(v))
                            for m,v in lags.items()})


if __name__ == '__main__':
    root, mode, *flags = sys.argv[1:]
    require(flags in ([], ['--write']), 'arguments')
    result = score(Path(root), mode)
    if flags:
        with (HERE/(mode+'96_result.json')).open('x', encoding='utf8', newline='\n') as f:
            json.dump(result, f, sort_keys=True, indent=1, allow_nan=False)
            f.write('\n')
    else:
        require(result == read(mode+'96_result'), 'inconsistent score')
    for method, row in result['r06'].items():
        print(mode, method, *(row[k] for k in ('pass_both','hit','wrong','unknown','use_wrong','fixed','lost')))
