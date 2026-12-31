"""Compare sealed predictions to send identities and scenario times only now."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from capture385 import (HERE, PINS, CLEAN, ALL_MISSING, LANES, PROFILES, Call, check,
                        digest, record, series, store)

MS = 1_000_000
COLUMNS = 'n known simple match wrong joint phase excluded'.split()
WITHDRAW = 'n received early direct follow timely missing recovered last'.split()


def update(counter, values):
    counter.update(dict(zip(COLUMNS, map(int, values), strict=True)))


def score(row, session, answers, scores, ends, extra):
    limit = row['stop']
    ref = [(t,q) for t,q in row['ref'] if t < limit]
    check(ref[0][1] == 0)
    times = [s for s,q in ref]
    ds = []
    end_tasks = {}
    for lane, group in enumerate(LANES):
        for v, job in enumerate(row[group], 1):
            t = job['registered']
            if t < limit:
                check(job['leaving'] <= job['resume'] <= t and job['retired'] == 6)
                end_tasks[lane, v] = (job['start'], t)
            for i, c in enumerate(job['calls'], 1):
                at = c['send']
                if at >= limit:
                    continue
                q = ref[bisect_right(times, at)-1][1] if lane else 0
                ds.append((at, Call(session, lane, v, i), q))
                budget = at - c['ready']
                check(budget > 0)
                extra['gaps'].append(budget)
    ds.sort()
    # Do not let a subsequent job substitute for the one that ended.
    stops = []
    for j, (start, q) in enumerate(ref):
        if not j or q:
            continue
        until = min(times[j+1] if j+1 < len(times) else limit, start + 250*MS)
        matches = [(key,t) for key,(begin,t) in end_tasks.items()
                   if key[0] == 1 and begin <= start <= t]
        check(len(matches) == 1)
        key, actual = matches[0]
        stops.append((key, start, until, actual))
    check(len(stops) == len(end_tasks) == len(set(k for k, *_ in stops)))
    extra['stops'] += len(stops)
    for k in PROFILES:
        sent, ret = answers[str(k)]
        for (t, target, q), (at, explicit, simple, choice, mask) in zip(ds,sent,strict=True):
            check(at == t and (explicit is None or explicit == target))
            check(simple is None or simple == target)
            correct = choice == target
            exact = mask == 1 << q
            values = (1, explicit == target, simple == target, correct,
                      choice is not None and not correct, correct and exact,
                      exact, not mask & (1 << q))
            groups = ['total', 'q'+str(q)]
            if target.lane == 0:
                groups.append('routine')
            if explicit is None:
                groups.append('loss')
            for g in groups:
                update(scores[k][g], values)
        seen = {(kind,l,v):t for kind,l,v,t in ret}
        check(len(seen) == len(ret))
        for kind,l,v,t in ret:
            check((l,v) in end_tasks and end_tasks[l,v][1] <= t < limit)
        for key,start,until,actual in stops:
            base = seen.get(('direct', *key))
            nxt = seen.get(('next', *key))
            message = seen.get(('summary', *key))
            check(base is None or message == base == actual)
            check(nxt is None or (message is not None and message <= nxt))
            if k == ALL_MISSING and message is not None:
                extra['lag'].append(message-start)
            for delay in (0,1,30):
                def ok(at):
                    return at is not None and start < at+delay*MS < until
                values = (1, message is not None,
                          message is not None and message+delay*MS <= start,
                          ok(base), ok(base) or ok(nxt), ok(message),
                          base is None, base is None and ok(message), message is None)
                ends[k][delay].update(dict(zip(WITHDRAW, map(int, values), strict=True)))


def quantiles(values):
    seq = sorted(values)
    return [seq[(len(seq)*p-1)//100] for p in (1,50,95,100)] if seq else []


def cohort(name, seal):
    scores = {k:defaultdict(Counter) for k in PROFILES}
    ends = {k:defaultdict(Counter) for k in PROFILES}
    extra = dict(lag=[], gaps=[], stops=0)
    for i, row in enumerate(series(name)):
        answers = record(name,row,i)
        check(digest(answers) == seal[name][i])
        score(row,i,answers,scores,ends,extra)
    check(extra['stops'] == 37)
    for k in PROFILES:
        for i in range(6):
            check(scores[k]['q'+str(i)]['n']==scores[CLEAN]['q'+str(i)]['n'])
        check(scores[k]['total']['wrong']==0)
        check(all(it['early']==0 for it in ends[k].values()))
    check(sum(scores[k]['loss']['n'] for k in range(32))==4*len(extra['gaps']))
    check(sum(ends[k][1]['missing'] for k in range(32))==4*extra['stops'])
    out = dict(seal=digest(seal[name]), send_gap_ns=quantiles(extra['gaps']),
               gap_above_us={str(u):sum(x > u*1000 for x in extra['gaps']) for u in (100,1000,10000)},
               recovered_lag_ns=quantiles(extra['lag']), offsets={})
    for k in PROFILES:
        if k in (CLEAN, ALL_MISSING):
            out['clean' if k==CLEAN else 'untagged']=dict(
                calls={g:dict(v) for g,v in scores[k].items()},
                end={str(d):dict(v) for d,v in ends[k].items()})
        else:
            out['offsets'][str(k)] = dict(
                lost=[scores[k]['loss'][f] for f in COLUMNS],
                all=[scores[k]['total'][f] for f in COLUMNS],
                phase=[[scores[k]['q'+str(q)][f] for f in COLUMNS] for q in range(6)],
                end=[[ends[k][d][f] for f in WITHDRAW] for d in (0,1,30)])
    print(name, len(extra['gaps']), extra['stops'], out['send_gap_ns'],
          out['gap_above_us'],out['recovered_lag_ns'])
    print('lost all', out['untagged']['calls']['total'], out['untagged']['end']['1'])
    return out


if __name__ == '__main__':
    pins = json.loads((HERE/'seal385.json').read_bytes())
    result = dict(calls=COLUMNS, stops=WITHDRAW, delays_ms=[0,1,30])
    for name in PINS:
        result[name]=cohort(name, pins)
    store('results385.json', result)
