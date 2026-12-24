"""Reproduce the responses, then partition stale answers. Labels never enter inference."""
from bisect import bisect_left, bisect_right
from collections import Counter
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure95 as worker
from score95 import (START, STEP, MODES, read, require, schedule,
                     reference, HERE, HORIZON, PROFILES, Decimal)


def stale_rows(log, ts, qs, events):
    clock = schedule(log)
    received = [Decimal(str(e['received_s']))*1000000000 for e in events]
    occurred = [Decimal(str(e['occurred_s']))*1000000000 for e in events]
    require(received == sorted(received), 'receipt order')
    result = Counter()
    for i in range(0,len(log)-1,4):
        t = START + STEP*i
        u = t + STEP
        end = clock[i+1]
        require(end < HORIZON, 'unexpected censoring')
        j = bisect_left(ts,t)-1
        k = bisect_right(ts,end)-1
        now, _, call = log[i+1][1:4]
        if qs[j] != call or qs[k] == call:
            continue
        result['stale'] += 1
        result['multiple_changes'] += int(k-j > 1)
        if ts[k] >= u:
            status = 'at_or_after_observation_cut'
        elif not any(occurred[n] >= ts[k] for n in range(
                bisect_left(received, ts[k]), bisect_left(received, u))):
            status = 'no_new_event'
        else:
            status = 'event_seen'
        reason = ('same_wrong' if now == call else 'unknown' if now == 6 else
                  'now_right' if now == qs[k] else 'different_wrong')
        result[status] += 1
        result[reason] += 1
        result[status+'_'+reason] += 1
        result['current_q'+str(qs[k])] += 1
    return result


def reproduce(root,mode):
    d = read(mode+'95_trace')
    r = read(mode+'95_result')
    require(d['selection'] == worker.PIN and r['trace'] == worker.sha(HERE/(mode+'95_trace.json')),
            'wrong input')
    pair, heads, model = worker.load(worker.PIN)
    profiles = {p:Counter() for p in PROFILES}
    n = 0
    for i, ((record, key, events), (uid, log)) in enumerate(zip(
            worker.streams(worker.data(root),mode), d['runs'], strict=True)):
        require(record['run_id'] == uid, 'wrong run')
        scope = ('reproduction', str(i))
        for (t, batch), saved in zip(worker.slices(events,worker.DENSE),log,strict=True):
            status, y, z, joint = pair.cut(scope,t,batch,worker.SOURCES)
            phase = heads['density'].score(y,status) if z is None else heads['recurrence'].score(z,status)
            calls = worker.predict(joint, model)
            expected = [worker.code(phase.possible)] + [worker.code(calls[k][0]) for k in worker.METHODS[1:]]
            for name in worker.METHODS[1:]:
                prob = calls[name][1]
                peak = max(prob) if prob else None
                expected += [prob.index(peak), round(peak*1000000), round(prob[-1]*1000000)] if prob else [-1]*3
            require(saved[1:] == expected, 'answer or posterior changed')
            n += 1
        pair.close(scope)
        if i >= 36:
            ts, qs = reference(record)
            profiles[record['profile']].update(stale_rows(log,ts,qs,events))
    require(n == 120204, 'missing replay')
    sums = sum(profiles.values(),Counter())
    counts = r['r06']['onset']
    require(counts['deadline'] == 0 and sums['stale'] == counts['late'] and
            sums['stale'] + counts['wrong'] - counts['change_interpreted_as_current'] == counts['use_wrong'],
            'at-use disagreement')
    return dict(mode=mode, trace=r['trace'], matched_rows=n, stale_by_profile=profiles,
                stale=sums, verification='replayed_predictions_and_quantized_probabilities')


if __name__ == '__main__':
    root, mode, *flags = sys.argv[1:]
    require(mode in MODES and flags in ([], ['--write']), 'mode')
    with worker.threadpool_limits(limits=1):
        output = reproduce(Path(root),mode)
    if flags:
        with (HERE/(mode+'95_check.json')).open('x',encoding='utf8',newline='\n') as f:
            json.dump(output,f,sort_keys=True,indent=1)
            f.write('\n')
    else:
        require(output == read(mode+'95_check'), 'changed verification')
    print(mode,output['matched_rows'], output['stale']['stale'], output['stale']['event_seen'])
