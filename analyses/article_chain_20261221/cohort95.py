"""Paired, retrospective diagnostic on failures identified before series 95."""
from bisect import bisect_left, bisect_right
from collections import Counter
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import context95
import measure95 as worker
from score95 import reference, read, require, HERE, START, STEP, HORIZON, schedule, MODES


def compare(ts, qs, events, old, log):
    previous = context95.schedule(old)
    current = schedule(log)
    results = Counter()
    stream = context95.Received(events)
    for i in range(0,len(log)-3,4):
        t = START+i*STEP
        u = t+3*STEP
        k = i+3
        j = bisect_left(ts,t)-1
        at = bisect_right(ts,previous[k])-1
        if qs[j] != old[k][2] or qs[at] == old[k][2]:
            continue
        results['stale'] += 1
        if ts[at] >= u or not stream.visible(ts[at],u):
            continue
        require(current[k] < HORIZON, 'censored receipt')
        results['seen'] += 1
        live = bisect_right(ts,current[k])-1
        results['changed_between_receipts'] += int(live != at)
        for name, call in zip(worker.METHODS,log[k][1:4],strict=True):
            for clock, role in (('old',qs[at]),('new',qs[live])):
                status = 'correct' if call == role else 'unknown' if call == 6 else 'wrong'
                results[f'{clock}_{name}_{status}'] += 1
    return results


def run(root,mode):
    prior = read(mode+'94_trace')
    new = read(mode+'95_trace')
    for num in ['94','95']:
        require(worker.sha(HERE/(mode+num+'_trace.json')) == read(mode+num+'_result')['trace'], 'input')
    c = Counter()
    for pos, ((record, _, events), (pid, old), (uid, log)) in enumerate(zip(
            worker.streams(worker.data(root),mode),prior['runs'],new['runs'],strict=True)):
        require(uid == pid == record['run_id'], 'order')
        if pos < 36:
            continue
        c.update(compare(*reference(record),events,old,log))
    check = read(mode+'94_check')['stale']
    require(c['stale'] == check['stale'] and c['seen'] == check['event_seen'] and
            c['old_recurrence_correct'] == check.get('event_seen_now_right',0),
            (mode,c,check))
    for m in worker.METHODS:
        for clock in ('old','new'):
            require(sum(c[f'{clock}_{m}_{status}'] for status in ('correct','unknown','wrong')) == c['seen'],
                    'accounting')
    return c


if __name__ == '__main__':
    root, *flags = sys.argv[1:]
    require(flags in ([],['--write']), 'arguments')
    d = {mode:run(Path(root),mode) for mode in MODES}
    if flags:
        with (HERE/'cohort95.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(d,f,indent=1,sort_keys=True)
            f.write('\n')
    else:
        require(d == read('cohort95'), 'different counts')
    print(d['loss'])
