"""Additional replay of earlier 18-second r04 streams from article 2, no refitting."""
from bisect import bisect_left, bisect_right
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import measure98 as worker
import phase_archive82 as earlier
from score98 import require, read, replies, RULES, START, STEP, DUE, verdict, reference

END = 18_000_000_000
TICKS = 357
TRACE = HERE/'earlier98_trace.json'
SCORE = HERE/'earlier98_result.json'


def measure(records):
    require(not TRACE.exists(), 'already measured')
    cmd = [sys.executable,'-I','-B',worker.__file__,'--worker']
    trace = []
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
        try:
            require(json.loads(p.stdout.readline())=='ready', 'worker')
            for record, key, events in worker.streams(records, 'clean'):
                log = []
                for t,batch in worker.slices(events,worker.DENSE[:TICKS]):
                    payload = worker.packet(dict(key=key,end=t,events=batch,sources=worker.SOURCES))
                    start = time.perf_counter_ns()
                    p.stdin.write(payload)
                    p.stdin.flush()
                    ack = json.loads(p.stdout.readline())
                    delay = time.perf_counter_ns()-start
                    require(ack['key']==key and ack['end']==t, 'incorrect reply')
                    log.append([delay, *worker.pack(ack['calls'],ack['probabilities'])])
                trace.append([record['run_id'],log])
        finally:
            p.stdin.close()
        require(p.wait(timeout=20)==0, 'worker exit')
    with TRACE.open('xb') as f:
        f.write(worker.packet(dict(archive=earlier.PIN, selection=worker.PIN, onset=worker.measure95.PIN,
                                   worker=worker.sha(Path(worker.__file__)), runs=trace)))


def clocks(log):
    require(len(log)==TICKS and all(len(row)==23 and type(row[0]) is int and row[0]>0
            and all(type(q) is int and 0<=q<=6 for q in row[1:5]) for row in log),'malformed log')
    end = 0
    received = []
    for i, row in enumerate(log):
        end = max(end,START+STEP*i)+row[0]
        received.append(end)
    return received


def count(log, ts, qs, cells):
    elapsed = clocks(log)
    for i in range(0,TICKS,4):
        t = START+i*STEP
        j = bisect_left(ts,t)-1
        q = qs[j]
        stop = min(END, ts[j+1]) if j+1<len(ts) else END
        for name,(offset,label) in zip(RULES,replies(log[i],log[i+1] if i+1<TICKS else None),strict=True):
            c = cells[name][q]
            at = elapsed[i+offset] if i+offset<TICKS else None
            c['n'] += 1
            c[verdict(q,at,t,stop,label)] += 1
            if at is not None and at<END:
                actual = qs[bisect_right(ts,at)-1]
                received = cells[name][actual]
                received['use_n'] += 1
                received['use_hit'] += label==actual and at<=t+DUE
                received['use_wrong'] += label not in (actual,6)
                received['use_unknown'] += label==6
                received['use_late'] += label==actual and at>t+DUE


def score(records, inventory):
    measured = read('earlier98_trace')
    require(measured['archive']==earlier.PIN and measured['selection']==worker.PIN and
            measured['onset']==worker.measure95.PIN and
            measured['worker']==worker.sha(Path(worker.__file__)), 'archive or model')
    cells = {m:[Counter(dict.fromkeys('n hit wrong unknown late use_n use_hit use_wrong use_unknown use_late'.split(),0))
                for _ in range(6)] for m in RULES}
    for r,(uid,log) in zip(records,measured['runs'],strict=True):
        require(uid==r['run_id'],'wrong run')
        count(log,*reference(r),cells)
    totals = {}
    for method,rows in cells.items():
        total = sum(rows,Counter())
        require(total['n']==6480, 'population')
        for c in rows:
            for pre in ('','use_'):
                require(c[pre+'n']==sum(c[pre+k] for k in ('hit','wrong','unknown','late')), 'accounting')
                c[pre+'pass'] = bool(c[pre+'n'] and 5*c[pre+'hit']>=4*c[pre+'n'] and
                                   20*c[pre+'wrong']<=c[pre+'n'])
            c['pass_both'] = c['pass'] and c['use_pass']
        total['pass_both'] = sum(c['pass_both'] for c in rows)
        totals[method] = total
    return dict(archive=earlier.PIN, trace=worker.sha(TRACE), inventory=inventory, cells=cells, totals=totals)


if __name__=='__main__':
    folder,*args = sys.argv[1:]
    require(args in ([],['--measure'],['--write']), 'arguments')
    records = earlier.read(Path(folder))
    inventory = earlier.verify(records,Path(folder))
    if args==['--measure']:
        measure(records)
    else:
        results = score(records, inventory)
        if args:
            with SCORE.open('x',encoding='utf8',newline='\n') as f:
                json.dump(results,f,indent=1,sort_keys=True)
                f.write('\n')
        else:
            require(results==read('earlier98_result'),'recount')
        print({m:[v[k] for k in ('hit','wrong','use_wrong','pass_both')] for m,v in results['totals'].items()})
