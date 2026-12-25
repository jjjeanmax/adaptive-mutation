"""Paired SQLite measurements of both fields from one streaming decision."""
from collections import defaultdict, Counter
from contextlib import closing
from pathlib import Path
from random import Random
import sqlite3
import sys
import stream141 as v
import timing141 as t
from stream141 import p, read, save, digest, check, HERE
from timing141 import clock, clock_summary
from phase_request_observer import Query, Completion, Witness, Observer

SEED = 141903
MODES = ('clean','single','bursts','empty')
SIZES = (1,256)
NAME = 'cost141_trace'


def pins():
    return {f.name:digest(f) for f in (Path(__file__),HERE/'PLAN141C.md',HERE/'timing141.py',
            HERE/'stream141.json',HERE/'stream141.py',HERE/'recover141.py',HERE/'table139.json',
            p.LAB/'phase_request_observer.py',p.LAB/'phase_request_transition.py',
            p.LAB/'phase_request_partial.py')}


def read_pair(db,n,obs,tick,q,first):
    current = Query(*q)
    for k in (first,1-first):
        start = clock()
        cursor = db.execute('SELECT v FROM t WHERE k < ?',(n,))
        if k:
            answer = obs.decide(tick,q,current,live=True)
            ready = clock()-start
        total = sum(v for v, in cursor)
        elapsed = clock()-start
        check(total==n*(n-1)//2 and elapsed>0)
        if k:
            duration = elapsed
        else:
            control = elapsed
    check(answer.reason!='invalid')
    return answer,(control,ready,duration)


def collect(root):
    import request141 as f
    p.provenance(root)
    rng = Random(SEED)
    model = p.models()
    batches = {}
    sealed = read('stream141')['marks']
    with closing(sqlite3.connect(':memory:')) as db:
        db.execute('CREATE TABLE t(k INTEGER PRIMARY KEY, v INTEGER)')
        db.executemany('INSERT INTO t VALUES(?,?)',((j,j) for j in range(256)))
        db.commit()
        for i,r in enumerate(p.m.source(root)):
            rows = p.m.incoming(r)
            objects = {row[1][0]:row[1][2][0] for row in rows}
            # Input schedule only. Each witness is released after its own tick.
            copies = {k:(src,bit) for k,src,bit in v.s.a.support(r['events'])}
            for mode in MODES:
                for n in SIZES:
                    obs = Observer(*model)
                    trace,updates,answers = [],[],[]
                    mask = iter(p.m.losses(len(rows),mode,i) if mode!='empty' else (True,)*len(rows))
                    status = {a[0]:b[1] for _,a,b in rows}
                    for tick,calls in f.groups(rows):
                        batch = []
                        for q,after in calls:
                            ans,times = read_pair(db,n,obs,tick,q,rng.randrange(2))
                            answers.append(ans)
                            trace.append(times)
                            src,bit = copies[q.request,q.before,after,objects[q.request]]
                            w = Witness(q,after,tick,src,bit) if src else None
                            gap = next(mask)
                            batch.append((Completion(q,after,200 if gap else status[q.request],not gap),w))
                        start = clock()
                        check(obs.finish(tick,tuple(batch),complete=True))
                        updates.append(clock()-start)
                    check(p.sha256(p.pack(answers)).hexdigest()==sealed[f'{mode}/{i}'])
                    batches[f'{n}/{mode}/{i}'] = p.coded((answers,trace,updates))
    return dict(seed=SEED,pins=pins(),batches=batches)


def score(root):
    p.provenance(root)
    tape = read(NAME)
    marks = read('stream141')['marks']
    check(tape['pins']==pins() and tape['seed']==SEED)
    runs = tape['batches']
    groups = defaultdict(Counter)
    costs = defaultdict(lambda:defaultdict(list))
    for i,r in enumerate(p.m.source(root)):
        refs = v.s.ref.reference(r)
        for mode in MODES:
            for n in SIZES:
                name = f'{n}/{mode}'
                answers,trace,updates = p.unpack(runs.pop(name+'/'+str(i)))
                check(p.sha256(p.pack(answers)).hexdigest()==marks[f'{mode}/{i}'])
                costs[name]['update'].extend(updates)
                for x,ans,(control,ready,end) in zip(refs,answers,trace,strict=True):
                    for key,time in (('control',control),('ready',ready),('delta',end-control)):
                        costs[name][key].append(time)
                    for result,kind in zip(ans[:2],('cautious','lab')):
                        for tag in ('all',f'q{x[3]}'):
                            t.tally(groups[f'{name}/{kind}/{tag}'],x[3],control,ready,end,result)
    check(not runs)
    for c in groups.values():
        c['both'] = c['timely']*5>=4*c['n'] and c['excluded']*20<=c['n']
    return dict(trace=digest(HERE/(NAME+'.json')),groups=groups,
                ns={k:{v:clock_summary(ts) for v,ts in g.items()} for k,g in costs.items()})


if __name__=='__main__':
    root = Path(sys.argv[1])
    if '--score' in sys.argv:
        check(sys.argv[2:] in (['--score'],['--score','--write']))
        save('cost141',score(root),sys.argv[3:])
    else:
        check(sys.argv[2:]==['--write'] and not (HERE/(NAME+'.json')).exists())
        save(NAME,collect(root),sys.argv[2:])
