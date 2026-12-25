"""Paired SQLite replay. Seal the measured tape before reading the reference."""
from collections import Counter, defaultdict
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as clock

import request139 as p
from request139 import HERE, Query, check, digest, m, save
from phase_request_history import ALL, LIMIT, query_ok
from score130 import clock_summary

SEED = 141701
NAME = 'timing141_trace'


def pins():
    import request141 as model
    files = (Path(__file__), Path(model.__file__), p.LAB/'phase_request_structure.py',
             p.LAB/'phase_request_history.py',
             HERE/'PLAN141T.md', HERE/model.PLAN, HERE/(model.TABLE+'.json'),
             HERE/'score138.py', HERE/'measure138.py')
    return {f.name:digest(f) for f in files}


def issue(db, n, tick, q, active, predictor):
    start = clock()
    cursor = db.execute('SELECT v FROM t WHERE k < ?', (n,))
    if predictor is not None:
        mask = predictor.infer(tick,q)
        if not (query_ok(active) and query_ok(q) and q == active
                and type(mask) is int and 0 < mask <= ALL):
            mask = ALL
        ready = clock()-start
    total = sum(v for v, in cursor)
    duration = clock()-start
    check(total==n*(n-1)//2 and duration>0)
    return duration if predictor is None else (ready,duration,mask)


def collect(root):
    from request141 import fitted, groups, Predictor
    p.provenance(root)
    table = fitted()
    rng = Random(SEED)
    data = {}
    with closing(sqlite3.connect(':memory:')) as db:
        db.execute('CREATE TABLE t(k INTEGER PRIMARY KEY, v INTEGER)')
        db.executemany('INSERT INTO t VALUES(?,?)', ((i,i) for i in range(256)))
        db.commit()
        for n in (1,256):
            for i,run in enumerate(m.source(root)):
                predictor = Predictor(table)
                rows,updates = [],[]
                for tick,group in groups(m.incoming(run)):
                    for item in group:
                        q = item.query
                        active = Query(*q)
                        first = rng.randrange(2)
                        pair = {k:issue(db,n,tick,q,active,predictor if k else None)
                                for k in (first,1-first)}
                        rows.append((first,pair[0],*pair[1]))
                    start = clock()
                    predictor.commit(tick,group)
                    updates.append(clock()-start)
                    check(predictor.valid)
                data[f'{n}/{i}'] = (rows,updates)
    return dict(pins=pins(),seed=SEED,sha256=sha256(p.pack(data)).hexdigest(),
                measurements=p.coded(data))


def tally(stats, phase, control, ready, end, mask):
    check(all(type(x) is int for x in (control,ready,end,mask)))
    check(control>0 and 0<=ready<=end and end>0 and 0<mask<=ALL)
    exact = mask==1<<phase
    stats['n'] += 1
    stats['right'] += int(exact)
    stats['timely'] += int(exact and ready<min(control,end,LIMIT))
    stats['excluded'] += int(not mask & (1<<phase))
    stats['ambiguous'] += int(mask.bit_count()>1)
    stats['tie_control'] += int(ready==control)
    stats['late_handler'] += int(ready>=end)
    stats['late_limit'] += int(ready>=LIMIT)


def score(root):
    from request141 import fitted, groups, Predictor
    from score138 import reference
    p.provenance(root)
    tape = p.read(NAME)
    check(tape['seed']==SEED and tape['pins']==pins())
    data = p.unpack(tape['measurements'])
    check(sha256(p.pack(data)).hexdigest()==tape['sha256'])
    table = fitted()
    rng = Random(SEED)
    result = {}
    for n in (1,256):
        counts,costs = defaultdict(Counter),defaultdict(list)
        for i,run in enumerate(m.source(root)):
            predictor = Predictor(table)
            rows,updates = data.pop(f'{n}/{i}')
            refs = reference(run)
            check(len(refs)==len(rows))
            j = 0
            for (tick,group),update in zip(groups(m.incoming(run)),updates,strict=True):
                check(type(update) is int and update>=0)
                costs['update'].append(update)
                for item in group:
                    first,control,ready,end,mask = rows[j]
                    check(first==rng.randrange(2) and predictor.infer(tick,item.query)==mask)
                    phase = refs[j][3]
                    for cell in ('all',f'q{phase}'):
                        tally(counts[cell],phase,control,ready,end,mask)
                    for k,v in (('control',control),('ready',ready),('end',end),('delta',end-control)):
                        costs[k].append(v)
                    j += 1
                predictor.commit(tick,group)
                check(predictor.valid)
            check(j==len(rows))
        check(counts['all']['n']==6088 and len(counts)==7)
        for cell in counts.values():
            cell['both'] = 5*cell['timely']>=4*cell['n'] and 20*cell['excluded']<=cell['n']
        result[n] = dict(counts=counts,ns={k:clock_summary(v) for k,v in costs.items()})
    check(not data)
    return dict(trace=digest(HERE/(NAME+'.json')),timing=result)


if __name__=='__main__':
    root = Path(sys.argv[1])
    if '--score' in sys.argv:
        check(sys.argv[2:] in (['--score'],['--score','--write']))
        save('result141t',score(root),sys.argv[3:])
    else:
        check(sys.argv[2:]==['--write'] and not (HERE/(NAME+'.json')).exists())
        save(NAME,collect(root),sys.argv[2:])
