"""Paired local check of the first observation on two sizes of harmless work."""
from pathlib import Path
import random
import sqlite3
import sys
from time import perf_counter_ns as clock
import request139 as p
from request139 import m, Query, Completion, RunHistory, HERE, LAB, check, digest, coded, save
from phase_request_precompute import Prepared
from phase_request_preview import Proposal,consume
from phase_request_history import ALL, LIMIT

SEED = 139688
NAME = 'local139c_trace'


def issue(db,n,q,active,tick,mode,h,fast,model):
    start = clock()
    if mode==1:
        answer = p.estimate(*model,h.snapshot(tick,q))
        sent = clock()
        value = consume(Proposal(q,start,answer),active,sent,clock(),live=True)
    elif mode==2:
        value = fast.read(tick,q,active,start,clock(),live=True)
    if mode:
        ready = clock()
    total = sum(v for v, in db.execute('SELECT v FROM t WHERE k < ?', (n,)))
    end = clock()
    check(total==n*(n-1)//2 and end>start)
    if not mode:
        return (end-start,)
    check(ready>=start and end>ready)
    return end-start,ready-start,value if ready-start<LIMIT else ALL


def collect(root):
    p.provenance(root)
    rng = random.Random(SEED)
    model = p.models()
    db = sqlite3.connect(':memory:')
    db.execute('CREATE TABLE t(k INTEGER PRIMARY KEY, v INTEGER)')
    db.executemany('INSERT INTO t VALUES(?,?)',((i,i) for i in range(256)))
    db.commit()
    data = {}
    for size in (1,256):
        for i,r in enumerate(m.source(root)):
            h = RunHistory('lineage')
            fast = Prepared(*model)
            objects = {}
            rows,updates = [],[]
            for tick,g in p.groupby(m.incoming(r),lambda row:row[0]):
                group = []
                for _,(request,before,obj,method),(after,status) in g:
                    q = Query(request,before,objects.setdefault(obj,len(objects)),method)
                    owner = Query(*q)
                    order = [0,1,2]
                    rng.shuffle(order)
                    trio = {k:issue(db,size,q,owner,tick,k,h,fast,model) for k in order}
                    rows.append([order,trio[0][0],trio[1],trio[2]])
                    group.append(Completion(owner,after,status))
                group = tuple(group)
                h.commit(tick,group,complete=True)
                start = clock()
                check(fast.commit(tick,group,complete=True))
                updates.append(clock()-start)
                check(h.valid)
            data[f'{size}/{i}'] = [coded(rows),coded(updates)]
        print(size,flush=True)
    db.close()
    return dict(seed=SEED,source=digest(Path(__file__)),plan=digest(HERE/'PLAN139C.md'),
                model=digest(HERE/'table139.json'),original=digest(HERE/'trace139.json'),
                cache=digest(LAB/'phase_request_precompute.py'),
                consumer=digest(LAB/'phase_request_preview.py'),runs=data)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/(NAME+'.json')).exists())
    save(NAME,collect(Path(sys.argv[1])),sys.argv[2:])
