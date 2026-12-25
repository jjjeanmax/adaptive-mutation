"""Paired timings with separate validated invocations and arbitrary ordering."""
from pathlib import Path
import random
import sqlite3
import sys
from time import perf_counter_ns as clock
import local139c as c
from local139c import p,m, Query,Completion,Prepared,HERE,LAB,check,digest,coded,save
from phase_request_fast import LocalRead

SEED = 139700
NAME = 'local139d_trace'


def collect(root):
    p.provenance(root)
    rng = random.Random(SEED)
    model = p.models()
    db = sqlite3.connect(':memory:')
    db.execute('CREATE TABLE t(k INTEGER PRIMARY KEY, v INTEGER)')
    db.executemany('INSERT INTO t VALUES(?,?)',((i,i) for i in range(256)))
    db.commit()
    data = {}
    for rep in range(3):
        for i,r in enumerate(m.source(root)):
            views = [None,Prepared(*model),LocalRead(*model)]
            objects = {}
            rows,updates = [],[]
            for tick,g in p.groupby(m.incoming(r),lambda row:row[0]):
                group = []
                for _,(request,before,obj,method),(after,status) in g:
                    q = Query(request,before,objects.setdefault(obj,len(objects)),method)
                    owner = Query(*q)
                    order = [0,1,2]
                    rng.shuffle(order)
                    trio = {k:c.issue(db,1,q,owner,tick,2 if k else 0,None,views[k],None) for k in order}
                    rows.append([order,trio[0][0],trio[1],trio[2]])
                    group.append(Completion(owner,after,status))
                group = tuple(group)
                costs = [0,0]
                for k in ([1,2] if rng.getrandbits(1) else [2,1]):
                    start = clock()
                    check(views[k].commit(tick,group,complete=True))
                    costs[k-1] = clock()-start
                updates.append(costs)
            data[f'{rep}/{i}'] = [coded(rows),coded(updates)]
        print(rep,flush=True)
    db.close()
    return dict(seed=SEED,files={x.name:digest(x) for x in
                (Path(__file__),Path(c.__file__),HERE/'PLAN139D.md',HERE/'trace139.json',
                 LAB/'phase_request_fast.py',LAB/'phase_request_precompute.py')},runs=data)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/(NAME+'.json')).exists())
    save(NAME,collect(Path(sys.argv[1])),sys.argv[2:])
