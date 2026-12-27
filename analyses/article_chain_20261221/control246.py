"""Штатная сверка ведомостей без сети, с неизменёнными масками 222 и таблицами 246."""
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path
import sqlite3
import sys

import score246 as s
from score246 import cap, check, HERE
from phase_request_attempt_history import AttemptHistory
from phase_request_handler_history import CATALOG, OPEN
from phase_request_worker_history import Call, Result
from phase_request_task_intake import UNKNOWN

OUT = HERE / 'control246.json'
CASES = ('complete','lost_open','lost_first','tied','conflict')
VALUES = tuple(tuple(10*j+i for i in range(1,5)) for j in range(1,4))
PERM = ((0,1,2),(701,19,55))


def database():
    conn=sqlite3.connect(':memory:',isolation_level=None)
    conn.executescript("""
        CREATE TABLE line(book INTEGER, amount INTEGER);
        CREATE TABLE jobs(number INTEGER PRIMARY KEY, approved INTEGER);
    """)
    conn.executemany('INSERT INTO line VALUES (?,?)',
                     [(j,v) for j,row in enumerate(VALUES) for v in row])
    return conn


def prediction(base,scope,stamp,calls,events,tables,conflict=False):
    real=base.estimate(stamp,calls,None)
    outputs=[]
    for call,event,(main,_) in zip(calls,events,real,strict=True):
        prior=scope.before(stamp)
        possible=[cap.profiles(prior,call.method,event)]
        if conflict:
            possible.append((None,None))
        rows={k:table.compare(main,possible) for k,table in tables.items()}
        for values in rows.values():
            check(values[0]==main and all(m & main == m for m in values))
        outputs.append((main,rows))
    return outputs


def trial(conn,model,tables,case,route,perm):
    check(len(route)==5 and case in CASES)
    base=AttemptHistory(model)
    scope=cap.Attempt()
    lost=case=='lost_open'
    opening=Call('opening','initial','POST',0,0 if lost else OPEN)
    check(base.estimate(1,[opening],None)==(UNKNOWN,) and scope.before(1) is None)
    serial=conn.execute('INSERT INTO jobs(approved) VALUES (1)').lastrowid
    current='account'+str(serial)
    bound=conn.execute('SELECT approved FROM jobs WHERE number=?',(serial,)).fetchone()==(1,)
    check(bound)
    status=None if lost else 200
    base.close(1,[(opening,Result('opening',current,status,False),None if lost else bound)])
    scope.closed(1,[('POST',cap.Access(0,opening.kind,None if lost else 99),status)])
    groups=((0,1),(2,),(3,),(4,)) if case=='tied' else tuple((i,) for i in range(5))
    answer=[]
    total=0
    for tick,indices in enumerate(groups,2):
        calls,events=[],[]
        for j in indices:
            missing=case=='lost_first' and j==0
            kind=0 if missing else CATALOG
            calls.append(Call('r'+str(j),current,'GET',0,kind))
            events.append(cap.Access(0,kind,None if missing else perm[route[j]]))
        answer.extend(prediction(base,scope,tick,calls,events,tables,case=='conflict'))
        results,scope_rows=[],[]
        for j,call,event in zip(indices,calls,events,strict=True):
            values=tuple(v for v, in conn.execute(
                'SELECT amount FROM line WHERE book=? ORDER BY amount',(route[j],)))
            check(values==VALUES[route[j]])
            total+=sum(values)
            code=200 if call.kind else None
            results.append((call,Result(call.token,current,code,False),None))
            scope_rows.append(('GET',event,code))
        base.close(tick,results)
        scope.closed(tick,scope_rows)
    check(total==sum(40*(book+1)+10 for book in route))
    return answer,total


def count(table,labels):
    c=Counter()
    for pos,(base,mask) in enumerate(labels):
        c.update(n=1,correct=int(mask==1),unknown=int(mask.bit_count()>1),
                 excluded=int(not mask&1),q3=int(mask==8),
                 new_q3=int(mask==8 and base!=8),new_loss=int(mask&1==0 and base&1!=0),
                 changed=int(base!=mask),eligible=int(base&9==9),
                 first_changed=int(pos==0 and base!=mask),first_q3=int(pos==0 and mask==8))
        c[f'mask_{mask}']+=1
        if mask!=base:
            c[f'from_{base}_to_{mask}']+=1
    for key in ('new_q3','q3','excluded','new_loss','changed'):
        c['jobs_'+key]=int(c[key]>0)
    c['jobs']=1
    table.update(c)


def run():
    data=s.sealed()
    models={k:cap.Evidence(v) for k,v in data['models'].items()}
    check(set(models)==set(cap.MODES))
    model=cap.local.h.model()
    stats=defaultdict(Counter)
    examples={}
    conn=database()
    try:
        for case in CASES:
            for route in product(range(3),repeat=5):
                resp,total=trial(conn,model,models,case,route,PERM[0])
                check((resp,total)==trial(conn,model,models,case,route,PERM[1]))
                for mode in cap.MODES:
                    for idx,arm in enumerate(cap.ARMS):
                        key=f'{case}/{mode}/{arm}'
                        pairs=[(base,rows[mode][idx]) for base,rows in resp]
                        count(stats[key],pairs)
                        if any(mask==8 and mask!=base for base,mask in pairs):
                            examples.setdefault(key,dict(route=route,observed=pairs,total=total))
        check(conn.execute('SELECT count(*) FROM jobs').fetchone()==(2*243*len(CASES),))
    finally:
        conn.close()
    return dict(results=stats,witnesses=examples,tables=s.LOCK,
                model=cap.a.c.digest(HERE/'model222.json'),
                program=cap.a.c.digest(Path(__file__)),corporate=None,delivery=None)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(cap.verify_or_write(OUT,run(),bool(sys.argv[1:])))
