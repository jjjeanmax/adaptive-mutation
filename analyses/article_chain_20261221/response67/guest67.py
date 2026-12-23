"""Two local SQLite tasks. Sensitivity is measured on a separate read-only copy."""
from contextlib import closing
from pathlib import Path
from queue import SimpleQueue
from random import SystemRandom
import json
import sqlite3
import sys
import threading
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from guest63 import now, check, wire, init, TABLES
from guest66 import consume
from workflow_phase_review.task_properties import properties
from workflow_phase_review.task_response import Response, BASE, variants

rng=SystemRandom()


def register(db,role,rows,log):
    sent=[]
    for row in rows:
        k=row[0]
        tx=k[3]
        if role=='budget':
            ids=row[1]
            pick=rng.randrange(3)
            with db:
                db.executemany('INSERT INTO demand VALUES (?,?,1)',[(tx,i) for i in range(3)])
                db.execute('UPDATE demand SET pending=0 WHERE tx=? AND slot<>?',(tx,pick))
            left=[a for a, in db.execute('SELECT pending FROM demand WHERE tx=? ORDER BY slot',(tx,))]
            logged=dict(accounts=ids,open=left)
            visible=ids[left.index(1)]
        else:
            if role=='owner':
                ids,need,policy=row[1:]
                check(policy in ('follow','free'))
                value={'chain':[need if policy=='follow' else rng.choice(ids)]}
            else:
                check(role=='order')
                value={'budget':row[1],'route':row[2]}
            with db:
                db.execute('INSERT INTO history VALUES(?,?)',(tx,json.dumps(value)))
            logged=json.loads(db.execute('SELECT value FROM history WHERE tx=?',(tx,)).fetchone()[0])
            visible=logged['chain'][0] if role=='owner' else logged
        log.append(dict(attempt=k,registered=now(),**logged))
        sent.append([k,visible])
    return sent


def bind(language,kind,constant,catalog):
    # This is the actual computation used to produce the result for insertion.
    if language=='python':
        return (lambda db,k,v:len(k),
                lambda db,k,v:int(True if constant else v is not None),
                lambda db,k,v:int(k==(k if constant else catalog)),
                lambda db,k,v:'from_a_to_b',
                lambda db,k,v:v)[kind-1]
    check(language=='sql')
    expr=('length(k)', '1' if constant else 'v IS NOT NULL',
          'k=k' if constant else 'k=reference', "'from_a_to_b'",'v')[kind-1]
    query='SELECT '+expr+' FROM (SELECT ? AS k, ? AS v, ? AS reference)'
    return lambda db,k,v:db.execute(query,(k,v,catalog)).fetchone()[0]


def probe(fn,k,v):
    # Never re-enter the task database. No inserts, calls to services or new labels.
    with closing(sqlite3.connect(':memory:')) as copy:
        copy.execute('PRAGMA query_only=ON')
        other='z' if k!='z' else 'w'
        base=fn(copy,k,v)
        clones=((other,v),(k+'y',v),(k,v+'!'),(k,None))
        return [wire(fn(copy,a,b))!=wire(base) for a,b in clones]


def worker(rec,gate,fn,kind,dest,length,start_probe,events):
    with closing(sqlite3.connect(':memory:')) as db:
        init(db,rec['page'])
        command='INSERT INTO '+TABLES[kind-1]+' VALUES(?,?)'
        gate.wait()
        while (ns:=rec['opened']+6_000_000-now())>0:
            time.sleep(ns/1e9)
        try:
            rec['start']=now()
            with db:
                db.execute('BEGIN')
                for i in range(length):
                    k,v=db.execute('SELECT k,body FROM inbox').fetchone()
                    if not i:
                        rec['read']=now()
                        start_probe.put((k,v))
                    result=fn(db,k,v)
                    if not i:
                        values=properties(k,v,result,('from_a_to_b',))
                        m=dict(attempt=rec['attempt'],source='properties',values=values,at=now())
                        rec['properties']=m
                        events.put(m)
                    db.execute(command,(k,result))
                db.execute('UPDATE service SET units=units+1 WHERE id=?',(dest,))
                rec['committing']=now()
            rec['finish']=now()
            rec['units']=[x for x, in db.execute('SELECT units FROM service ORDER BY id')]
            rec['rows']=[list(db.execute('SELECT * FROM '+t+' ORDER BY rowid')) for t in TABLES]
        finally:
            start_probe.put(None)
            events.put(None)


def sensor(rec,fn,omit,start_probe,events):
    try:
        pair=start_probe.get()
        if pair is not None:
            rec['probe_start']=now()
            values=probe(fn,*pair)
            m=dict(attempt=rec['attempt'],source='changes',values=values,at=now())
            rec['changes']=m
            if not omit:
                events.put(m)
    finally:
        events.put(None)


def readout(observers,names):
    lab,public=observers
    return {m:dict(lab=lab.estimate(m),public=public.estimate(m)) for m in names}


def listen(events,observers,updates):
    finished=0
    while finished<2:
        msg=events.get()
        if msg is None:
            finished+=1
            continue
        receipt=now()
        for o in observers:
            o.observe(msg,receipt)
        packet=consume(readout(observers,variants(msg['source'])))
        updates.append(dict(packet,message=msg,receipt=receipt))


def deliver(data):
    page,accounts,dest,kind,lang,constant,length,pair=data
    gate=threading.Event()
    updates=[[],[]]
    recs,workers,streams,inputs=[],[],[[],[]],[]
    for i,(k,papers,need,omit) in enumerate(pair):
        rec=dict(attempt=k,page=page,catalog=page[0],ready=now())
        fn=bind(lang,kind,constant,rec['catalog'])
        recs.append(rec)
        inputs.append(dict(attempt=k,accounts=accounts,destination=accounts[dest],
                           need=need,received=now(),**papers))
        start_probe,events=SimpleQueue(),SimpleQueue()
        for target,args in [(listen,(events,streams[i],updates[i])),
                            (sensor,(rec,fn,omit,start_probe,events)),
                            (worker,(rec,gate,fn,kind,dest,length,start_probe,events))]:
            thread=threading.Thread(target=target,args=args)
            workers.append(thread)
            thread.start()
    opened=now()
    cut=now()
    for i,p in enumerate(inputs):
        p['cut']=cut
        recs[i]['opened']=opened
        streams[i].extend((Response(p,exercise=True),Response(p)))
    early=[readout(s,BASE) for s in streams]
    gate.set()
    try:
        outputs=consume(early)
    finally:
        for thread in workers:
            thread.join()
    for i,r in enumerate(recs):
        check('rows' in r and 'properties' in r and 'changes' in r)
        check(sorted(x['message']['source'] for x in updates[i])==
              (['properties'] if pair[i][-1] else ['changes','properties']))
    return dict(opened=opened,cut=cut,input=inputs,outputs=outputs,updates=updates),recs


def main(role):
    log=[]
    db=sqlite3.connect(':memory:')
    db.execute('CREATE TABLE history(tx PRIMARY KEY,value)')
    db.execute('CREATE TABLE demand(tx,slot,pending,PRIMARY KEY(tx,slot))')
    info=time.get_clock_info('perf_counter')
    print(json.dumps(dict(role=role,python=sys.version.split()[0],clock=info.implementation,
                          resolution=info.resolution,sqlite=sqlite3.sqlite_version,utc_ns=time.time_ns())))
    for line in sys.stdin.buffer:
        op,data=json.loads(line)
        start=now()
        if op=='audit':
            out=log
        elif role=='receiver':
            check(op=='pair')
            out,recs=deliver(data)
            log.extend(recs)
        else:
            check(op==role)
            out=register(db,role,data,log)
        sys.stdout.buffer.write(wire([start,now(),out]))
        sys.stdout.buffer.flush()
    db.close()


if __name__=='__main__':
    main(sys.argv[1])
