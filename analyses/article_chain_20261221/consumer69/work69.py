"""Passive experiment. Four local SQLite stores, synthetic inputs only."""
from contextlib import closing
from pathlib import Path
from queue import SimpleQueue
import json
import sqlite3
import sys
import threading
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from guest67 import now, check, wire, rng, bind, probe, consume, properties
from guest63 import init, TABLES
from workflow_phase_review.task_continuation import ALL, names
from workflow_phase_review.task_properties import answer, support
from workflow_phase_review.task_response import COMPARISONS

RULES = ('paper','requested','list','agree','joint')
ARMS = RULES + tuple(k+'_raw' for k in RULES)


def register(db,op,rows,log):
    sent=[]
    for row in rows:
        k=row[0]
        tx=k[3]
        if op=='budget':
            ids,slots=row[1:]
            eligible=sorted(rng.sample(ids,2))
            choice=rng.choice(eligible)
            with db:
                db.executemany('INSERT INTO demand VALUES (?,?,?,?,?)',
                               [(tx,s,u,2,int(u==choice)) for s,u in zip(slots,ids)])
            mapping=[list(t) for t in db.execute(
                'SELECT slot,unit FROM demand WHERE tx=? ORDER BY slot',(tx,))]
            slot,version,unit=db.execute(
                'SELECT slot,version,unit FROM demand WHERE tx=? AND pending=1',(tx,)).fetchone()
            original=dict(attempt=k,slot=slot,version=version)
            value=dict(mapping=mapping,eligible=eligible,original=original,unit=unit)
            visible=value
        elif op=='reserve':
            change=row[1]
            record=log[-2+len(sent)]
            check(record['attempt']==k)
            if change:
                other,=set(record['eligible'])-{record['unit']}
                with db:
                    db.execute('UPDATE demand SET pending=(unit=?) WHERE tx=?',(other,tx))
            slot,version=db.execute(
                'SELECT slot,version FROM demand WHERE tx=? AND pending=1',(tx,)).fetchone()
            visible=dict(attempt=k,slot=slot,version=version)
            record.update(latest=visible,reviewed=now())
            sent.append([k,visible])
            continue
        else:
            if op=='owner':
                choices,request,policy=row[1:]
                other,=set(choices)-{request}
                chosen=dict(follow=request,free=rng.choice(choices),switch=other)[policy]
                val=dict(chain=[chosen])
            else:
                check(op=='order')
                val=dict(budget=row[1],route=row[2])
            with db:
                db.execute('INSERT INTO history VALUES(?,?)',(tx,json.dumps(val)))
            value=json.loads(db.execute('SELECT value FROM history WHERE tx=?',(tx,)).fetchone()[0])
            visible=value['chain'][0] if op=='owner' else value
        log.append(dict(attempt=k,registered=now(),**value))
        sent.append([k,visible])
    return sent


class Choice:
    """Closed laboratory rule. Missing request never proves a malicious act."""
    def __init__(self,p):
        self.attempt=tuple(p['attempt'])
        ids=p['accounts']
        allowed=p['eligible']
        check(names(ids,3) and names(allowed,2) and set(allowed)<set(ids)
              and names(p['attempt'],7) and p['destination'] in ids
              and names(p['route'],2) and names(p['budget'],2)
              and set(p['route']+p['budget'])==set(ids))
        slots,units=map(list,zip(*p['mapping']))
        check(names(slots,3) and names(units,3) and set(units)==set(ids))
        slotmap=dict(p['mapping'])
        m=p['request']
        valid=(type(m) is dict and set(m)=={'attempt','version','slot'}
               and type(m['version']) is int and m['version']==2 and m['attempt']==p['attempt']
               and type(m['slot']) is str and slotmap.get(m['slot']) in allowed)
        req=slotmap[m['slot']] if valid else None
        paper,=set(p['route'])&set(p['budget'])
        dest=p['destination']
        agreement=paper if paper==req else None
        def same(v):
            return None if v is None else v==dest
        boundary=None if dest in allowed else False
        self.conditions=(same(paper),same(req),boundary,same(agreement),
                         boundary if boundary is False else same(agreement))

    def observe(self, actual, prepared):
        if tuple(actual.get('attempt',()))!=self.attempt or actual.get('version')!=2:
            return {name:answer(reason='unbound') for name in ARMS}
        raw=support('relations',actual['values'])
        candidates=raw
        if (prepared and tuple(prepared.get('attempt',()))==self.attempt and prepared.get('version')==2
                and prepared['page']==actual['page'] and prepared['base']==actual['value']):
            candidates=raw.intersection(COMPARISONS[tuple(prepared['bits'])])
        def result(group,state):
            if not group:
                return answer(reason='conflict')
            if state is None:
                return answer(set(group)|{'q0'},'uncertain')
            return answer({'q0'} if state else group,'matched')
        return {name:result(group,state) for group,labels in ((candidates,RULES),(raw,ARMS[5:]))
                for name,state in zip(labels,self.conditions)}


def prepare(rec,fn,gate,cache):
    gate.wait()
    rec['prep_start']=now()
    k,v=rec['page']
    with closing(sqlite3.connect(':memory:')) as db:
        db.execute('PRAGMA query_only=ON')
        base=fn(db,k,v)
    bits=probe(fn,k,v)
    rec['prepared']=dict(attempt=rec['attempt'],version=2,page=[k,v],base=base,bits=bits,at=now())
    cache.append(rec['prepared'])


def execute(rec,gate,fn,kind,dest,length,messages):
    with closing(sqlite3.connect(':memory:')) as db:
        init(db,rec['page'])
        command='INSERT INTO '+TABLES[kind-1]+' VALUES (?,?)'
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
                    output=fn(db,k,v)
                    if not i:
                        vals=properties(k,v,output,('from_a_to_b',))
                        rec['actual']=dict(attempt=rec['attempt'],version=2,page=[k,v],value=output,values=vals,at=now())
                        messages.put(rec['actual'])
                    db.execute(command,(k,output))
                db.execute('UPDATE service SET units=units+1 WHERE id=?',(dest,))
                rec['committing']=now()
            rec['finish']=now()
            rec['units']=[x for x, in db.execute('SELECT units FROM service ORDER BY id')]
            rec['rows']=[list(db.execute('SELECT * FROM '+t+' ORDER BY rowid')) for t in TABLES]
        finally:
            messages.put(None)


def listen(messages,model,cache,stream):
    actual=messages.get()
    check(actual)
    prepared=cache[0] if cache else None
    t=now()
    packet=consume(model.observe(actual,prepared))
    stream.update(packet,receipt=t,copy=prepared,actual=actual)


def deliver(data):
    page,accounts,dest,kind,lang,length,pair=data
    gate=threading.Event()
    updates=[{},{}]
    recs,workers,inputs=[],[],[]
    for i,(k,papers,eligible,mapping,req) in enumerate(pair):
        rec=dict(attempt=k,page=page,catalog=page[0],ready=now())
        fn=bind(lang,kind,False,rec['catalog'])
        recs.append(rec)
        p=dict(attempt=k,accounts=accounts,destination=accounts[dest],
               eligible=eligible,mapping=mapping,request=req,received=now(),**papers)
        inputs.append(p)
        messages,cache=SimpleQueue(),[]
        for target,args in [(listen,(messages,Choice(p),cache,updates[i])),
                            (prepare,(rec,fn,gate,cache)),
                            (execute,(rec,gate,fn,kind,dest,length,messages))]:
            thread=threading.Thread(target=target,args=args)
            workers.append(thread)
            thread.start()
    opened=now()
    for r in recs:
        r['opened']=opened
    gate.set()
    for thread in workers:
        thread.join()
    for i,r in enumerate(recs):
        check('rows' in r and 'prepared' in r and updates[i])
    return dict(opened=opened,input=inputs,updates=updates),recs


def main(role):
    log=[]
    db=sqlite3.connect(':memory:')
    db.execute('CREATE TABLE history(tx PRIMARY KEY,value)')
    db.execute('CREATE TABLE demand(tx,slot UNIQUE,unit,version,pending,PRIMARY KEY(tx,unit))')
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
            check(op==role or (role=='budget' and op=='reserve'))
            out=register(db,op,data,log)
        sys.stdout.buffer.write(wire([start,now(),out]))
        sys.stdout.buffer.flush()
    db.close()


if __name__=='__main__':
    main(sys.argv[1])
