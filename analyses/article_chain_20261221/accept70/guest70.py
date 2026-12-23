"""Passive measurements over local synthetic SQLite tasks."""
from pathlib import Path
import json
import sqlite3
import sys
import threading
import time
from queue import SimpleQueue

sys.path.insert(0,str(Path(__file__).resolve().parent))
import work69
from work69 import (now,check,wire,bind,prepare,execute,consume,answer,support,
                    COMPARISONS,rng)
from workflow_phase_review.task_acceptance import qualify, INDEX, RECEIPT, LOOKUP

ARMS=('previous','reported','reread','papers','combined','reread_raw')
MAX_AGE=250_000_000


def owner(db,rows,log):
    sent=[]
    for k,eligible,need,policy,transfers in rows:
        other,=set(eligible)-{need}
        chosen={'follow':need,'switch':other,'free':rng.choice(eligible)}[policy]
        with db:
            for n,unit in enumerate((need,chosen),1):
                db.execute('INSERT INTO revisions VALUES(?,?,?,?)',(k[3],n,transfers[n-1],unit))
        releases=[dict(attempt=k,revision=rev,transfer=token) for rev,token in db.execute(
            'SELECT rev,token FROM revisions WHERE tx=? ORDER BY rev',(k[3],))]
        unit,=db.execute('SELECT unit FROM revisions WHERE tx=? AND rev=2',(k[3],)).fetchone()
        log.append(dict(attempt=k,registered=now(),chain=[unit],releases=releases))
        sent.append([k,[unit,releases]])
    return sent


def load_current(db,k):
    n,token,unit,active=db.execute(
        'SELECT rev,token,unit,active FROM InboxDone WHERE tx=? ORDER BY rev DESC LIMIT 1',
        (k[3],)).fetchone()
    return dict(attempt=k,revision=n,transfer=token,unit=unit,active=bool(active))


def inbox(db,op,rows,log):
    sent=[]
    for i,(k,data) in enumerate(rows):
        record=log[-2+i]
        check(record['attempt']==k)
        if op=='accept':
            items=[]
            for doc,slot in data:
                check(k==doc['attempt'])
                with db:
                    db.execute('INSERT INTO inbox VALUES(?,?,?,?)',
                               (k[3],doc['revision'],doc['transfer'],slot))
                    db.execute('''INSERT INTO InboxDone
                       SELECT inbox.tx,rev,token,unit,1 FROM inbox JOIN demand USING(tx,slot)
                       WHERE inbox.tx=?''',(k[3],))
                    check(db.execute('SELECT changes()').fetchone()==(1,))
                    db.execute('DELETE FROM inbox WHERE tx=?',(k[3],))
                items.append(load_current(db,k))
            record.update(posted=data,accepted=items,processed=now())
            reply=items
        else:
            check(op=='lookup')
            if data:
                with db:
                    db.execute('UPDATE InboxDone SET active=0 WHERE tx=?',(k[3],))
            reply=load_current(db,k)
            record.update(current=reply,reviewed=now())
        sent.append([k,reply])
    return sent


class Choice:
    def __init__(self,p):
        self.p=p
        self.original=work69.Choice(p)
        self.paper,=set(p['route'])&set(p['budget'])

    def observe(self, actual, prepared, t):
        p=self.p
        base=self.original.observe(actual,prepared)
        if (actual.get('attempt')!=p['attempt'] or actual.get('version')!=2
                or actual['at']>=t):
            return {k:answer(reason='unbound') for k in ARMS}
        raw=support('relations',actual['values'])
        candidates=raw
        if (prepared and prepared['at']<t and prepared['attempt']==p['attempt']
                and prepared['version']==2 and prepared['page']==actual['page']
                and prepared['base']==actual['value']):
            candidates=raw.intersection(COMPARISONS[tuple(prepared['bits'])])
        def unit(refresh):
            return qualify(p['attempt'],p['eligible'],p['receipts'],at=t,
                           max_age=MAX_AGE,refresh=refresh).unit
        def score(who,pool=candidates):
            if not pool:
                return answer(reason='conflict')
            dest=p['destination']
            if dest not in p['eligible']:
                return answer(pool,'matched')
            if who is None:
                return answer(pool|{'q0'},'uncertain')
            return answer({'q0'} if dest==who else pool,'matched')
        seen,latest=unit(False),unit(True)
        return dict(previous=base['joint'],reported=score(seen),reread=score(latest),
                    papers=score(seen if seen==self.paper else None),
                    combined=score(latest if latest==self.paper else None),
                    reread_raw=score(latest,raw))


def listen(messages,model,cache,stream):
    actual=messages.get()
    check(actual)
    prepared=cache[0] if cache else None
    t=now()
    packet=consume(model.observe(actual,prepared,t))
    stream.update(packet,receipt=t,copy=prepared,actual=actual)


def register_inputs(batch):
    result=[]
    for k,idx,receipt in batch:
        records=[[now(),INDEX,idx]]
        if receipt is not None:
            records.append([now(),RECEIPT,receipt])
        result.append((k,records))
    return result


def deliver(data,buffered):
    page,accounts,dest,kind,lang,length,pair=data
    gate=threading.Event()
    updates=[{},{}]
    recs,workers,inputs=[],[],[]
    for i,(k,papers,eligible,mapping,req,current) in enumerate(pair):
        key,receipts=buffered[i]
        check(k==key)
        receipts.append([now(),LOOKUP,current])
        rec=dict(attempt=k,page=page,catalog=page[0],ready=now())
        fn=bind(lang,kind,False,rec['catalog'])
        recs.append(rec)
        p=dict(attempt=k,accounts=accounts,destination=accounts[dest],
               eligible=eligible,mapping=mapping,request=req,receipts=receipts,received=now(),**papers)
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
    db.execute('CREATE TABLE revisions(tx,rev,token UNIQUE,unit,PRIMARY KEY(tx,rev))')
    db.execute('CREATE TABLE inbox(tx PRIMARY KEY,rev,token,slot)')
    db.execute('CREATE TABLE InboxDone(tx,rev,token UNIQUE,unit,active,PRIMARY KEY(tx,rev))')
    buffered=None
    info=time.get_clock_info('perf_counter')
    print(json.dumps(dict(role=role,python=sys.version.split()[0],clock=info.implementation,
                          resolution=info.resolution,sqlite=sqlite3.sqlite_version,utc_ns=time.time_ns())))
    for line in sys.stdin.buffer:
        op,data=json.loads(line)
        start=now()
        if op=='audit':
            out=log
        elif role=='receiver' and op=='headers':
            check(buffered is None)
            buffered=register_inputs(data)
            out=[k for k,_ in buffered]
        elif role=='receiver':
            check(op=='pair' and buffered is not None)
            out,recs=deliver(data,buffered)
            buffered=None
            log.extend(recs)
        elif role=='owner':
            check(op=='owner')
            out=owner(db,data,log)
        elif role=='budget' and op in ('accept','lookup'):
            out=inbox(db,op,data,log)
        else:
            check(op==role)
            out=work69.register(db,op,data,log)
        sys.stdout.buffer.write(wire([start,now(),out]))
        sys.stdout.buffer.flush()
    db.close()


if __name__=='__main__':
    main(sys.argv[1])
