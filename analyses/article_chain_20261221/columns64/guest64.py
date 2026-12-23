"""Passive two-stage observation. Local SQLite only. No inter-node clocks subtracted."""
from contextlib import closing
from queue import SimpleQueue
from pathlib import Path
import json
import sqlite3
import sys
import threading
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from guest63 import (check, digest, wire, issue, now, init, perform, counts, TABLES,
                     predict)
from workflow_phase_review.task_columns import METHODS, update
ARMS=('strict','versioned')


def batch_item(db, current, alternate, expected):
    if alternate and current<=3:
        k,v=db.execute('SELECT k,body FROM inbox').fetchone()
        counts(db)  # Match the inventory reads around the reference write.
        if current==1:
            db.execute('INSERT INTO listing VALUES(?,?)',(k,len(k)))
        elif current==2:
            db.execute('INSERT INTO admission VALUES(?,?)',(k,v is not None))
        else:
            db.execute('INSERT INTO catalogue VALUES(?,?)',(k,k==expected))
        counts(db)
    else:
        perform(db,current)


def execute(db, rec, gate, current, dest, length, mode, exchange):
    # The emitter never waits for a decision. A separate observer timestamps
    # consumption of the first batch of source columns at this same host.
    cols=[]
    def record(action,table,column,*unused):
        if action==sqlite3.SQLITE_READ and table=='inbox':
            cols.append(column)
        return sqlite3.SQLITE_OK

    def trace(sql):
        if sql.startswith('INSERT INTO ') and 'first' not in rec:
            stamp=now()
            message=dict(attempt=rec['attempt'],columns=cols.copy(),at=stamp)
            rec['first']=message
            if mode!='missing':
                exchange.put(message)

    db.set_authorizer(record)
    db.set_trace_callback(trace)
    gate.wait()
    limit=rec['opened']+6_000_000
    while (rest:=limit-now())>0:
        time.sleep(rest/1e9)
    try:
        rec['start']=now()
        with db:
            db.execute('BEGIN')
            for i in range(length):
                batch_item(db,current,mode=='alternate',rec['page'][0])
                if i==0:
                    db.set_authorizer(None)
                    db.set_trace_callback(None)
            db.execute('UPDATE service SET units=units+1 WHERE id=?',(dest,))
            rec['committing']=now()
        rec['finish']=now()
        rec['effect']=dict(before=rec['prior']['after'],after=counts(db))
        rec['units']=[v for v, in db.execute('SELECT units FROM service ORDER BY id')]
    finally:
        exchange.put(None)
    rec['rows']=[list(db.execute('SELECT * FROM '+t+' ORDER BY rowid')) for t in TABLES]


def listen(exchange, snapshot, result):
    message=exchange.get()
    if message is None:
        return
    receipt=now()
    answers={m:dict(lab=update(snapshot,message,receipt,m,exercise=True),
                    public=update(snapshot,message,receipt,m)) for m in METHODS}
    ack=digest(wire(answers))
    result.update(message=message,receipt=receipt,answers=answers,ack=ack,received=now())


def deliver(data):
    page,accounts,dest,pair,methods,length=data
    gate=threading.Event()
    new=[{},{}]
    with closing(sqlite3.connect(':memory:',check_same_thread=False,cached_statements=0)) as a, \
            closing(sqlite3.connect(':memory:',check_same_thread=False,cached_statements=0)) as b:
        recs,workers,readers,payloads=[],[],[],[]
        for i,(db,(key,prior,current,mode,records)) in enumerate(zip((a,b),pair)):
            init(db,page)
            with db:
                previous=perform(db,prior)
            rec=dict(attempt=key,page=page,prior=previous,ready=now())
            recs.append(rec)
            events=[dict(e,received=now()) for e in records]
            events.append(dict(attempt=key,source='previous',version=1,
                               value=[y-x for x,y in zip(previous['before'],previous['after'])],
                               received=now()))
            p=dict(attempt=key,accounts=accounts,request={'read':'page','destination':accounts[dest]},
                   events=events)
            payloads.append(p)
            exchange=SimpleQueue()
            reader=threading.Thread(target=listen,args=(exchange,p,new[i]))
            worker=threading.Thread(target=execute,args=(db,rec,gate,current,dest,length,mode,exchange))
            readers.append(reader)
            workers.append(worker)
            reader.start()
            worker.start()
        outputs={}
        opened=now()
        for rec in recs:
            rec['opened']=opened
        cut=now()
        for p in payloads:
            p['cut']=cut
        gate.set()
        try:
            for m in methods:
                answers=[dict(attempt=p['attempt'],lab=predict(p,m,exercise=True),
                              public=predict(p,m)) for p in payloads]
                ack=digest(wire(answers))
                outputs[m]=dict(received=now(),answers=answers,ack=ack)
        finally:
            for th in workers+readers:
                th.join()
        check(all('rows' in r and 'first' in r for r in recs))
        check(all(bool(n)==(item[3]!='missing') for n,item in zip(new,pair)))
        return dict(opened=opened,cut=cut,input=payloads,outputs=outputs,updates=new),recs


def main(role):
    log=[]
    db=sqlite3.connect(':memory:')
    db.execute('CREATE TABLE history(tx,rev,value,PRIMARY KEY(tx,rev))')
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
            out=issue(db,role,data,log)
        sys.stdout.buffer.write(wire([start,now(),out]))
        sys.stdout.buffer.flush()
    db.close()


if __name__=='__main__':
    main(sys.argv[1])
