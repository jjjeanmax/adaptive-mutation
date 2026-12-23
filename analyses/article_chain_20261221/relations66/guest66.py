"""Local task observations. The same two callbacks apply to every handler."""
from contextlib import closing
from queue import SimpleQueue
from pathlib import Path
import json
import sqlite3
import sys
import threading
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from guest63 import check, digest, wire, issue, now, init, perform, counts, TABLES
from guest64 import batch_item
from workflow_phase_review.task_properties import CHANNELS, EARLY, Observer, properties


def register(db, role, data, log):
    if role!='owner':
        return issue(db,role,data,log)
    answer=[]
    for key, chain, allowed in data:
        with db:
            db.execute('INSERT INTO entitlement VALUES(?,?)',(key[3],json.dumps(allowed)))
        approved=json.loads(db.execute('SELECT value FROM entitlement WHERE tx=?',(key[3],)).fetchone()[0])
        stamp=now()
        answer.extend(issue(db,role,[(key,chain)],log))
        log[-1].update(allowed=approved,granted=stamp)
        answer.append(dict(source='grant',attempt=key,allowed=approved,version=1))
    return answer


def execute(db, rec, gate, current, dest, length, alternate, loss, exchange):
    cols=[]
    def emit(source, values):
        if source in rec:
            return
        msg=dict(attempt=rec['attempt'],source=source,values=values,at=now())
        rec[source]=msg
        if loss not in (source,'both'):
            exchange.put(msg)

    def reads(action,table,column,*unused):
        if action==sqlite3.SQLITE_READ and table=='inbox':
            cols.append(column)
        return sqlite3.SQLITE_OK

    def trace(sql):
        if sql.startswith('INSERT INTO ') and 'columns' not in rec:
            emit('columns',cols.copy())

    def incoming(key, value):
        if 'relations' not in rec:
            check(key==rec['page'][0])
            emit('relations',properties(key,rec['page'][1],value,('from_a_to_b',)))
        return 0

    db.create_function('observe',2,incoming)
    for table in TABLES:
        db.execute('CREATE TEMP TRIGGER seen_'+table+' BEFORE INSERT ON '+table+
                   ' BEGIN SELECT observe(NEW.k, NEW.result); END')
    db.set_authorizer(reads)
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
                batch_item(db,current,alternate,rec['page'][0])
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


def readout(pair, methods):
    trial,public=pair
    return {m:dict(lab=trial.decide(m),public=public.decide(m)) for m in methods}


def consume(answers):
    issued=now()
    encoded=wire(answers)
    ack=digest(encoded)
    check(wire(json.loads(encoded))==encoded)
    return dict(answers=answers,issued=issued,received=now(),ack=ack)


def listen(exchange, observers, result):
    while True:
        message=exchange.get()
        if message is None:
            break
        receipt=now()
        for observer in observers:
            observer.accept(message,receipt)
        packet=consume(readout(observers,CHANNELS[message['source']]))
        result.append(dict(packet,message=message,receipt=receipt))


def deliver(data):
    page,accounts,dest,pair,length=data
    gate=threading.Event()
    new=[[],[]]
    with closing(sqlite3.connect(':memory:',check_same_thread=False,cached_statements=0)) as a, \
            closing(sqlite3.connect(':memory:',check_same_thread=False,cached_statements=0)) as b:
        recs,workers,readers,payloads,grants,observers=[],[],[],[],[],[[],[]]
        for i,(db,(key,prior,current,alternate,loss,records,grant)) in enumerate(zip((a,b),pair)):
            init(db,page)
            with db:
                previous=perform(db,prior)
            rec=dict(attempt=key,page=page,prior=previous,ready=now())
            recs.append(rec)
            events=[dict(e,received=now()) for e in records]
            events.append(dict(attempt=key,source='previous',version=1,
                               value=[y-x for x,y in zip(previous['before'],previous['after'])],
                               received=now()))
            grants.append(dict(grant,received=now()))
            p=dict(attempt=key,accounts=accounts,request={'read':'page','destination':accounts[dest]},
                   events=events)
            payloads.append(p)
            exchange=SimpleQueue()
            reader=threading.Thread(target=listen,args=(exchange,observers[i],new[i]))
            worker=threading.Thread(target=execute,args=(db,rec,gate,current,dest,length,alternate,loss,exchange))
            readers.append(reader)
            workers.append(worker)
            reader.start()
            worker.start()
        opened=now()
        for rec in recs:
            rec['opened']=opened
        cut=now()
        for i,p in enumerate(payloads):
            p['cut']=cut
            observers[i].extend((Observer(p,grants[i],exercise=True),Observer(p,grants[i])))
        # The worker does not wait for a decision. A start gate is used only
        # for the shared opening point and the registered six millisecond offset.
        early=[readout(observer,EARLY) for observer in observers]
        gate.set()
        try:
            outputs=consume(early)
        finally:
            for th in workers+readers:
                th.join()
        check(all('rows' in r and 'columns' in r and 'relations' in r for r in recs))
        for i,record in enumerate(pair):
            check([p['message']['source'] for p in new[i]]==
                  [k for k in CHANNELS if record[4] not in (k,'both')])
        return dict(opened=opened,cut=cut,input=payloads,grants=grants,outputs=outputs,updates=new),recs


def main(role):
    log=[]
    db=sqlite3.connect(':memory:')
    db.execute('CREATE TABLE history(tx,rev,value,PRIMARY KEY(tx,rev))')
    db.execute('CREATE TABLE entitlement(tx PRIMARY KEY, value)')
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
