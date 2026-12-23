"""Passive two-task reservations, local SQLite service and read-only input probes."""
from pathlib import Path
from queue import SimpleQueue
import json
import sqlite3
import sys
import threading
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from guest67 import now, check, wire, rng, bind, worker, consume, Response
from warm67 import prepared
from workflow_phase_review.task_reservation import Book, Entry
from workflow_phase_review.task_properties import answer
from workflow_phase_review.task_continuation import ALL


ARMS = ('papers','agree','line','checked','opening')
TTL = 250_000_000


def register(db,op,rows,log):
    sent=[]
    for row in rows:
        k=row[0]
        tx=k[3]
        if op=='budget':
            ids=row[1]
            pick=rng.randrange(3)
            priority=rng.sample(ids,3)
            with db:
                db.executemany('INSERT INTO demand VALUES (?,?,1)',[(tx,i) for i in range(3)])
                db.execute('UPDATE demand SET pending=0 WHERE tx=? AND slot<>?',(tx,pick))
                db.execute('INSERT INTO history VALUES(?,?)',(tx,json.dumps(priority)))
            left=[a for a, in db.execute('SELECT pending FROM demand WHERE tx=? ORDER BY slot',(tx,))]
            logged=dict(accounts=ids,open=left,priority=priority)
            visible=[ids[left.index(1)],priority]
        elif op=='reserve':
            _,eligible,line=row
            priority=json.loads(db.execute('SELECT value FROM history WHERE tx=?',(tx,)).fetchone()[0])
            selected=next(a for a in priority if a in eligible)
            with db:
                db.execute('INSERT INTO lines VALUES(?,?,?)',(tx,line,selected))
            record=db.execute('SELECT line,unit FROM lines WHERE tx=?',(tx,)).fetchone()
            entry=log[-2+len(sent)]
            check(entry['attempt']==k)
            entry.update(line=record[0],unit=record[1],reserved=now())
            sent.append([k,list(record)])
            continue
        else:
            if op=='owner':
                ids,priority,policy=row[1:]
                eligible=sorted(rng.sample(ids,2))
                ranked=sorted(eligible,key=priority.index)
                selected={'follow':ranked[0],'free':rng.choice(eligible),'switch':ranked[1]}[policy]
                value=dict(eligible=eligible,chain=[selected])
            else:
                check(op=='order')
                value={'budget':row[1],'route':row[2]}
            with db:
                db.execute('INSERT INTO history VALUES(?,?)',(tx,json.dumps(value)))
            logged=json.loads(db.execute('SELECT value FROM history WHERE tx=?',(tx,)).fetchone()[0])
            visible=[eligible,selected] if op=='owner' else logged
        log.append(dict(attempt=k,registered=now(),**logged))
        sent.append([k,visible])
    return sent


class Trial:
    """Closed exercise. The live organization observer never infers an incident this way."""
    def __init__(self, p, opening, current):
        self.base=Response(p,exercise=True)
        check(not self.base.bad)
        self.opening=opening
        self.current=current

    def answers(self):
        if self.base.bad:
            return {m:answer(reason='invalid') for m in ARMS}
        opts=set(ALL[1:])
        for channel in self.base.channels.values():
            opts.intersection_update(channel)
        w=self.base.bind['papers']
        sources=dict(**{m:self.base.bind[m] for m in ('papers','agree')},
                     line=self.current,checked=w if w==self.current else None,
                     opening=w if w==self.opening else None)
        def resolve(who):
            if not opts:
                return answer(reason='conflict')
            if who is None:
                return answer(opts|{'q0'},'unresolved')
            return answer({'q0'} if who==self.base.target else opts,'compatible')
        return {m:resolve(v) for m,v in sources.items()}


def lookup(book, key, cut, opened):
    e,reason,refs=book.at(tuple(key),cut,before=opened,max_age=TTL)
    return dict(unit=e.target if e else None,reason=reason,refs=list(refs))


def listen(events,stream,updates,model_ready):
    model_ready.wait()
    finished=0
    while finished<2:
        msg=events.get()
        if msg is None:
            finished+=1
            continue
        receipt=now()
        model,=stream
        model.base.observe(msg,receipt)
        packet=consume(model.answers())
        updates.append(dict(packet,message=msg,receipt=receipt))


def deliver(data):
    page,accounts,dest,kind,lang,length,pair=data
    gate=threading.Event()
    model_ready=threading.Event()
    updates=[[],[]]
    recs,workers,streams,inputs=[],[],[[],[]],[]
    ledger=sqlite3.connect(':memory:')
    ledger.execute('CREATE TABLE reservation(tx PRIMARY KEY,line,unit,active)')
    book=Book()
    deliveries=[]
    def record(k,line,unit,withdrawn):
        at=now()
        event=Entry(tuple(k),line,k[0],unit,at,at+TTL,now(),str(len(deliveries)),withdrawn)
        deliveries.append(vars(event))
        book.add(event)
    for i,(k,papers,need,line,unit,cancel) in enumerate(pair):
        with ledger:
            ledger.execute('INSERT INTO reservation VALUES(?,?,?,1)',(k[3],line,unit))
        record(k,line,unit,False)
        rec=dict(attempt=k,page=page,catalog=page[0],ready=now())
        fn=bind(lang,kind,False,rec['catalog'])
        recs.append(rec)
        inputs.append(dict(attempt=k,accounts=accounts,destination=accounts[dest],
                           need=need,received=now(),**papers))
        start_probe,events=SimpleQueue(),SimpleQueue()
        for target,args in [(listen,(events,streams[i],updates[i],model_ready)),
                            (prepared,(rec,fn,False,start_probe,events,gate)),
                            (worker,(rec,gate,fn,kind,dest,length,start_probe,events))]:
            thread=threading.Thread(target=target,args=args)
            workers.append(thread)
            thread.start()
    def retire(early):
        for i,(k,_,_,line,unit,kind_of_change) in enumerate(pair):
            if kind_of_change=='none' or early!=(kind_of_change=='before'):
                continue
            with ledger:
                ledger.execute('UPDATE reservation SET active=0 WHERE tx=?',(k[3],))
            recs[i]['cancelled']=now()
            if kind_of_change!='silent':
                record(k,line,unit,True)
    retire(True)
    opened=now()
    for r in recs:
        r['opened']=opened
    gate.set()
    cut=now()
    prior=[]
    for i,p in enumerate(inputs):
        p['cut']=cut
        prior.append(lookup(book,p['attempt'],cut,opened))
    early=consume([Trial(p,a['unit'],a['unit']).answers() for p,a in zip(inputs,prior)])
    retire(False)
    use=now()
    latest=[lookup(book,p['attempt'],use,opened) for p in inputs]
    for i,p in enumerate(inputs):
        streams[i].append(Trial(p,prior[i]['unit'],latest[i]['unit']))
    rechecked=consume([s[0].answers() for s in streams])
    model_ready.set()
    for thread in workers:
        thread.join()
    for i,r in enumerate(recs):
        r['active']=ledger.execute('SELECT active FROM reservation WHERE tx=?',(r['attempt'][3],)).fetchone()[0]
        check('rows' in r and 'properties' in r and 'changes' in r)
        check(sorted(x['message']['source'] for x in updates[i])==['changes','properties'])
    ledger.close()
    return dict(opened=opened,cut=cut,input=inputs,outputs=early,updates=updates,
                receipts=deliveries,use=use,rechecked=rechecked,prior=prior,latest=latest),recs


def main(role):
    log=[]
    db=sqlite3.connect(':memory:')
    db.execute('CREATE TABLE history(tx PRIMARY KEY,value)')
    db.execute('CREATE TABLE demand(tx,slot,pending,PRIMARY KEY(tx,slot))')
    db.execute('CREATE TABLE lines(tx PRIMARY KEY,line UNIQUE,unit)')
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
