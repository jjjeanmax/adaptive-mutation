"""Paired SQLite trial on lists transmitted before the deadline. No incident inference."""
from pathlib import Path
import json
from queue import SimpleQueue
import sqlite3
import sys
import threading
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import guest68 as parent
from guest68 import Book, Entry, TTL, lookup, bind, worker, prepared, now, consume, check, wire
from workflow_phase_review.task_continuation import names, ALL
from workflow_phase_review.task_properties import answer
from workflow_phase_review.task_response import Response

ARMS=('checked','veto','outside','combined','robust')


def register(db,op,rows,log):
    sent=parent.register(db,op,rows,log)
    if op=='reserve':
        for i,(k,allowed,_) in enumerate(rows):
            db.execute('INSERT INTO admitted VALUES(?,?)',(k[3],json.dumps(allowed)))
            db.commit()
            names_at_source=json.loads(db.execute('SELECT value FROM admitted WHERE tx=?',(k[3],)).fetchone()[0])
            log[-2+i]['eligible']=names_at_source
            sent[i][1].append(names_at_source)
    return sent


class Trial:
    def __init__(self, p, unit):
        data=dict(p)
        allowed=data.pop('allowed')
        self.base=Response(data,exercise=True)
        check(not self.base.bad and (allowed is None or
              (names(allowed,2) and set(allowed)<=set(p['accounts']))))
        self.allowed=allowed
        self.unit=unit

    def answers(self):
        opts=set(ALL[1:])
        for channel in self.base.channels.values():
            opts.intersection_update(channel)
        if self.base.bad or not opts:
            return {m:answer(reason='invalid') for m in ARMS}
        ambiguous=answer(opts|{'q0'},'unresolved')
        dest=self.base.target
        off=self.allowed is not None and dest not in self.allowed
        agreed=self.base.bind['papers']==self.unit
        agreed_answer=answer({'q0'} if dest==self.unit else opts,'compatible') if agreed else ambiguous
        veto=ambiguous if self.allowed is not None and self.unit not in self.allowed else agreed_answer
        outside=answer(opts,'compatible') if off else ambiguous
        combined=outside if off or self.allowed is None else veto
        return dict(checked=agreed_answer,veto=veto,outside=outside,combined=combined,robust=ambiguous)


def deliver(data):
    page,accounts,dest,kind,lang,length,pair=data
    gate=threading.Event()
    ready=threading.Event()
    updates=[[],[]]
    recs,workers,streams,inputs=[],[],[[],[]],[]
    book=Book()
    deliveries=[]
    for i,(k,papers,need,line,unit,allowed) in enumerate(pair):
        at=now()
        e=Entry(tuple(k),line,k[0],unit,at,at+TTL,now(),str(i))
        book.add(e)
        deliveries.append(vars(e))
        rec=dict(attempt=k,page=page,catalog=page[0],ready=now())
        fn=bind(lang,kind,False,rec['catalog'])
        recs.append(rec)
        inputs.append(dict(attempt=k,accounts=accounts,destination=accounts[dest],
                           need=need,received=now(),allowed=allowed,**papers))
        start_probe,events=SimpleQueue(),SimpleQueue()
        for target,args in [(parent.listen,(events,streams[i],updates[i],ready)),
                            (prepared,(rec,fn,False,start_probe,events,gate)),
                            (worker,(rec,gate,fn,kind,dest,length,start_probe,events))]:
            thread=threading.Thread(target=target,args=args)
            workers.append(thread)
            thread.start()
    opened=now()
    for r in recs:
        r['opened']=opened
    gate.set()
    cut=now()
    snapshots=[]
    for i,p in enumerate(inputs):
        p['cut']=cut
        snapshot=lookup(book,p['attempt'],cut,opened)
        snapshots.append(snapshot)
        streams[i].append(Trial(p,snapshot['unit']))
    early=consume([s[0].answers() for s in streams])
    ready.set()
    for thread in workers:
        thread.join()
    for i,r in enumerate(recs):
        check('rows' in r and 'properties' in r and 'changes' in r)
        check(sorted(x['message']['source'] for x in updates[i])==['changes','properties'])
    return dict(opened=opened,cut=cut,input=inputs,outputs=early,updates=updates,
                receipts=deliveries,snapshots=snapshots),recs


def main(role):
    log=[]
    db=sqlite3.connect(':memory:')
    db.execute('CREATE TABLE history(tx PRIMARY KEY,value)')
    db.execute('CREATE TABLE demand(tx,slot,pending,PRIMARY KEY(tx,slot))')
    db.execute('CREATE TABLE lines(tx PRIMARY KEY,line UNIQUE,unit)')
    db.execute('CREATE TABLE admitted(tx PRIMARY KEY,value)')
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
