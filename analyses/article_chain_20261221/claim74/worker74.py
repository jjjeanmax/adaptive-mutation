"""Only synthetic local SQLite jobs. Keep the four records separate."""
from pathlib import Path
import json
import sqlite3
import sys
import threading
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from guest70 import prepare, execute, now, check, wire, consume, bind, support, answer, COMPARISONS
from workflow_phase_review.task_capacity import beneficiaries, AGE


def register(db, role, data, log):
    if role=='budget':
        keys,history=data
        with db:
            for rev,allowed in enumerate(history,1):
                for k,options in zip(keys,allowed):
                    for unit in options:
                        db.execute('INSERT INTO records VALUES (?,?,?)',(k[3],rev,unit))
        result=[[dict(attempt=k,revision=r,allowed=[u for u, in db.execute(
            'SELECT unit FROM records WHERE job=? AND rev=? ORDER BY unit',(k[3],r))])
            for k in keys] for r in (1,2)]
    elif role=='owner':
        # No delivery destination, code of activity or fault condition enters here.
        entries,preference=data
        keys=[row['attempt'] for row in entries]
        a,b=[row['allowed'] for row in entries]
        options=[(x,y) for x in a for y in b if x!=y]
        check(len(options) in (1,2))
        allocation=options[0] if len(options)==1 else next(p for p in options if p[0]==preference)
        with db:
            for k,u in zip(keys,allocation):
                db.execute('INSERT INTO records VALUES (?,?,?)',(k[3],2,u))
        result=[]
        for k in keys:
            u,=db.execute('SELECT unit FROM records WHERE job=?',(k[3],)).fetchone()
            log.append(dict(attempt=k,registered=now(),chain=[u]))
            result.append(u)
        return result
    else:
        check(role=='order')
        keys,claims=data
        with db:
            for k,u in zip(keys,claims):
                db.execute('INSERT INTO records VALUES (?,?,?)',(k[3],2,u))
        result=[dict(attempt=k,revision=2,unit=db.execute(
            'SELECT unit FROM records WHERE job=?',(k[3],)).fetchone()[0]) for k in keys]
    log.append(dict(records=result,registered=now()))
    return result


class Observer:
    def __init__(self,frame,i,cache,out):
        self.cache=cache
        self.out=out
        self.key=frame['keys'][i]
        self.dest=frame['destination'][i]
        self.stamp=frame['stamp']
        self.at=now()
        self.predictions=beneficiaries(frame['keys'],frame['units'],frame['ledger'],
                                     frame['receipts'],i,stamp=self.stamp,tick=self.at)

    def put(self,actual):
        if actual is None or self.out is None:
            return
        prepared=self.cache[0] if self.cache else None
        received=now()
        hypotheses=support('relations',actual['values'])
        if (prepared and prepared['at']<received and prepared['version']==2
                and prepared['attempt']==self.key and prepared['page']==actual['page']
                and prepared['base']==actual['value']):
            hypotheses.intersection_update(COMPARISONS[tuple(prepared['bits'])])
        votes=self.predictions
        if (not votes or not hypotheses or actual['attempt']!=self.key or actual['version']!=2
                or actual['at']>=received or received-self.stamp>=AGE):
            verdict=answer(reason='uncertain')
        else:
            choices=votes['bounded']
            phases=({'q0'} if self.dest in choices else set()) | (
                hypotheses if choices-{self.dest} else set())
            verdict=answer(phases,'bounded')
        packet=consume(dict(bounded=verdict))
        self.out.update(packet,receipt=received,copy=prepared,lookup=self.at)


def measure(tag,data,log):
    page,ids,dest,kind,lang,length,frame=data
    gate=threading.Event()
    updates=[{},{}]
    recs,workers=[],[]
    for i,k in enumerate(frame['keys']):
        rec=dict(attempt=k,page=page,catalog=page[0],ready=now())
        fn=bind(lang,kind,False,rec['catalog'])
        recs.append(rec)
        cache=[]
        hook=Observer(frame,i,cache,updates[i] if tag=='measured' else None)
        for target,args in [(prepare,(rec,fn,gate,cache)),(execute,(rec,gate,fn,kind,dest[i],length,hook))]:
            worker=threading.Thread(target=target,args=args)
            workers.append(worker)
            worker.start()
    opened=now()
    for rec in recs:
        rec['opened']=opened
    gate.set()
    for thread in workers:
        thread.join()
    check(all('rows' in r and 'prepared' in r for r in recs))
    check(all(bool(z)==(tag=='measured') for z in updates))
    log.append(dict(tag=tag,ids=ids,work=recs))
    return dict(opened=opened,updates=updates)


def main(role):
    log=[]
    db=sqlite3.connect(':memory:')
    db.execute('CREATE TABLE records(job,rev,unit,PRIMARY KEY(job,rev,unit))')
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
            args,reverse=data
            frame=args[-1]
            frame['stamp']=now()
            order=('plain','measured') if reverse else ('measured','plain')
            out=dict(frame=frame)
            for tag in order:
                out[tag]=measure(tag,args,log)
        else:
            check(op==role)
            out=register(db,role,data,log)
        sys.stdout.buffer.write(wire([start,now(),out]))
        sys.stdout.buffer.flush()
    db.close()


if __name__=='__main__':
    main(sys.argv[1])
