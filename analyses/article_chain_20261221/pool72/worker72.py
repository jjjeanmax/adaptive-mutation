"""Role-local SQLite exercise. No external traffic or system changes."""
import sys
import sqlite3
import time
import json
from pathlib import Path
import threading
from queue import SimpleQueue
from collections import Counter

sys.path.insert(0,str(Path(__file__).resolve().parent))
import guest70 as g
from guest70 import now, check, wire, bind, prepare, execute, consume, answer, support, COMPARISONS
from workflow_phase_review.task_pool_usage import allocation, amendment

ARMS=('receipt','first','mandatory','change','pool','fused','quorum')


def queue(db,rows,log):
    sent=[]
    for k,ids,slots,flip,tied in rows:
        with db:
            db.executemany('INSERT INTO demand VALUES (?,?,?,?,?)',
                [(k[3],slot,u,1 if tied or j==flip else 2,1)
                 for j,(slot,u) in enumerate(zip(slots,ids))])
        pending=db.execute('SELECT slot,unit,version FROM demand WHERE tx=? AND pending=1 ORDER BY version,rowid',
                           (k[3],)).fetchall()
        entry=dict(attempt=k,queue=[v[1] for v in pending],due=[v[2] for v in pending],
                   mapping={v[1]:v[0] for v in pending})
        log.append(dict(registered=now(),**entry))
        sent.append([k,entry])
    return sent


def debit(db,rows,log):
    keys,ids,sizes,targets,version=rows
    def balance():
        return [db.execute('SELECT amount FROM funds WHERE unit=?',(u,)).fetchone()[0] for u in ids]
    with db:
        db.executemany('INSERT INTO funds VALUES (?,100)',[(u,) for u in ids])
    before=balance()
    with db:
        for unit,c in zip(targets,sizes):
            check(db.execute('UPDATE funds SET amount=amount-? WHERE unit=? AND amount>=?',
                             (c,unit,c)).rowcount==1)
    after=balance()
    delta=[a-b for a,b in zip(before,after)]
    entry=dict(attempts=keys,revision=version,delta=delta)
    log.append(dict(registered=now(),entry=entry,before=before,after=after,
                    accounts=ids,sizes=sizes,targets=targets))
    return entry


def evaluate(pair,i,actual,copy,tick):
    p=pair[i]
    if actual['attempt']!=p['attempt'] or actual['version']!=2 or actual['at']>=tick:
        return {arm:answer(reason='unbound') for arm in ARMS}
    pool=support('relations',actual['values'])
    if (copy and copy['at']<tick and copy['attempt']==p['attempt'] and copy['version']==2
            and copy['page']==actual['page'] and copy['base']==actual['value']):
        pool.intersection_update(COMPARISONS[tuple(copy['bits'])])
    check(bool(pool))
    limits=dict(at=tick,max_age=g.MAX_AGE)
    accepted=g.qualify(p['attempt'],p['eligible'],p['receipts'],**limits).unit
    first=None if p['tied'] else p['queue'][0]
    fixed=first if p['fixed'] else None
    changed=amendment(p['attempt'],p['queue'],p['change'],**limits).unit
    used=allocation(p['attempt'],[v['attempt'] for v in pair],[v['size'] for v in pair],
                    p['eligible'],p['pool'],**limits).unit
    votes=Counter([accepted,changed,used])
    majority=next((x for x in p['eligible'] if votes[x]>=2),None)
    def score(unit):
        if unit is None:
            return answer(pool|{'q0'},'uncertain')
        return answer({'q0'} if unit==p['destination'] else pool,'matched')
    return {arm:score(v) for arm,v in zip(ARMS,(accepted,first,fixed,changed,used,
                                               fixed or used,majority))}


def observe(pair,i,tie,channel,cache,stream):
    actual=channel.get()
    check(actual)
    copy=cache[0] if cache else None
    tick=now()
    if tie:
        for field in ('pool','change'):
            pair[i][field][0]=tick
    packet=consume(evaluate(pair,i,actual,copy,tick))
    stream.update(packet,receipt=tick,copy=copy,actual=actual)


def deliver(data,buffered):
    page,accounts,dest,kind,lang,length,rows=data
    gate=threading.Event()
    updates=[{},{}]
    recs,workers,inputs=[],[],[]
    for i,(k,q,c,fixed,change,note,tie,latest) in enumerate(rows):
        key,receipts=buffered[i]
        check(k==key)
        receipts.append([now(),g.LOOKUP,latest])
        rec=dict(attempt=k,page=page,catalog=page[0],ready=now())
        fn=bind(lang,kind,False,rec['catalog'])
        recs.append(rec)
        inputs.append(dict(attempt=k,accounts=accounts,destination=accounts[dest],size=c,
                      eligible=accounts[:2],queue=q['queue'],tied=q['due'][0]==q['due'][1],
                      fixed=fixed,change=[now(),change] if change else None,
                      pool=[now(),note] if note else None,receipts=receipts,received=now()))
        channel,cache=SimpleQueue(),[]
        for target,args in [(observe,(inputs,i,tie,channel,cache,updates[i])),
                            (prepare,(rec,fn,gate,cache)),
                            (execute,(rec,gate,fn,kind,dest,length,channel))]:
            workers.append(threading.Thread(target=target,args=args))
    for job in workers:
        job.start()
    opened=now()
    for rec in recs:
        rec['opened']=opened
    gate.set()
    for job in workers:
        job.join()
    check(all(u and 'rows' in r and 'prepared' in r for u,r in zip(updates,recs)))
    return dict(opened=opened,input=inputs,updates=updates),recs


def main(role):
    log=[]
    db=sqlite3.connect(':memory:')
    db.execute('CREATE TABLE history(tx PRIMARY KEY,value)')
    db.execute('CREATE TABLE demand(tx,slot UNIQUE,unit,version,pending,PRIMARY KEY(tx,unit))')
    db.execute('CREATE TABLE revisions(tx,rev,token UNIQUE,unit,PRIMARY KEY(tx,rev))')
    db.execute('CREATE TABLE inbox(tx PRIMARY KEY,rev,token,slot)')
    db.execute('CREATE TABLE InboxDone(tx,rev,token UNIQUE,unit,active,PRIMARY KEY(tx,rev))')
    db.execute('CREATE TABLE funds(unit PRIMARY KEY,amount INTEGER)')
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
            buffered=g.register_inputs(data)
            out=[k for k,_ in buffered]
        elif role=='receiver':
            check(op=='pair' and buffered is not None)
            out,recs=deliver(data,buffered)
            buffered=None
            log.extend(recs)
        elif role=='owner':
            check(op=='owner')
            out=json.loads(wire(g.owner(db,data,log)))
            for k,(_,releases) in out:
                rev0,rev1=[a[0] for a in db.execute('SELECT unit FROM revisions WHERE tx=? ORDER BY rev',(k[3],))]
                # The public statement is distinct from the ledger's dispatch entries.
                releases.append(dict(attempt=k,old=1,new=2,reverse=rev0!=rev1))
        elif role=='budget' and op in ('accept','lookup'):
            out=g.inbox(db,op,data,log)
        elif role=='order':
            check(op=='order')
            out=debit(db,data,log)
        else:
            check(role==op=='budget')
            out=queue(db,data,log)
        sys.stdout.buffer.write(wire([start,now(),out]))
        sys.stdout.buffer.flush()
    db.close()


if __name__=='__main__':
    main(sys.argv[1])
