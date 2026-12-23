"""On the private lab transports. The owner is separate from billing, observation and use."""
from contextlib import closing
from copy import deepcopy
import json
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import threading
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from guest58 import SCHEMA, budget, check, digest, intent, now, order, wire
from guest59 import submit, read_job, save_job, amend, execute, observed as noisy
from workflow_phase_review.task_dispute import ARMS, envelope_for, evaluate_at_pickup


def reader():
    print('ready',flush=True)
    for line in sys.stdin.buffer:
        payloads,methods=json.loads(line)
        check(sorted(methods)==sorted(ARMS))
        for m in methods:
            answers=[envelope_for(p,m) for p in payloads]
            sys.stdout.buffer.write(wire([m,answers]))
            sys.stdout.buffer.flush()


def observed(base,jobs,faults):
    payload=noisy(base,jobs,faults)
    for p,f in zip(payload,faults):
        if f=='all_destinations':
            s=p['proposal']['scope']
            req=p['live']['request']
            req['destination']=s['accounts'][1-s['accounts'].index(req['destination'])]
    return payload


def owner(db,op,args,log):
    # No condition, work type, actual destination, budget or forecast arrives here.
    if op=='commission':
        out=[]
        for s in args:
            key=s['key'][3]
            value=secrets.randbelow(2)
            with db:
                db.execute('INSERT INTO orders VALUES (?,?,?)',(key,value,value))
            out.append(dict(scope=s,route=value))
            log.append(dict(scope=s,issued=now()))
        return out
    if op=='change':
        with db:
            for tx in args:
                check(db.execute('UPDATE orders SET target=1-target WHERE tx=?',(tx,)).rowcount==1)
        return len(args)
    check(op=='audit')
    for r in log:
        v,w=db.execute('SELECT original,target FROM orders WHERE tx=?',(r['scope']['key'][3],)).fetchone()
        r.update(original=v,final=w)
    return log


def worker(db,page,rec,item,gate,lock,posted,lane):
    s,_,delay,action=item
    tx=s['key'][3]
    gate.wait()
    limit=rec['opened']+delay*1_000_000
    while (remain:=limit-now())>0:
        time.sleep(remain/1e9)
    with lock:
        rec['start']=now()
        available={m:a['answers'][lane] for m,a in posted.items() if a['received']<rec['start']}
    with db:
        db.execute('BEGIN IMMEDIATE')
        doc=read_job(db,tx)
        if action in ('late_switch','late_cancel','late_replace'):
            nxt=amend(doc,'switch' if action=='late_replace' else action[5:])
            if action=='late_replace':
                nxt['revision']=doc['revision']
            save_job(db,tx,nxt)
            doc=read_job(db,tx)
        rec['inspect']=now()
        rec['checks']={m:evaluate_at_pickup(s,doc,a) for m,a in available.items()}
        rec['checked']=now()
        execute(db,page,doc,rec)


def deliver(proc,data):
    page,pair,base,faults,methods=data
    gate=threading.Event()
    lock=threading.Lock()
    outputs={}
    with closing(sqlite3.connect(':memory:',check_same_thread=False)) as a, \
            closing(sqlite3.connect(':memory:',check_same_thread=False)) as b:
        stores=(a,b)
        recs=[submit(db,page,item) for db,item in zip(stores,pair)]
        threads=[]
        for lane,(db,rec,item) in enumerate(zip(stores,recs,pair)):
            thread=threading.Thread(target=worker,args=(db,page,rec,item,gate,lock,outputs,lane))
            threads.append(thread)
            thread.start()
        opened=now()
        for rec in recs:
            rec['opened']=opened
        gate.set()
        try:
            docs=[read_job(db,r['scope']['key'][3]) for db,r in zip(stores,recs)]
            sampled=now()
            payload=observed(base,docs,faults)
            proc.stdin.write(wire([payload,methods]))
            proc.stdin.flush()
            for m in methods:
                arm,answers=json.loads(proc.stdout.readline())
                check(arm==m and all(wire(x['scope'])==wire(r['scope']) for x,r in zip(answers,recs))
                      and len(answers)==2)
                ack=digest(wire(answers))
                with lock:
                    outputs[m]=dict(received=now(),answers=answers,ack=ack)
        finally:
            for thread in threads:
                thread.join()
        for rec in recs:
            check('finish' in rec)
        return dict(opened=opened,sampled=sampled,input=payload,outputs=outputs),recs


def main(role):
    log=[]
    db=sqlite3.connect(':memory:')
    db.executescript(SCHEMA)
    if role=='owner':
        db.execute('CREATE TABLE orders(tx PRIMARY KEY,original,target)')
    if role=='receiver':
        proc=subprocess.Popen([sys.executable,'-IBS','-u',__file__,'reader'],
                              stdin=subprocess.PIPE,stdout=subprocess.PIPE)
        check(proc.stdout.readline()==b'ready\n')
    info=time.get_clock_info('perf_counter')
    print(json.dumps(dict(role=role,python=sys.version.split()[0],clock=info.implementation,
                          resolution=info.resolution,utc_ns=time.time_ns())))
    for line in sys.stdin.buffer:
        op,data=json.loads(line)
        start=now()
        if role=='owner':
            out=owner(db,op,data,log)
        elif op=='audit':
            out=log
        elif role=='receiver':
            check(op=='pair')
            out,recs=deliver(proc,data)
            log.extend(recs)
        else:
            check(op==role and role in ('budget','order'))
            out=[]
            for item in data:
                row,rec=(budget if role=='budget' else order)(db,item)
                if role=='budget':
                    s=rec['scope']
                    row['debit']=dict(scope=s,account=s['accounts'][1],before=rec['prior'],
                                      after=rec['final'],cost=rec['price'])
                out.append(row)
                log.append(rec)
        print(json.dumps([start,now(),out],separators=(',',':')))
    if role=='receiver':
        proc.stdin.close()
        check(proc.wait(timeout=10)==0)
    db.close()


if __name__=='__main__':
    if sys.argv[1]=='reader':
        reader()
    else:
        main(sys.argv[1])
