"""An isolated passive reader and two timer-driven SQL workers. Standard I/O only."""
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
from guest58 import SCHEMA, budget, check, digest, intent, now, order, wire, work
from workflow_phase_review.task_local_debit import ARMS, estimate_local


def reader():
    print('ready',flush=True)
    for line in sys.stdin.buffer:
        payloads,methods=json.loads(line)
        check(sorted(methods)==sorted(ARMS))
        # One paired envelope per method. No peer can see the other request.
        for m in methods:
            answers = [dict(scope=p['proposal']['scope'],lab=estimate_local(p,m,exercise=True),
                            public=estimate_local(p,m)) for p in payloads]
            sys.stdout.buffer.write(wire([m,answers]))
            sys.stdout.buffer.flush()


def amend(doc, action):
    doc=deepcopy(doc)
    doc['revision']+=1
    if action=='switch':
        acc=doc['scope']['accounts']
        d=doc['request']
        d['destination']=acc[1-acc.index(d['destination'])]
    else:
        check(action=='cancel')
        doc['request']=None
    return doc


def read_job(db, tx):
    row,=db.execute('SELECT body FROM inbox WHERE tx=?',(tx,)).fetchone()
    return json.loads(row)


def save_job(db, tx, doc):
    db.execute('INSERT OR REPLACE INTO inbox VALUES(?,?)',(tx,json.dumps(doc)))


def execute(db,page,doc,record):
    s=doc['scope']
    tx=s['key'][3]
    request=doc['request']
    def read():
        return [r[0] for r in db.execute('SELECT units FROM used WHERE tx=? ORDER BY idx',(tx,))]
    previous=read()
    effect=None
    if request is not None:
        dest=s['accounts'].index(request['destination'])
        j,=[k for k in range(1,6) if request==intent(s,k,dest)]
        with db:
            effect=work(db,j,page,tx)
            db.execute('UPDATE used SET units=units+1 WHERE tx=? AND idx=?',(tx,dest))
    record.update(finish=now(),before=previous,after=read(),effect=effect,revision=doc['revision'])


def worker(db,page,rec,item,gate):
    s,_,delay,action=item
    tx=s['key'][3]
    gate.wait()
    limit=rec['opened']+delay*1_000_000
    while (remain:=limit-now())>0:
        time.sleep(remain/1e9)
    rec['start']=now()
    with db:
        doc=read_job(db,tx)
        if action in ('late_switch','late_cancel'):
            save_job(db,tx,amend(doc,action[5:]))
            doc=read_job(db,tx)
    execute(db,page,doc,rec)


def submit(db,page,item):
    s,req,_,action=item
    tx=s['key'][3]
    db.executescript(SCHEMA)
    with db:
        db.execute('INSERT INTO source VALUES(?,?)',page)
        for k in range(2):
            db.execute('INSERT INTO used VALUES(?,?,?)',(tx,k,20+secrets.randbelow(900)))
        doc=dict(scope=s,request=req,revision=1)
        save_job(db,tx,doc)
        if action in ('switch','cancel'):
            save_job(db,tx,amend(read_job(db,tx),action))
    return dict(scope=s)


def observed(views, jobs, fault):
    out=[]
    for i,(base,event) in enumerate(zip(views,fault)):
        row=dict(deepcopy(base),live=deepcopy(jobs[i]))
        if event=='run_lost':
            row['live']=None
        elif event=='run_wrong':
            req=row['live']['request']
            accounts=req['scope']['accounts']
            req['destination']=accounts[1-accounts.index(req['destination'])]
        elif event=='run_foreign':
            row['live']=jobs[1-i]
        out.append(row)
    return out


def deliver(proc,data):
    page,pair,base,faults,methods=data
    gate=threading.Event()
    with closing(sqlite3.connect(':memory:',check_same_thread=False)) as a, \
            closing(sqlite3.connect(':memory:',check_same_thread=False)) as b:
        stores=(a,b)
        recs=[submit(db,page,item) for db,item in zip(stores,pair)]
        threads=[]
        for db,rec,item in zip(stores,recs,pair):
            thread=threading.Thread(target=worker,args=(db,page,rec,item,gate))
            threads.append(thread)
            thread.start()
        outputs={}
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
        if op=='audit':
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
