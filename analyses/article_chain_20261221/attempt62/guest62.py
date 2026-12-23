"""Four local SQL journals and a separate passive reader. No network client."""
from contextlib import closing
import json
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import threading
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from guest59 import submit, read_job, execute, now, digest, wire, check
from workflow_phase_review.task_attempt import ARMS, envelope

SCHEMA = """
CREATE TABLE owners (tx PRIMARY KEY, initial, target);
CREATE TABLE approvals (tx,seq,ticket UNIQUE,destination, PRIMARY KEY(tx,seq,ticket));
CREATE TABLE reserves (tx,idx,n,PRIMARY KEY(tx,idx));
"""


def tags(s):
    k=s['key']
    return dict(group=k[:3]+[k[4],s['resource']],attempt=k[3:4]+k[5:]+[s['nonce']])


def owner(db,op,args,log):
    if op=='commission':
        out=[]
        for s,choice in args:
            tx=s['key'][3]
            with db:
                db.execute('INSERT INTO owners VALUES(?,?,?)',(tx,choice,choice))
            val,=db.execute('SELECT target FROM owners WHERE tx=?',(tx,)).fetchone()
            log.append(dict(scope=s,issued=now()))
            out.append(val)
        return out
    if op=='change':
        with db:
            for tx in args:
                check(db.execute('UPDATE owners SET target=1-target WHERE tx=?',(tx,)).rowcount==1)
        return len(args)
    check(op=='audit')
    for r in log:
        ini,end=db.execute('SELECT initial,target FROM owners WHERE tx=?',(r['scope']['key'][3],)).fetchone()
        r.update(initial=ini,final=end)
    return log


def reserve(db,arg):
    s,choice=arg
    tx=s['key'][3]
    def units():
        return [v for v, in db.execute('SELECT n FROM reserves WHERE tx=? ORDER BY idx',(tx,))]
    with db:
        for i in range(2):
            db.execute('INSERT INTO reserves VALUES(?,?,?)',(tx,i,secrets.randbelow(900)+10))
    a=units()
    with db:
        check(db.execute('UPDATE reserves SET n=n+1 WHERE tx=? AND idx=?',(tx,choice)).rowcount==1)
    return dict(**tags(s),before=a,after=units())


def grant(db,arg):
    s,history=arg
    tx=s['key'][3]
    with db:
        for seq,target in history:
            db.execute('INSERT INTO approvals VALUES(?,?,?,?)',
                       (tx,seq,secrets.token_hex(16),None if target is None else s['accounts'][target]))
    items,table=[],[]
    for seq,ticket,dst in db.execute('SELECT seq,ticket,destination FROM approvals WHERE tx=? ORDER BY rowid',(tx,)):
        items.append(dict(**tags(s),version=seq,ticket=ticket if dst else None))
        if dst:
            table.append(dict(ticket=ticket,destination=dst))
    return dict(orders=items,routes=table)


def reader():
    print('ready',flush=True)
    for line in sys.stdin.buffer:
        payload,methods=json.loads(line)
        check(sorted(methods)==sorted(ARMS))
        for m in methods:
            sys.stdout.buffer.write(wire([m,envelope(payload,m)]))
            sys.stdout.buffer.flush()


def worker(db,page,record,delay,gate):
    gate.wait()
    limit=record['opened']+delay*1_000_000
    while (rest:=limit-now())>0:
        time.sleep(rest/1e9)
    record['start']=now()
    doc=read_job(db,record['scope']['key'][3])
    execute(db,page,doc,record)


def deliver(proc,data):
    page,jobs,received,methods=data
    gate=threading.Event()
    with closing(sqlite3.connect(':memory:',check_same_thread=False)) as a, \
            closing(sqlite3.connect(':memory:',check_same_thread=False)) as b:
        stores=(a,b)
        recs=[submit(db,page,job) for db,job in zip(stores,jobs)]
        threads=[]
        for db,rec,job in zip(stores,recs,jobs):
            th=threading.Thread(target=worker,args=(db,page,rec,job[2],gate))
            threads.append(th)
            th.start()
        outputs={}
        opened=now()
        for rec in recs:
            rec['opened']=opened
        gate.set()
        try:
            docs=[read_job(db,r['scope']['key'][3]) for db,r in zip(stores,recs)]
            payload=[dict(scope=r['scope'],live=d,**received) for r,d in zip(recs,docs)]
            sampled=now()
            for child,p in zip(proc,payload):
                child.stdin.write(wire([p,methods]))
                child.stdin.flush()
            for m in methods:
                answers=[]
                for child,r in zip(proc,recs):
                    arm,answer=json.loads(child.stdout.readline())
                    check(arm==m and wire(answer['scope'])==wire(r['scope']))
                    answers.append(answer)
                ack=digest(wire(answers))
                outputs[m]=dict(received=now(),answers=answers,ack=ack)
        finally:
            for th in threads:
                th.join()
        check(all('finish' in r for r in recs))
        return dict(opened=opened,sampled=sampled,input=payload,outputs=outputs),recs


def main(role):
    log=[]
    db=sqlite3.connect(':memory:')
    db.executescript(SCHEMA)
    if role=='receiver':
        proc=[subprocess.Popen([sys.executable,'-IBS','-u',__file__,'reader'],
                               stdin=subprocess.PIPE,stdout=subprocess.PIPE) for _ in range(2)]
        check(all(child.stdout.readline().rstrip(b'\r\n')==b'ready' for child in proc))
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
                row=(reserve if role=='budget' else grant)(db,item)
                out.append(row)
                log.append(dict(scope=item[0],value=row,committed=now()))
        print(json.dumps([start,now(),out],separators=(',',':')))
    if role=='receiver':
        for child in proc:
            child.stdin.close()
            check(child.wait(timeout=10)==0)
    db.close()


if __name__=='__main__':
    if sys.argv[1]=='reader':
        reader()
    else:
        main(sys.argv[1])
