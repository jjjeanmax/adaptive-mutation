"""Local-only teaching workload. Every worker and all timestamps belong to one guest."""
from contextlib import ExitStack, closing
from pathlib import Path
from random import SystemRandom
import json
import sqlite3
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from measure import work, emit, uid
from common45 import wire, digest, check
from design50 import cells, destination
from workflow_phase_review.task_effect import quantity, estimate, stamp

now=time.perf_counter_ns
rng=SystemRandom()


def serve(fn):
    emit(sys.stdout.buffer,'ready')
    for line in sys.stdin.buffer:
        emit(sys.stdout.buffer,fn(*json.loads(line)))


def child(stack,role):
    peer=stack.enter_context(subprocess.Popen(
        [sys.executable,'-I','-B','-S','-u',str(HERE/'worker.py'),role],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE))
    check(json.loads(peer.stdout.readline())=='ready')
    return peer


def ask(peer,*args):
    emit(peer.stdin,args)
    return json.loads(peer.stdout.readline())


def owner(db):
    db.execute('CREATE TABLE mandate(tx, part, doc, PRIMARY KEY(tx,part))')

    def issue(key,part,path,accounts,amend):
        tx=key[3]
        if part==1:
            choice=rng.choice(accounts)
        else:
            prev=json.loads(db.execute('SELECT doc FROM mandate WHERE tx=? AND part=1',(tx,)).fetchone()[0])
            check(prev['key']==key and prev['accounts']==accounts and prev['path']==path)
            choice=accounts[accounts.index(prev['allowed']) ^ int(amend)]
        doc=dict(key=key,part=part,at=now(),path=path,accounts=accounts,
                 allowed=choice,receipt=uid())
        with db:
            db.execute('INSERT INTO mandate VALUES(?,?,?)',(tx,part,wire(doc)))
        return doc
    serve(issue)


def recipient(db):
    db.executescript("""
        CREATE TABLE supply(tx,part,ref UNIQUE,scope,path,payload,probed,
                           PRIMARY KEY(tx,part));
        CREATE TABLE postings(tx,part,account,opening,closing,PRIMARY KEY(tx,part,account));
        CREATE TABLE balance(tx,account,units,PRIMARY KEY(tx,account));
    """)
    ro=sqlite3.connect(Path('use.sqlite').resolve().as_uri()+'?mode=ro',uri=True)
    def submit(key,part,ref,path,accounts,work_item,chosen):
        tx=key[3]
        with db:
            db.execute('INSERT INTO supply VALUES(?,?,?,?,?,?,?)',
                       (tx,part,ref,wire(key),path,wire(work_item),now()))
            for n,account in enumerate(accounts):
                if part==1:
                    db.execute('INSERT INTO balance VALUES(?,?,?)',(tx,account,rng.randrange(10,500)))
                row=(tx,account)
                def units():
                    return db.execute('SELECT units FROM balance WHERE tx=? AND account=?',row).fetchone()[0]
                opening=units()
                if n in chosen:
                    db.execute('UPDATE balance SET units=units+? WHERE tx=? AND account=?',
                               (quantity(work_item,part),*row))
                db.execute('INSERT INTO postings VALUES(?,?,?,?,?)',(tx,part,account,opening,units()))
        return fetch(key,part,ref)

    def fetch(key,part,ref):
        tx=key[3]
        raw,path,item=ro.execute('SELECT scope,path,payload FROM supply WHERE tx=? AND part=? AND ref=?',
                                 (tx,part,ref)).fetchone()
        check(json.loads(raw)==key)
        effects=[list(row) for row in ro.execute(
            'SELECT account,closing-opening FROM postings WHERE tx=? AND part=? ORDER BY account',
            (tx,part))]
        return dict(key=key,part=part,receipt=ref,path=path,payload=stamp(json.loads(item)),
                    effects=effects,at=now())
    with closing(ro):
        serve(lambda op,*args: {'submit':submit,'fetch':fetch}[op](*args))


def observer(obj):
    tick=now()
    lab=estimate(obj,tick,exercise=True)
    default=estimate(obj,tick)
    return dict(result=lab,public=default['answers']['bound'],issued=now(),utc=time.time_ns())


def run(mode):
    grid=cells()
    rng.shuffle(grid)
    if mode=='smoke':
        grid=grid[:4]
    Path('grid.json').write_bytes(wire(grid))
    print(digest(wire(grid)),flush=True)
    check(input()=='begin')
    with ExitStack() as stack:
        issuer,receiver,watcher=[child(stack,n) for n in ('issuer','receiver','watcher')]
        journal=stack.enter_context(open('events.jsonl','xb'))
        receipts=stack.enter_context(open('received.jsonl','xb'))
        service=stack.enter_context(closing(sqlite3.connect(':memory:')))
        service.executescript("""CREATE TABLE source(k PRIMARY KEY,v);
            CREATE TABLE saved(tx PRIMARY KEY,value);
            CREATE TABLE zones(src,tx PRIMARY KEY,dst);""")
        boot=uid()
        slots=[uid(),uid()]
        for i,(first,case,bits) in enumerate(grid):
            session,path=uid(),uid()
            page,accounts,tasks=[uid(),uid()],[uid(),uid()],[uid(),uid()]
            service.execute('DELETE FROM source')
            service.execute('INSERT INTO source VALUES(?,?)',page)
            for version in (1,2):
                kind=(first+version-2)%5+1
                keys=[[session,boot,tasks[n],uid(),version,slots[n],2*i+version] for n in (0,1)]
                begin=now()
                initial=[]
                for part in (1,2):
                    docs=[ask(issuer,k,part,path,accounts,case=='approved' and part==2) for k in keys]
                    if part==1:
                        initial=[accounts.index(d['allowed']) for d in docs]
                        products=[work(service,kind,page,k[3]) for k in keys]
                    seen=now()
                    pointers=[]
                    for n,key in enumerate(keys):
                        dest=destination(case,part,initial[n],bits[2*(version-1)+n])
                        event=ask(receiver,'submit',key,part,docs[n]['receipt'],path,
                                  accounts,products[n],dest)
                        pointers.append(event)
                    for n in rng.sample([0,1],2):
                        key,doc=keys[n],dict(docs[n])
                        other=pointers[1-n]
                        pointer=pointers[n]
                        query=now()
                        read=ask(receiver,'fetch',key,part,doc['receipt'])
                        returned=now()
                        if case=='false_order':
                            doc['allowed']=accounts[1-initial[n]]
                        if case in ('lost_pointer','silent'):
                            pointer=None
                        if case in ('wrong_pointer','wrong_read'):
                            pointer=other
                        if case=='wrong_read':
                            read=other
                        if case=='silent':
                            read=None
                        obs=dict(key=key,part=part,begin=begin,seen=seen,work=products[n],
                                 assignment=doc,pointer=pointer,reread=read,arrived=returned)
                        answer=ask(watcher,obs)
                        arrived=now()
                        emit(journal,dict(obs=obs,reply=answer))
                        emit(receipts,dict(key=key,part=part,query=query,returned=returned,
                                           received=arrived,answer_digest=stamp(answer)))
            if (i+1)%200==0:
                print(i+1,flush=True)
        for peer in (issuer,receiver,watcher):
            peer.stdin.close()
            check(peer.wait(timeout=10)==0)


if __name__=='__main__':
    role=sys.argv[1]
    if role in ('full','smoke'):
        run(role)
    elif role=='watcher':
        serve(observer)
    else:
        fn,path={'issuer':(owner,'orders.sqlite'),'receiver':(recipient,'use.sqlite')}[role]
        with closing(sqlite3.connect(path)) as db:
            fn(db)
