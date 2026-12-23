"""One guest clock. All records are generated locally with synthetic identifiers."""
from contextlib import ExitStack, closing
import json
from pathlib import Path
from random import SystemRandom
import sqlite3
import subprocess
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from common45 import check, digest, wire
from measure import emit, record, uid, work
from observer46 import predict
from design46 import layout

RNG = SystemRandom()


def serve(fn):
    emit(sys.stdout.buffer,'ready')
    for line in sys.stdin.buffer:
        emit(sys.stdout.buffer,fn(*json.loads(line)))


def child(stack, name):
    process = stack.enter_context(subprocess.Popen(
        [sys.executable,'-I','-B','-S','-u',str(HERE/'worker.py'),name],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE))
    check(json.loads(process.stdout.readline())=='ready')
    return process


def call(p, *args):
    emit(p.stdin,args)
    return json.loads(p.stdout.readline())


def issuer(db):
    db.execute('CREATE TABLE orders(tx PRIMARY KEY,cell,stamp)')

    def place(tx, cell):
        stamp = now()
        with db:
            db.execute('INSERT INTO orders VALUES(?,?,?)',(tx,cell,stamp))
        return stamp
    serve(place)


def receiver(db):
    db.executescript('''CREATE TABLE needs(tx PRIMARY KEY,ref,units,stamp);
        CREATE TABLE opening(tx,cell,ref,units,PRIMARY KEY(tx,cell));
        CREATE TABLE reserve(tx PRIMARY KEY,cell,product,units,stamp);
        CREATE TABLE balances(tx,cell,remaining,product,PRIMARY KEY(tx,cell));
        CREATE TABLE posting(tx PRIMARY KEY,cell,stamp);''')

    def start(key, cells, units):
        tx = key[3]
        rows = [[c,uid(),units] for c in cells]
        ref = RNG.choice(rows)[1]
        stamp = now()
        with db:
            db.execute('INSERT INTO needs VALUES(?,?,?,?)',(tx,ref,units,stamp))
            for cell, basis, size in rows:
                db.execute('INSERT INTO opening VALUES(?,?,?,?)',(tx,cell,basis,size))
                db.execute('INSERT INTO balances VALUES(?,?,?,NULL)',(tx,cell,size))
        return dict(key=key,ref=ref,units=units,at=stamp,rows=rows)

    def hold(key, cell, product):
        tx = key[3]
        amount = len(product)
        stamp = now()
        with db:
            check(db.execute('SELECT remaining FROM balances WHERE tx=? AND cell=?',
                             (tx,cell)).fetchone()==(amount,))
            db.execute('INSERT INTO reserve VALUES(?,?,?,?,?)',
                       (tx,cell,wire(product).decode().strip(),amount,stamp))
        return dict(key=key,at=stamp,cell=cell,product=product,units=amount)

    def settle(tx, cell):
        with db:
            raw, units = db.execute('SELECT product,units FROM reserve WHERE tx=?',(tx,)).fetchone()
            stamp = now()
            check(db.execute('''UPDATE balances SET remaining=remaining-?, product=?
                               WHERE tx=? AND cell=? AND remaining=? AND product IS NULL''',
                             (units,raw,tx,cell,units)).rowcount==1)
            db.execute('INSERT INTO posting VALUES(?,?,?)',(tx,cell,stamp))
        return True

    serve(lambda name,*args: {'start':start,'hold':hold,'settle':settle}[name](*args))


def observer(data):
    tick = now()
    exercise = predict(data,tick,exercise=True)
    public = predict(data,tick)
    return dict(tick=tick,**exercise,default=public,issued=now())


def distort(need, reserve, fault, other):
    if fault=='no_need':
        need = None
    if fault=='tie':
        for row in need['rows']:
            row[1] = need['ref']
    if fault=='swap_need':
        a,b = need['rows']
        a[1],b[1] = b[1],a[1]
    if fault=='no_reserve':
        reserve = None
    if fault=='swap_reserve':
        reserve['cell'] = other
    return need, reserve


def run(mode):
    rows = layout()
    if mode=='smoke':
        rows = rows[:8]
    grid = wire(rows)
    Path('grid.json').write_bytes(grid)
    print(digest(grid),flush=True)
    check(input()=='begin')
    with ExitStack() as stack:
        owner, service, evaluator = [child(stack,n) for n in ('owner','receiver','observer')]
        journal = stack.enter_context(open('issued.jsonl','xb'))
        db = stack.enter_context(closing(sqlite3.connect(':memory:')))
        db.executescript('''CREATE TABLE source(k PRIMARY KEY,v);
        CREATE TABLE saved(tx PRIMARY KEY,value);
        CREATE TABLE zones(src,tx PRIMARY KEY,dst);''')
        boot, slot = uid(), uid()
        generation = 0
        for j,old,apart,flip,fault,first in rows:
            cells, page = [uid(),uid()], [uid(),uid()]
            with db:
                db.execute('DELETE FROM source')
                db.execute('INSERT INTO source VALUES(?,?)',page)
            for mismatch in (first,1-first):
                generation += 1
                tx = uid()
                key = [uid(),boot,uid(),tx,1,slot,generation]
                # Independent names for the copied addresses and object observations.
                labels, tokens = [uid(),uid()], [uid(),uid()]
                begin = now()
                need = call(service,'start',key,cells,[0,1,1,2,3,2][j])
                wanted, = [i for i,r in enumerate(need['rows']) if r[1]==need['ref']]
                target = wanted ^ apart
                stamp = call(owner,tx,cells[target])
                dst = target ^ mismatch
                grant = dict(key=key,kind='order',at=stamp,
                             object=tokens[target ^ (old in ('bad_witness','shared'))])
                if old=='absent':
                    grant = None
                if old=='foreign':
                    grant['key'] = key[:3]+[uid()]+key[4:]
                label = labels[target ^ (old in ('order','shared'))]
                order = record([label,label],key,'order',now())
                with db:
                    op = work(db,j,page,tx)
                seen = now()
                reserve = call(service,'hold',key,cells[dst],op['product'])
                output = dict(key=key,kind='write',at=reserve['at'],object=tokens[dst])
                users = [labels[dst ^ (old=='use')],labels[dst ^ (old in ('use','split'))]]
                obs = dict(key=key,work=op,seen=seen,order=order,use=record(users,key,'use',now()))
                need, reserve = distort(need,reserve,fault,cells[1-dst])
                data = dict(begin=begin,obs=obs,grant=grant,output=output,need=need,reserve=reserve)
                result = call(evaluator,data)
                received = now()
                emit(journal,dict(begin=begin,received=received,input=data,result=result))
                check(call(service,'settle',tx,cells[dst ^ flip]))
        for p in (owner, service, evaluator):
            p.stdin.close()
            check(p.wait(timeout=10)==0)
    print(2*len(rows),flush=True)


if __name__=='__main__':
    mode = sys.argv[1]
    if mode in ('smoke','full'):
        run(mode)
    elif mode=='observer':
        serve(observer)
    elif mode in ('owner','receiver'):
        with closing(sqlite3.connect(mode+'.sqlite')) as store:
            (issuer if mode=='owner' else receiver)(store)
    else:
        raise ValueError(mode)
