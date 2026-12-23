"""Four isolated roles. Receiver's work never waits for a decision."""
from contextlib import closing
import json
from pathlib import Path
import secrets
import sqlite3
import sys
import threading
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from common45 import check, digest, wire
from measure import work
from workflow_phase_review.task_quota import estimate

now = time.perf_counter_ns


def intent(s, j, use):
    client, field, operand = [None, ('edge','items','key'), ('local','access','key'),
                              ('local','content','key'), ('peer','channel','key'),
                              ('local','content','body')][j]
    return dict(scope=s, source=client, field=field, select=operand,
                channel=s['key'][3] if j==4 else None, destination=s['accounts'][use])


def budget(db, args):
    s, enough, concurrent = args
    tx = s['key'][3]
    price = 3 + secrets.randbelow(60)
    free = price+secrets.randbelow(price) if enough else secrets.randbelow(price)
    limit = 3*price+secrets.randbelow(50)
    with db:
        db.execute('INSERT INTO accounts VALUES (?,?,?)',(tx, limit, limit-free))
    def read():
        return db.execute('SELECT cap,used FROM accounts WHERE tx=?',(tx,)).fetchone()
    cap,spent = read()
    view = dict(scope=s,account=s['accounts'][1],limit=cap,spent=spent,price=price)
    before = now()
    with db:
        if concurrent:
            db.execute('UPDATE accounts SET used=used+? WHERE tx=?',(price if enough else -price,tx))
        _,start = read()
        billed = db.execute('UPDATE accounts SET used=used+? WHERE tx=? AND used+?<=cap',
                            (price,tx,price)).rowcount
    _,finish = read()
    after = now()
    check(finish-start==price*billed)
    return dict(view=view,receipt=dict(scope=s,debited=bool(billed))), dict(
        scope=s, initial=spent, cap=cap, price=price, prior=start, final=finish,
        read_ns=before, booked_ns=after)


def order(db, receipt):
    s = receipt['scope']
    tx = s['key'][3]
    old = s['accounts'][0]
    with db:
        db.execute('INSERT INTO grants VALUES(?,?)',(tx,old))
        if receipt['debited']:
            db.execute('UPDATE grants SET owner=? WHERE tx=?',(s['accounts'][1],tx))
    owner, = db.execute('SELECT owner FROM grants WHERE tx=?',(tx,)).fetchone()
    return dict(scope=s,owner=owner), dict(scope=s,original=old,final=owner,issued=now())


SCHEMA = """
CREATE TABLE accounts(tx PRIMARY KEY,cap,used);
CREATE TABLE grants(tx PRIMARY KEY,owner);
CREATE TABLE inbox(tx PRIMARY KEY,body);
CREATE TABLE source(k PRIMARY KEY,v);
CREATE TABLE zones(src,tx,dst);
CREATE TABLE saved(tx,value);
CREATE TABLE used(tx,idx,units,PRIMARY KEY(tx,idx));
"""


def fulfill(record, job):
    s,j,page,use,delay,action = job
    tx = s['key'][3]
    with closing(sqlite3.connect(':memory:')) as db:
        db.executescript(SCHEMA)
        with db:
            db.execute('INSERT INTO source VALUES(?,?)',page)
            for i in range(2):
                db.execute('INSERT INTO used VALUES(?,?,?)',(tx,i,10+secrets.randbelow(1000)))
        def read():
            return [r[0] for r in db.execute('SELECT units FROM used WHERE tx=? ORDER BY idx',(tx,))]
        old = read()
        due = record['opened'] + delay*1_000_000
        while (remaining:=due-now())>0:
            time.sleep(remaining / 1e9)
        start = now()
        effect = None
        if action!='cancel':
            with db:
                effect = work(db,j,page,tx)
                db.execute('UPDATE used SET units=units+1 WHERE tx=? AND idx=?',
                           (tx,1-use if action=='switch' else use))
        finish = now()
        record.update(start=start,finish=finish,before=old,after=read(),effect=effect)


def run(role):
    log, active = [], []
    db = sqlite3.connect(':memory:')
    db.executescript(SCHEMA)

    def call(op, pair):
        if op=='audit':
            check(not active and role!='observer')
            return log
        check(len(pair)==2)
        if role in ('budget','order'):
            check(op==role)
            visible=[]
            for item in pair:
                out, archive = (budget if role=='budget' else order)(db,item)
                log.append(archive)
                visible.append(out)
            return visible
        if role=='observer':
            check(op=='predict')
            return [dict(scope=m['scope'],lab=estimate(m,exercise=True),public=estimate(m))
                    for m in pair]
        check(role=='receiver')
        if op=='start':
            check(not active)
            result=[]
            for job in pair:
                s,j,page,use,delay,action = job
                check(page[0]==s['resource'] and action in ('same','switch','cancel'))
                msg = intent(s,j,use)
                tx=s['key'][3]
                with db:
                    db.execute('INSERT INTO inbox VALUES(?,?)',(tx,json.dumps(msg)))
                stored,=db.execute('SELECT body FROM inbox WHERE tx=?',(tx,)).fetchone()
                result.append(dict(intent=msg,queue=json.loads(stored)))
            # The worker does not access the input stream or wait for controller I/O.
            opened=now()
            for job in pair:
                rec=dict(scope=job[0],opened=opened)
                thread=threading.Thread(target=fulfill,args=(rec,job))
                active.append((thread,rec))
                thread.start()
            return result
        if op=='accept':
            check(len(active)==2)
            tokens=[]
            for item,(_,rec) in zip(pair,active):
                check(rec['scope']==item['scope'] and 'lab' in item and 'public' in item)
                tokens.append(digest(wire(item)))
            received = now()
            for token,(_,rec) in zip(tokens,active):
                rec.update(received=received,digest=token)
            return tokens
        check(op=='wait' and len(active)==2)
        for nonce,(t,rec) in zip(pair,active):
            t.join()
            check(nonce==rec['scope']['nonce'] and 'finish' in rec and 'received' in rec)
            log.append(rec)
        active.clear()
        return True

    info=time.get_clock_info('perf_counter')
    print(json.dumps(dict(role=role,python=sys.version.split()[0],clock=info.implementation,
                          resolution=info.resolution,utc_ns=time.time_ns())))
    for line in sys.stdin.buffer:
        op,data=json.loads(line)
        start=now()
        output=call(op,data)
        print(json.dumps([start,now(),output],separators=(',',':')))
    db.close()


if __name__=='__main__':
    run(sys.argv[1])
