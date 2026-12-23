"""On-guest experiment. All objects and balances are disposable laboratory data."""
from contextlib import ExitStack, closing
from datetime import datetime, timezone
from pathlib import Path
import json
import sqlite3
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from driver51 import (CASES as OLD, supplied, read_order, read_effect, readonly, recipient,
                      serve, ask, wire, stamp, now, digest, check, work, emit, rng, uid,
                      destination, product, estimate as prior, direct, at_tick, UNKNOWN)
from workflow_phase_review.task_need import confirmed, estimate, usable

ADDED = ('no_plan','no_hold','wrong_plan','wrong_hold','foreign_plan','cancel_hold',
         'joint_error','all_error')
CASES = OLD + ADDED


def grid():
    return [[kind,case,list(bits)] for kind,case,bits in
            product(range(1,6),CASES,product((0,1),repeat=4))]


def store(db, name, key, item):
    with db:
        db.execute('INSERT OR REPLACE INTO '+name+' VALUES(?,?)',(key[3], wire(item)))


def need_source(db, log):
    previous = {}
    db.execute('CREATE TABLE need(tx PRIMARY KEY,doc)')

    def request(keys, p, path, accounts, amend, published):
        batch = []
        for key in keys:
            tx = key[3]
            if p == 1:
                pick = rng.randrange(2)
            else:
                pick = previous.pop(tx) ^ int(amend)
            if p == 1:
                previous[tx] = pick
            stock = []
            for n,a in enumerate(accounts):
                required = rng.randrange(30,90)
                stock.append([a,required + (-1 if n == pick else 1)*rng.randrange(1,24),required])
            doc = dict(key=key,part=p,path=path,accounts=accounts,stock=stock,at=now())
            emit(log,doc)
            batch.append(doc)
        for n,d in enumerate(batch):
            record = batch[1-n] if published=='other' else d
            if published=='swap':
                record = dict(d,stock=[[acct,req*2-avail,req] for acct,avail,req in d['stock']])
            store(db,'need',d['key'],None if published=='missing' else record)
        return batch
    serve(request)


def reserve(db,log):
    db.execute('CREATE TABLE hold(tx PRIMARY KEY,doc)')
    pending = {}

    def request(op, arg, published=None):
        if op == 'cancel':
            rec = dict(pending.pop(arg[3]),revoked=True)
            at = now()
            emit(log,dict(cancel=rec,at=at))
            store(db,'hold',arg,rec)
            return
        check(op=='reserve')
        plan = arg
        target, = [(acct,minimum-qty) for acct,qty,minimum in plan['stock'] if qty<minimum]
        doc = {k:plan[k] for k in ('key','part','path','accounts')}
        doc.update(account=target[0],units=target[1],at=now(),revoked=False)
        emit(log,doc)
        pending[doc['key'][3]] = doc
        visible = dict(doc)
        if published=='swap':
            visible['account'], = set(doc['accounts']) - {doc['account']}
        store(db,'hold',doc['key'],None if published=='missing' else visible)
    serve(request)


def owner(db,channel):
    db.execute('CREATE TABLE mandate(tx, part, doc, PRIMARY KEY(tx,part))')
    db.execute('CREATE TABLE withdrawal(tx, part, at, PRIMARY KEY(tx,part))')
    channel.execute('CREATE TABLE current(tx PRIMARY KEY,doc,revoked)')

    def request(op, arg, publish=None):
        if op=='withdraw':
            with db:
                db.execute('INSERT INTO withdrawal VALUES(?,?,?)',(arg[3],2,now()))
            with channel:
                check(channel.execute('UPDATE current SET revoked=1 WHERE tx=?',(arg[3],)).rowcount==1)
            return
        check(op=='issue')
        plan = arg
        doc = {k:plan[k] for k in ('key','part','path','accounts')}
        choice, = [a for a,qty,req in plan['stock'] if qty < req]
        doc.update(allowed=choice,receipt=uid(),at=now())
        tx = doc['key'][3]
        with db:
            db.execute('INSERT INTO mandate VALUES(?,?,?)',(tx,doc['part'],wire(doc)))
        if publish != 'stale':
            visible = doc.copy()
            if publish=='shared_error':
                visible['allowed'], = set(doc['accounts']) - {choice}
            with channel:
                channel.execute('DELETE FROM current WHERE tx=?',(tx,))
                if publish != 'no_order':
                    channel.execute('INSERT INTO current VALUES(?,?,0)',(tx,wire(visible)))
        return doc
    serve(request)


def read_need(planner, reservations, key):
    def one(db,table):
        row, = db.execute('SELECT doc FROM '+table+' WHERE tx=?',(key[3],)).fetchone()
        return json.loads(row)
    return dict(plan=one(planner,'need'),hold=one(reservations,'hold'),at=now())


def predict(data,review,effect,need,tick):
    answer = estimate(data,review,effect,need,tick,exercise=True)
    public = estimate(data,review,effect,need,tick)
    before = prior(data,review,effect,tick,exercise=True)['phases']
    plain = UNKNOWN
    try:
        raw = confirmed(data,review,effect,need,tick)
        plain = at_tick(raw,direct(raw),tick)
    except (ValueError,TypeError,KeyError,AttributeError,IndexError):
        pass
    return dict(answer=answer,public=public,before=before,direct=plain)


def observe(grants, ledger, planner, reservations):
    def one(data):
        effect = read_effect(ledger,data['key'],data['part'])
        need = read_need(planner,reservations,data['key'])
        review = read_order(grants,data['key'])
        tick = now()
        answer = predict(data,review,effect,need,tick)
        return dict(review=review,effect=effect,need=need,reply=answer,issued=now())
    serve(one)


def child(stack,role):
    peer=stack.enter_context(subprocess.Popen(
        [sys.executable,'-I','-B','-S','-u',str(HERE/'driver52.py'),role],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE))
    check(json.loads(peer.stdout.readline())=='ready')
    return peer


def modes(case,part):
    plan = {'no_plan':'missing','wrong_plan':'swap','foreign_plan':'other'}.get(case,'ok')
    hold = {'no_hold':'missing','wrong_hold':'swap'}.get(case,'ok')
    grant = 'normal'
    if case in ('joint_error','all_error'):
        plan=hold='swap'
    if case in ('shared_error','all_error'):
        grant='shared_error'
    elif case=='no_order' or case=='stale' and part==2:
        grant=case
    return plan,hold,grant


def utc():
    return datetime.now(timezone.utc).isoformat()


def run(mode):
    rows = grid()
    rng.shuffle(rows)
    if mode=='smoke':
        rows = [next(x for x in rows if x[1]==c) for c in CASES]
    Path('grid.json').write_bytes(wire(rows))
    print(digest(wire(rows)),flush=True)
    check(input()=='begin')
    started = utc()
    with ExitStack() as stack:
        peers=[child(stack,n) for n in ('planner','reserver','issuer','receiver','watcher')]
        planner,reserver,issuer,receiver,watcher=peers
        sources = [stack.enter_context(closing(readonly(file))) for file in ('needs.db','holds.db')]
        consumer=stack.enter_context(closing(readonly('current.sqlite')))
        journal=stack.enter_context(open('events.jsonl','xb'))
        receipts=stack.enter_context(open('received.jsonl','xb'))
        service=stack.enter_context(closing(sqlite3.connect(':memory:')))
        service.executescript("""CREATE TABLE source(k PRIMARY KEY,v);
            CREATE TABLE saved(tx PRIMARY KEY,value);
            CREATE TABLE zones(src,tx PRIMARY KEY,dst);""")
        boot=uid()
        slots=[uid(),uid()]
        for i,(kind,case,bits) in enumerate(rows):
            session,path=uid(),uid()
            page,accounts,tasks=[uid(),uid()],[uid(),uid()],[uid(),uid()]
            service.execute('DELETE FROM source')
            service.execute('INSERT INTO source VALUES(?,?)',page)
            keys=[[session,boot,tasks[n],uid(),1,slots[n],i+1] for n in (0,1)]
            begin=now()
            for p in (1,2):
                a,b,c = modes(case,p)
                plans = ask(planner,keys,p,path,accounts,case=='approved' and p==2,a)
                for plan in plans:
                    ask(reserver,'reserve',plan,b)
                docs = [ask(issuer,'issue',plan,c) for plan in plans]
                if p==1:
                    products=[work(service,kind,page,k[3]) for k in keys]
                seen=now()
                pointers=[]
                for n,key in enumerate(keys):
                    dest=destination(case,p,accounts.index(docs[n]['allowed']),bits[2*(p-1)+n])
                    pointers.append(ask(receiver,'submit',key,p,docs[n]['receipt'],path,
                                        accounts,products[n],dest,case!='no_effect'))
                for n in rng.sample([0,1],2):
                    key,doc=keys[n],docs[n]
                    if case=='withdraw' and p==2:
                        ask(issuer,'withdraw',key)
                    query=now()
                    read=ask(receiver,'fetch',key,p,doc['receipt'])
                    returned=now()
                    data=supplied(doc,products[n],pointers[n],pointers[1-n],read,begin,seen,returned,
                                  'shared_error' if case=='all_error' else case)
                    result=ask(watcher,data)
                    received=now()
                    if case=='withdraw_late' and p==2:
                        ask(issuer,'withdraw',key)
                    if case=='cancel_hold' and p==2:
                        ask(reserver,'cancel',key)
                    final_need=read_need(*sources,key)
                    last=read_order(consumer,key)
                    use=now()
                    accepted=usable(data,result['review'],result['effect'],result['need'],
                                           result['reply']['answer'],received,last,final_need,use)
                    emit(journal,dict(obs=data,result=result))
                    emit(receipts,dict(key=key,part=p,query=query,returned=returned,
                                       received=received,last=last,final_need=final_need,use=use,accepted=accepted,
                                       answer_digest=stamp(result)))
            if (i+1)%160==0:
                print(i+1,flush=True)
        for peer in peers:
            peer.stdin.close()
            check(peer.wait(timeout=10)==0)


    ended = utc()
    # Read-only connections can outlive the writers. Make the exported main
    # database self-contained after *all* readers and writers have closed.
    for path in ('orders.sqlite','current.sqlite','observed.sqlite','use.sqlite',
                 'needs.db','holds.db'):
        with closing(sqlite3.connect(path)) as db:
            check(db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()==(0,0,0))
            check(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)])
        check(not Path(path+'-wal').exists() or Path(path+'-wal').stat().st_size==0)
    Path('clock.json').write_bytes(wire(dict(start=started,end=ended,mode=mode)))


def open_db(stack, filename):
    db = stack.enter_context(closing(sqlite3.connect(filename)))
    check(db.execute('PRAGMA journal_mode=WAL').fetchone()==('wal',))
    db.execute('PRAGMA synchronous=NORMAL')
    return db


if __name__=='__main__':
    role=sys.argv[1]
    with ExitStack() as st:
        if role in ('full','smoke'):
            run(role)
        elif role=='planner':
            need_source(open_db(st,'needs.db'),st.enter_context(open('intent.jsonl','xb')))
        elif role=='reserver':
            reserve(open_db(st,'holds.db'),st.enter_context(open('reserved.jsonl','xb')))
        elif role=='issuer':
            owner(open_db(st,'orders.sqlite'),open_db(st,'current.sqlite'))
        elif role=='receiver':
            recipient(open_db(st,'use.sqlite'),open_db(st,'observed.sqlite'))
        elif role=='watcher':
            observe(*(st.enter_context(closing(readonly(f))) for f in
                      ('current.sqlite','observed.sqlite','needs.db','holds.db')))
