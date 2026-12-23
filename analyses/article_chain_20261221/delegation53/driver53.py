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
from driver51 import (supplied, read_order, read_effect, readonly, recipient,
                      serve, ask, wire, stamp, now, digest, check, work, emit, rng,
                      uid, destination, product)
from driver52 import (CASES as OLD, owner, store, read_need, modes, open_db, utc,
                      estimate as majority)
from workflow_phase_review.task_department import estimate, usable

ADDED = ('pair_consistent','copies_consistent','bad_planning','request_swap',
         'register_swap','no_request','neighbor_request','issuer_error')
CASES = OLD + ADDED


def grid():
    return [[kind,case,list(bits)] for kind,case,bits in
            product(range(1,6),CASES,product((0,1),repeat=4))]


def registry(db, log):
    previous = {}
    db.execute('CREATE TABLE directory(tx PRIMARY KEY,doc)')

    def request(scopes, units, swap):
        if scopes[0]['part'] == 1:
            accounts = scopes[0]['accounts'][:]
            rng.shuffle(accounts)
            bindings = [[u,a] for u,a in zip(units,accounts)]
            previous[scopes[0]['key'][0]] = bindings
        else:
            bindings = previous.pop(scopes[0]['key'][0])
        for scope in scopes:
            row = dict(scope, at=now(), bindings=bindings)
            emit(log, row)
            exposed = row
            if swap:
                exposed = dict(row,bindings=[[u,bindings[1-i][1]] for i,(u,a) in enumerate(bindings)])
            store(db,'directory',scope['key'],[exposed,stamp(row)])
        return bindings
    serve(request)


def requester(db, log):
    previous = {}
    db.execute('CREATE TABLE wanted(tx PRIMARY KEY,doc)')

    def request(scopes, units, amend, fault):
        batch = []
        for scope in scopes:
            tx = scope['key'][3]
            if scope['part'] == 1:
                pick = previous[tx] = rng.randrange(2)
            else:
                pick = previous.pop(tx) ^ int(amend)
            row = dict(scope, at=now(), department=units[pick])
            emit(log,row)
            batch.append(row)
        for i,row in enumerate(batch):
            shown, pin = row, stamp(row)
            if fault == 'neighbor_request':
                shown = batch[1-i]
                pin = stamp(shown)
            elif fault in ('request_swap','issuer_error'):
                shown = dict(row, department=units[1-units.index(row['department'])])
                if fault == 'issuer_error':
                    pin = stamp(shown)
            elif fault == 'no_request':
                shown, pin = None, None
            store(db,'wanted',row['key'],[shown,pin])
        return [r['department'] for r in batch]
    serve(request)


def authority_read(directory, wanted, key):
    def one(db,table):
        row, = db.execute('SELECT doc FROM '+table+' WHERE tx=?',(key[3],)).fetchone()
        return json.loads(row)
    register,rpin = one(directory,'directory')
    order,opin = one(wanted,'wanted')
    return dict(register=register,register_hash=rpin,request=order,request_hash=opin,at=now())


def need_source(db, log):
    db.execute('CREATE TABLE need(tx PRIMARY KEY,doc)')

    def request(keys, p, path, accounts, destinations, published):
        batch = []
        for key,direction in zip(keys,destinations):
            pick = accounts.index(direction)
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
        if published in ('swap','consistent'):
            visible['account'], = set(doc['accounts']) - {doc['account']}
        if published=='consistent':
            visible['units'], = [qty-r for a,qty,r in plan['stock'] if a==visible['account']]
        store(db,'hold',doc['key'],None if published=='missing' else visible)
    serve(request)


def predict(data,review,effect,need,authority,tick):
    args = data,review,effect,need,authority,tick
    return dict(answer=estimate(*args,exercise=True),public=estimate(*args),
                raw=estimate(*args,exercise=True,raw=True)['phases'],
                before=majority(data,review,effect,need,tick,exercise=True)['phases'])


def observe(grants, ledger, planner, reservations, directory, wanted):
    def one(data):
        effect = read_effect(ledger,data['key'],data['part'])
        need = read_need(planner,reservations,data['key'])
        authority = authority_read(directory,wanted,data['key'])
        review = read_order(grants,data['key'])
        tick = now()
        reply = predict(data,review,effect,need,authority,tick)
        return dict(review=review,effect=effect,need=need,authority=authority,reply=reply,issued=now())
    serve(one)


def child(stack,role):
    peer=stack.enter_context(subprocess.Popen(
        [sys.executable,'-I','-B','-S','-u',str(HERE/'driver53.py'),role],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE))
    check(json.loads(peer.stdout.readline())=='ready')
    return peer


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
        peers=[child(stack,n) for n in ('registry','requester','planner','reserver','issuer','receiver','watcher')]
        registry_peer,request_peer,planner,reserver,issuer,receiver,watcher=peers
        auth = [stack.enter_context(closing(readonly(file))) for file in ('directory.db','wanted.db')]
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
            units=[uid(),uid()]
            begin=now()
            for p in (1,2):
                a,b,c = modes(case,p)
                if case in ('pair_consistent','copies_consistent'):
                    a,b='swap','consistent'
                    if case=='copies_consistent':
                        c='shared_error'
                scopes=[dict(key=k,part=p,path=path,accounts=accounts) for k in keys]
                bindings=ask(registry_peer,scopes,units,case=='register_swap')
                fault=case if case in ADDED[3:] else 'normal'
                depts=ask(request_peer,scopes,units,case=='approved' and p==2,fault)
                requested=[dict(bindings)[d] for d in depts]
                directions=([accounts[1-accounts.index(x)] for x in requested]
                            if case=='bad_planning' else requested)
                plans = ask(planner,keys,p,path,accounts,directions,a)
                for plan in plans:
                    ask(reserver,'reserve',plan,b)
                docs = [ask(issuer,'issue',plan,c) for plan in plans]
                if p==1:
                    products=[work(service,kind,page,k[3]) for k in keys]
                seen=now()
                pointers=[]
                for n,key in enumerate(keys):
                    dest=destination(case,p,accounts.index(requested[n]),bits[2*(p-1)+n])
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
                                  'shared_error' if case in ('all_error','copies_consistent') else case)
                    result=ask(watcher,data)
                    received=now()
                    if case=='withdraw_late' and p==2:
                        ask(issuer,'withdraw',key)
                    if case=='cancel_hold' and p==2:
                        ask(reserver,'cancel',key)
                    final_need=read_need(*sources,key)
                    final_auth=authority_read(*auth,key)
                    last=read_order(consumer,key)
                    use=now()
                    accepted=usable(data,result['review'],result['effect'],result['need'],result['authority'],
                                    result['reply']['answer'],received,last,final_need,final_auth,use)
                    emit(journal,dict(obs=data,result=result))
                    emit(receipts,dict(key=key,part=p,query=query,returned=returned,
                                       received=received,last=last,final_need=final_need,final_authority=final_auth,use=use,accepted=accepted,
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
                 'needs.db','holds.db','directory.db','wanted.db'):
        with closing(sqlite3.connect(path)) as db:
            check(db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()==(0,0,0))
            check(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)])
        check(not Path(path+'-wal').exists() or Path(path+'-wal').stat().st_size==0)
    Path('clock.json').write_bytes(wire(dict(start=started,end=ended,mode=mode)))


if __name__=='__main__':
    role=sys.argv[1]
    with ExitStack() as st:
        if role in ('full','smoke'):
            run(role)
        elif role=='registry':
            registry(open_db(st,'directory.db'),st.enter_context(open('register.jsonl','xb')))
        elif role=='requester':
            requester(open_db(st,'wanted.db'),st.enter_context(open('requests.jsonl','xb')))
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
                      ('current.sqlite','observed.sqlite','needs.db','holds.db','directory.db','wanted.db')))
