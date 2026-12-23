"""Laboratory only. A creditor chooses a debt before being shown a request."""
from contextlib import ExitStack, closing
from pathlib import Path
import json
import sqlite3
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from driver53 import (supplied, read_order, read_effect, readonly, recipient,
                      serve, ask, wire, stamp, now, digest, check, work, emit, rng,
                      uid, destination, product, owner, store, read_need, modes, open_db, utc,
                      registry, need_source, reserve, authority_read)
from workflow_phase_review.task_obligation import decide, usable

CASES = ('clean','issuer_error','bad_planning','copies_consistent',
         'no_request','neighbor_request','wrong_plan','withdraw_late',
         'wrong_debt','issuer_debt','planner_debt','no_debt',
         'foreign_debt','cancel_debt','issuer_redirect','planner_redirect')


def grid():
    return [[kind,case,list(bits),mode] for kind,case,bits,mode in
            product(range(1,6),CASES,product((0,1),repeat=4),('owed','free'))]


def original_case(case):
    if case in ('issuer_debt','no_debt','cancel_debt','issuer_redirect'):
        return 'issuer_error'
    if case in ('planner_debt','foreign_debt','planner_redirect'):
        return 'bad_planning'
    return case


def creditor(db, log):
    """No requested department, posting, schedule, reference or operation type here."""
    db.execute('CREATE TABLE debts(tx PRIMARY KEY,doc)')
    pending = {}

    def request(op, arg, publication=None):
        if op == 'cancel':
            rec = dict(pending.pop(arg[3]), cancelled=True)
            emit(log,dict(cancel=rec,at=now()))
            store(db,'debts',arg,rec)
            return
        check(op == 'open')
        statements, owners = [], []
        for scope in arg:
            account = rng.choice(scope['accounts'])
            owners.append(account)
            balances = []
            for a in scope['accounts']:
                due = rng.randrange(100,300)
                paid = due - rng.randint(1,75) if a == account else due
                balances.append([a,due,paid])
            rec = dict(scope,at=now(),balances=balances,cancelled=False)
            emit(log,rec)
            pending[scope['key'][3]] = rec
            statements.append(rec)
        for i,rec in enumerate(statements):
            posted = rec
            if publication == 'swap':
                x,y = rec['balances']
                posted = dict(rec,balances=[[x[0],*y[1:]],[y[0],*x[1:]]])
            elif publication == 'missing':
                posted = None
            elif publication == 'neighbor':
                posted = statements[1-i]
            store(db,'debts',rec['key'],posted)
        return owners
    serve(request)


def debt_read(db, key):
    raw, = db.execute('SELECT doc FROM debts WHERE tx=?',(key[3],)).fetchone()
    return dict(statement=json.loads(raw),at=now())


def requester(db, log):
    db.execute('CREATE TABLE wanted(tx PRIMARY KEY,doc)')

    def request(scopes, units, named, publication):
        batch = []
        for i, scope in enumerate(scopes):
            dept = rng.choice(units) if named is None else named[i]
            row = dict(scope, at=now(), department=dept)
            emit(log,row)
            batch.append(row)
        for i,row in enumerate(batch):
            shown = row
            if publication == 'neighbor_request':
                shown = batch[1-i]
            elif publication == 'issuer_error':
                shown = dict(row, department=units[1-units.index(row['department'])])
            elif publication == 'no_request':
                shown = None
            store(db,'wanted',row['key'],[shown,None if shown is None else stamp(shown)])
        return [r['department'] for r in batch]
    serve(request)


def observe(grants, ledger, planner, reservations, directory, wanted, obligations):
    def one(data):
        effect = read_effect(ledger,data['key'],data['part'])
        need = read_need(planner,reservations,data['key'])
        authority = authority_read(directory,wanted,data['key'])
        debt = debt_read(obligations,data['key'])
        review = read_order(grants,data['key'])
        tick = now()
        reply = decide(data,review,effect,need,authority,debt,tick,exercise=True)
        return dict(review=review,effect=effect,need=need,authority=authority,debt=debt,reply=reply,issued=now())
    serve(one)


def child(stack,role):
    peer=stack.enter_context(subprocess.Popen(
        [sys.executable,'-I','-B','-S','-u',str(HERE/'driver54.py'),role],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE))
    check(json.loads(peer.stdout.readline())=='ready')
    return peer


def run(mode):
    rows = grid()
    rng.shuffle(rows)
    if mode=='smoke':
        rows = [next(x for x in rows if x[1]==c and x[3]==m) for c in CASES for m in ('owed','free')]
    Path('grid.json').write_bytes(wire(rows))
    print(digest(wire(rows)),flush=True)
    check(input()=='begin')
    started = utc()
    with ExitStack() as stack:
        peers=[child(stack,n) for n in ('registry','creditor','requester','planner','reserver','issuer','receiver','watcher')]
        registry_peer,creditor_peer,request_peer,planner,reserver,issuer,receiver,watcher=peers
        auth = [stack.enter_context(closing(readonly(file))) for file in ('directory.db','wanted.db')]
        sources = [stack.enter_context(closing(readonly(file))) for file in ('needs.db','holds.db')]
        debts=stack.enter_context(closing(readonly('debts.db')))
        consumer=stack.enter_context(closing(readonly('current.sqlite')))
        journal=stack.enter_context(open('events.jsonl','xb'))
        receipts=stack.enter_context(open('received.jsonl','xb'))
        service=stack.enter_context(closing(sqlite3.connect(':memory:')))
        service.executescript("""CREATE TABLE source(k PRIMARY KEY,v);
            CREATE TABLE saved(tx PRIMARY KEY,value);
            CREATE TABLE zones(src,tx PRIMARY KEY,dst);""")
        boot=uid()
        slots=[uid(),uid()]
        for i,(kind,condition,bits,regime) in enumerate(rows):
            case = original_case(condition)
            session,path=uid(),uid()
            page,accounts,tasks=[uid(),uid()],[uid(),uid()],[uid(),uid()]
            service.execute('DELETE FROM source')
            service.execute('INSERT INTO source VALUES(?,?)',page)
            keys=[[session,boot,tasks[n],uid(),1,slots[n],i+1] for n in (0,1)]
            units=[uid(),uid()]
            begin=now()
            for p in (1,2):
                a,b,c = modes(case,p)
                if case=='copies_consistent':
                    a,b='swap','consistent'
                    c='shared_error'
                scopes=[dict(key=k,part=p,path=path,accounts=accounts) for k in keys]
                bindings=ask(registry_peer,scopes,units,False)
                publication = ('swap' if condition in ('wrong_debt','issuer_debt','planner_debt')
                               else 'missing' if condition == 'no_debt'
                               else 'neighbor' if condition == 'foreign_debt' else 'ok')
                due=ask(creditor_peer,'open',scopes,publication)
                named=None
                if regime=='owed':
                    mapping={a:d for d,a in bindings}
                    offset=int(condition.endswith('_redirect'))
                    named=[mapping[accounts[accounts.index(a) ^ offset]] for a in due]
                fault=case if case in ('neighbor_request','issuer_error','no_request') else 'ok'
                depts=ask(request_peer,scopes,units,named,fault)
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
                    if condition=='cancel_debt' and p==2:
                        ask(creditor_peer,'cancel',key)
                    final_need=read_need(*sources,key)
                    final_auth=authority_read(*auth,key)
                    final_debt=debt_read(debts,key)
                    last=read_order(consumer,key)
                    use=now()
                    accepted=usable(data,result,received,last,final_need,final_auth,final_debt,use)
                    finished=now()
                    accepted=accepted and finished < begin+250_000_000
                    emit(journal,dict(obs=data,result=result))
                    emit(receipts,dict(key=key,part=p,query=query,returned=returned,
                                       received=received,last=last,finished=finished,final_debt=final_debt,
                                       final_need=final_need,final_authority=final_auth,use=use,accepted=accepted,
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
                 'needs.db','holds.db','directory.db','wanted.db','debts.db'):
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
        elif role=='creditor':
            creditor(open_db(st,'debts.db'),st.enter_context(open('obligations.jsonl','xb')))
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
                      ('current.sqlite','observed.sqlite','needs.db','holds.db','directory.db','wanted.db','debts.db')))
