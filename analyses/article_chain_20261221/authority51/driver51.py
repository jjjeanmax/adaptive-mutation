"""One local guest, synthetic balances, two separately opened read-only channels."""
from pathlib import Path
import json
import sqlite3
import sys
import subprocess
from contextlib import ExitStack, closing
from itertools import product

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from worker import (serve, ask, now, work, rng, emit, wire, digest, check, uid, quantity)
from design50 import CONDITIONS, destination
from workflow_phase_review.task_effect import estimate as previous, stamp, LIMIT
from workflow_phase_review.task_verified_use import estimate, checked, effective_data, still_current
from direct_check import direct, at_tick, UNKNOWN


CASES = CONDITIONS + ('no_order','no_effect','stale','withdraw','withdraw_late','shared_error')


def grid():
    return [[kind,case,list(bits)] for kind,case,bits in
            product(range(1,6),CASES,product((0,1),repeat=4))]


def owner(db, channel):
    db.execute('CREATE TABLE mandate(tx, part, doc, PRIMARY KEY(tx,part))')
    db.execute('CREATE TABLE withdrawal(tx, part, at, PRIMARY KEY(tx,part))')
    channel.execute('CREATE TABLE current(tx PRIMARY KEY,doc,revoked)')

    def request(op, key, p, path=None, accounts=None, amend=None, publish=None):
        tx = key[3]
        if op == 'withdraw':
            at = now()
            with db:
                db.execute('INSERT INTO withdrawal VALUES(?,?,?)',(tx,p,at))
            with channel:
                check(channel.execute('UPDATE current SET revoked=1 WHERE tx=?',(tx,)).rowcount==1)
            return at
        check(op == 'issue')
        if p == 1:
            choice = rng.choice(accounts)
        else:
            old = json.loads(db.execute('SELECT doc FROM mandate WHERE tx=? AND part=1',(tx,)).fetchone()[0])
            check(old['key']==key and old['path']==path and old['accounts']==accounts)
            choice = accounts[accounts.index(old['allowed']) ^ int(amend)]
        doc = dict(key=key,part=p,at=now(),path=path,accounts=accounts,
                   allowed=choice,receipt=uid())
        with db:
            db.execute('INSERT INTO mandate VALUES(?,?,?)',(tx,p,wire(doc)))
        if publish != 'stale':
            visible = doc.copy()
            if publish == 'shared_error':
                visible['allowed'] = accounts[1-accounts.index(choice)]
            with channel:
                channel.execute('DELETE FROM current WHERE tx=?',(tx,))
                if publish != 'no_order':
                    channel.execute('INSERT INTO current VALUES(?,?,0)',(tx,wire(visible)))
        return doc
    serve(request)


def readonly(file):
    return sqlite3.connect(Path(file).resolve().as_uri()+'?mode=ro',uri=True)


def read_order(conn, key):
    row = conn.execute('SELECT doc,revoked FROM current WHERE tx=?',(key[3],)).fetchone()
    if row is None:
        return None
    raw, flag = row
    check(type(flag) is int and flag in (0,1))
    return dict(doc=json.loads(raw),revoked=bool(flag),at=now())


def read_effect(conn, key, part):
    tx = key[3]
    row = conn.execute('SELECT scope,ref,path,product FROM observed WHERE tx=? AND part=?',
                       (tx,part)).fetchone()
    if row is None:
        return None
    scope, ref, path, item = row
    deltas = [[a,after-before] for a,before,after in conn.execute(
        'SELECT account,opening,closing FROM balances WHERE tx=? AND part=? ORDER BY account',
        (tx,part))]
    return dict(key=json.loads(scope),part=part,receipt=ref,path=path,
                payload=stamp(json.loads(item)),effects=deltas,at=now())


def predict(data, review, effect, tick):
    answer = estimate(data,review,effect,tick,exercise=True)
    public = estimate(data,review,effect,tick)
    before = previous(data,tick,exercise=True)['answers']['bound']
    owner_only = public['phases']
    plain = UNKNOWN
    try:
        corrected = checked(data, review, tick)
        owner_only = previous(corrected,tick,exercise=True)['answers']['bound']
        raw = effective_data(data, review, effect, tick)
        plain = at_tick(raw,direct(raw),tick)
    except (ValueError,TypeError,KeyError,AttributeError,IndexError):
        pass
    return dict(before=before,owner=owner_only,answer=answer,public=public,direct=plain)


def observe(grants, ledger):
    def one(data):
        effect = read_effect(ledger,data['key'],data['part'])
        review = read_order(grants,data['key'])
        tick = now()
        reply = predict(data,review,effect,tick)
        return dict(effect=effect,review=review,reply=reply,issued=now())
    serve(one)


def child(stack,role):
    peer=stack.enter_context(subprocess.Popen(
        [sys.executable,'-I','-B','-S','-u',str(HERE/'driver51.py'),role],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE))
    check(json.loads(peer.stdout.readline())=='ready')
    return peer


def supplied(doc, work_item, pointer, other, read, begin, seen, returned, case):
    doc = doc.copy()
    if case in ('false_order','shared_error'):
        doc['allowed'], = set(doc['accounts']) - {doc['allowed']}
    if case in ('lost_pointer','silent'):
        pointer = None
    if case in ('wrong_pointer','wrong_read'):
        pointer = other
    if case == 'wrong_read':
        read = other
    if case == 'silent':
        read = None
    return dict(key=doc['key'],part=doc['part'],begin=begin,seen=seen,work=work_item,
                assignment=doc,pointer=pointer,reread=read,arrived=returned)


def recipient(db, public):
    public.execute('CREATE TABLE observed(tx,part,scope,ref,path,product,PRIMARY KEY(tx,part))')
    public.execute('CREATE TABLE balances(tx,part,account,opening,closing,PRIMARY KEY(tx,part,account))')
    db.executescript("""
        CREATE TABLE supply(tx,part,ref UNIQUE,scope,path,payload,probed,visible,
                           PRIMARY KEY(tx,part));
        CREATE TABLE postings(tx,part,account,opening,closing,PRIMARY KEY(tx,part,account));
        CREATE TABLE balance(tx,account,units,PRIMARY KEY(tx,account));
    """)
    ro=sqlite3.connect(Path('use.sqlite').resolve().as_uri()+'?mode=ro',uri=True)
    def submit(key,part,ref,path,accounts,work_item,chosen,visible):
        tx=key[3]
        with db:
            db.execute('INSERT INTO supply VALUES(?,?,?,?,?,?,?,?)',
                       (tx,part,ref,wire(key),path,wire(work_item),now(),visible))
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
        if visible:
            with public:
                public.execute('INSERT INTO observed VALUES(?,?,?,?,?,?)',
                               (tx,part,wire(key),ref,path,wire(work_item)))
                public.executemany('INSERT INTO balances VALUES(?,?,?,?,?)',ro.execute(
                    'SELECT * FROM postings WHERE tx=? AND part=?',(tx,part)))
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


def run(mode):
    rows = grid()
    rng.shuffle(rows)
    if mode=='smoke':
        rows = [next(x for x in rows if x[1]==c) for c in
                ('withdraw_late','withdraw','zero','shared_error')]
    Path('grid.json').write_bytes(wire(rows))
    print(digest(wire(rows)),flush=True)
    check(input()=='begin')
    with ExitStack() as stack:
        issuer,receiver,watcher=[child(stack,n) for n in ('issuer','receiver','watcher')]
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
                mode_out = (case if case in ('no_order','shared_error')
                            or case=='stale' and p==2 else 'normal')
                docs=[ask(issuer,'issue',k,p,path,accounts,case=='approved' and p==2,mode_out)
                      for k in keys]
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
                        ask(issuer,'withdraw',key,p)
                    query=now()
                    read=ask(receiver,'fetch',key,p,doc['receipt'])
                    returned=now()
                    data=supplied(doc,products[n],pointers[n],pointers[1-n],read,begin,seen,returned,case)
                    result=ask(watcher,data)
                    received=now()
                    if case=='withdraw_late' and p==2:
                        ask(issuer,'withdraw',key,p)
                    last=read_order(consumer,key)
                    use=now()
                    accepted=still_current(data,result['review'],result['effect'],
                                           result['reply']['answer'],received,last,use)
                    emit(journal,dict(obs=data,result=result))
                    emit(receipts,dict(key=key,part=p,query=query,returned=returned,
                                       received=received,last=last,use=use,accepted=accepted,
                                       answer_digest=stamp(result)))
            if (i+1)%160==0:
                print(i+1,flush=True)
        for peer in (issuer,receiver,watcher):
            peer.stdin.close()
            check(peer.wait(timeout=10)==0)


if __name__ == '__main__':
    role=sys.argv[1]
    if role in ('full','smoke'):
        run(role)
    elif role=='issuer':
        with closing(sqlite3.connect('orders.sqlite')) as db, closing(sqlite3.connect('current.sqlite')) as channel:
            owner(db,channel)
    elif role=='receiver':
        with closing(sqlite3.connect('use.sqlite')) as db, closing(sqlite3.connect('observed.sqlite')) as public:
            recipient(db,public)
    elif role=='watcher':
        with closing(readonly('current.sqlite')) as grants, closing(readonly('observed.sqlite')) as ledger:
            observe(grants,ledger)
