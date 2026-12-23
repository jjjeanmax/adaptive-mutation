"""Laboratory services. Line protocol on stdin only. No listener or external assets."""
import json
from pathlib import Path
import secrets
import sqlite3
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from measure import work
from workflow_phase_review.task_transfer_hold import evaluate

now = time.perf_counter_ns


def check(ok):
    if not ok:
        raise ValueError('state')


def run(role):
    db = sqlite3.connect(':memory:')
    db.executescript('''
    CREATE TABLE holds(tx,idx,busy,PRIMARY KEY(tx,idx));
    CREATE TABLE source(k PRIMARY KEY,v);
    CREATE TABLE zones(src,tx,dst);
    CREATE TABLE saved(tx,value);
    CREATE TABLE ledger(tx,part,doc,PRIMARY KEY(tx,part));
    CREATE TABLE posting(tx,part,doc,PRIMARY KEY(tx,part));
    CREATE TABLE balance(tx,idx,units,PRIMARY KEY(tx,idx));
    ''')
    opened = []
    cache = {}

    def store(table,s,body):
        db.execute('INSERT INTO '+table+' VALUES(?,?,?)',
                   (s['key'][3],s['part'],json.dumps(body)))

    def grant(s, change):
        tx = s['key'][3]
        if s['part']==1:
            check(change=='stay')
            index = secrets.randbelow(2)
            events = [[1,'open',s['accounts'][index]]]
        else:
            prev, = db.execute('SELECT doc FROM ledger WHERE tx=? AND part=1',(tx,)).fetchone()
            prior = json.loads(prev)
            check(prior['scope']['key']==s['key'] and prior['scope']['accounts']==s['accounts']
                  and prior['scope']['nonce']!=s['nonce'])
            events = prior['journal']
            other = s['accounts'][1-s['accounts'].index(events[0][2])]
            if change!='stay':
                check(change in ('accept','cancel'))
                events += [[2,'propose',other],[3,change,other]]
        order = dict(scope=s,journal=events)
        with db:
            store('ledger',s,order)
        return dict(order,source='sender')

    def receive(document, j, page, index):
        s = document['scope']
        tx = s['key'][3]
        check(document['source']=='sender' and s['resource']==page[0])
        with db:
            store('ledger',s,dict(scope=s,journal=document['journal']))
        doc, = db.execute('SELECT doc FROM ledger WHERE tx=? AND part=?',(tx,s['part'])).fetchone()
        def busy():
            return [r[0] for r in db.execute('SELECT busy FROM holds WHERE tx=? ORDER BY idx',(tx,))]
        ids = s['accounts']
        with db:
            if s['part']==1:
                for idx,account in enumerate(ids):
                    db.execute('INSERT INTO holds VALUES(?,?,?)',
                               (tx,idx,int(account==document['journal'][0][2])))
            before_hold = busy()
            if s['part']==2:
                _,proposal,final = document['journal']
                pending = ids.index(proposal[2])
                db.execute('UPDATE holds SET busy=1 WHERE tx=? AND idx=?',(tx,pending))
                check(busy()==[1,1])
                release = pending if final[1]=='cancel' else 1-pending
                db.execute('UPDATE holds SET busy=0 WHERE tx=? AND idx=?',(tx,release))
        hold = dict(scope=s,before=before_hold,after=busy())
        def balance():
            return [r[0] for r in db.execute('SELECT units FROM balance WHERE tx=? ORDER BY idx',(tx,))]
        with db:
            if s['part']==1:
                for a in range(2):
                    db.execute('INSERT INTO balance VALUES(?,?,?)',(tx,a,10+secrets.randbelow(999)))
            before = balance()
            db.execute('DELETE FROM source')
            db.execute('INSERT INTO source VALUES(?,?)',page)
            op = work(db,j,page,tx)
            db.execute('UPDATE balance SET units=units+1 WHERE tx=? AND idx=?',(tx,index))
            after = balance()
            store('posting',s,dict(scope=s,before=before,after=after,operation=op,reservation=hold))
        delta = [y-x for x,y in zip(before,after)]
        return dict(scope=s,hold=hold,work=op,receiver=dict(json.loads(doc),source='receiver'),
                    posting=dict(scope=s,delta=delta,product=op['product']))

    def handle(op, data):
        if op=='audit':
            check(not opened and role!='observer')
            table = 'posting' if role=='receiver' else 'ledger'
            return [json.loads(d) for d, in db.execute('SELECT doc FROM '+table+' ORDER BY rowid')]
        if role=='observer':
            check(op=='predict' and len(data)==2)
            answers = []
            for envelope in data:
                s = envelope['message']['scope']
                key = tuple(s['key'])
                previous = cache.pop(key,None)
                if s['part']==1 and previous is None:
                    cache[key]=envelope
                answers.append(dict(lab=evaluate(previous,envelope,exercise=True),
                                    public=evaluate(previous,envelope)))
            return answers
        if op=='close':
            check(opened==data and len(data)==2)
            opened.clear()
            return True
        check(not opened and len(data)==2)
        if role=='sender':
            check(op=='grant')
            result = [grant(*args) for args in data]
        else:
            check(role=='receiver' and op=='apply')
            result = [receive(*args) for args in data]
        opened.extend(r['scope']['nonce'] for r in result)
        return result

    clock = time.get_clock_info('perf_counter')
    print(json.dumps(dict(role=role,python=sys.version.split()[0],clock=clock.implementation,
                          resolution=clock.resolution,utc_ns=time.time_ns())))
    for line in sys.stdin.buffer:
        op,data = json.loads(line)
        start = now()
        result = handle(op,data)
        print(json.dumps([start,now(),result],separators=(',',':')))
    db.close()


if __name__=='__main__':
    run(sys.argv[1])
