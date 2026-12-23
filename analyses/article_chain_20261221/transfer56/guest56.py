"""Laboratory services. Line protocol on stdin only. No listener or external assets."""
import json
from pathlib import Path
import secrets
import sqlite3
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from measure import work
from workflow_phase_review.task_transfer import observe

now = time.perf_counter_ns


def check(ok):
    if not ok:
        raise ValueError('state')


def run(role):
    db = sqlite3.connect(':memory:')
    db.executescript('''
    CREATE TABLE source(k PRIMARY KEY,v);
    CREATE TABLE zones(src,tx,dst);
    CREATE TABLE saved(tx,value);
    CREATE TABLE ledger(tx,part,doc,PRIMARY KEY(tx,part));
    CREATE TABLE posting(tx,part,doc,PRIMARY KEY(tx,part));
    CREATE TABLE balance(tx,idx,units,PRIMARY KEY(tx,idx));
    ''')
    opened = []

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
            store('posting',s,dict(scope=s,before=before,after=after,operation=op))
        delta = [y-x for x,y in zip(before,after)]
        return dict(scope=s,work=op,receiver=dict(json.loads(doc),source='receiver'),
                    posting=dict(scope=s,delta=delta,product=op['product']))

    def handle(op, data):
        if op=='audit':
            check(not opened and role!='observer')
            table = 'posting' if role=='receiver' else 'ledger'
            return [json.loads(d) for d, in db.execute('SELECT doc FROM '+table+' ORDER BY rowid')]
        if role=='observer':
            check(op=='predict' and len(data)==2)
            return [dict(lab=observe(m,exercise=True),public=observe(m)) for m in data]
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
