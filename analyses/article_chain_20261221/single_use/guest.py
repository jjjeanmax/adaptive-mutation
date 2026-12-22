"""Isolated guest for a two-task fixture. Only local disposable records and standard pipes."""
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import re
from secrets import SystemRandom
import sqlite3
import sys
import time
from uuid import uuid4

ID = re.compile('[a-f0-9]{12}4[a-f0-9]{3}[89ab][a-f0-9]{15}')
BASE = {'session','version','tasks','ops','nonce'}
POLICIES = ('open','separate','joint','local')
COUNT = 1200


def check(ok):
    if not ok:
        raise ValueError('bad test input')


def encode(r):
    return (json.dumps(r,separators=(',',':'))+'\n').encode()


def save(stem,rows):
    with Path(stem+'.jsonl').open('xb') as f:
        for x in rows:
            f.write(encode(x))
        f.flush()
        os.fsync(f.fileno())


def schedule(rng):
    # No association with task identity, no forced change or swap.
    for block in range(1,7):
        pair = list(product(range(10),repeat=2))
        left, right = pair.copy(),pair.copy()
        rng.shuffle(left)
        rng.shuffle(right)
        for group in zip(left,right):
            for codes in group:
                yield dict(condition=block, modes=[1+i%5 for i in codes],
                           extra=[i>=5 for i in codes], lane=rng.randrange(2))


def perform(db,op,mode):
    # The named channels represent entries in one table. No network operations.
    key, value = db.execute('SELECT k,v FROM item WHERE k=11').fetchone()
    if mode==1:
        return ['items',len(db.execute('SELECT k FROM item').fetchall())]
    if mode==2:
        return ['grant',db.execute('SELECT allow FROM item WHERE k=?',(key,)).fetchone()[0]]
    if mode==3:
        return ['lookup',db.execute('SELECT hit FROM item WHERE k=?',(key,)).fetchone()[0]]
    if mode==4:
        db.execute('INSERT INTO link VALUES(?,?,?)',(op,'one','two'))
        return ['bridge',db.execute('SELECT count(*) FROM link WHERE op=?',(op,)).fetchone()[0]]
    check(mode==5)
    db.execute('INSERT INTO retained VALUES(?,?)',(op,value))
    return ['retain',db.execute('SELECT v FROM retained WHERE op=?',(op,)).fetchone()[0]]


def run_pair(db,msg,plan,rng):
    tickets = [pair.copy() for pair in msg['tickets']]
    for group in tickets:
        rng.shuffle(group)
    block = plan['condition']
    paths = [msg['expected'] ^ e ^ (block==4) for e in plan['extra']]
    spent = [tickets[p].pop() for p in paths]
    lane = plan['lane']
    views = [[s] for s in spent]
    if block in (2,4):
        views[lane] = rng.sample(spent,2)
    if block==3:
        views = [rng.sample(spent,2) for _ in spent]
    if block==5:
        views[lane] = [spent[1-lane]]
    if block==6:
        views[lane] = []
    output = []
    with db:
        for i,op in enumerate(msg['ops']):
            result = perform(db,op,plan['modes'][i])
            proof = dict(op=op,task=msg['tasks'][i],result=result,seen=views[i])
            db.execute('INSERT INTO ops VALUES(?,?,?,?,?,?)',
                       (op,msg['session'],msg['version'],msg['tasks'][i],spent[i],json.dumps(proof)))
            output.append(proof)
    return dict(views=output)


def retrieve(db,m,redeem):
    views, spent = [],[]
    for task,op in zip(m['tasks'],m['ops'],strict=True):
        token,proof = db.execute('SELECT token,proof FROM ops WHERE op=? AND session=? AND version=? AND task=?',
                                 (op,m['session'],m['version'],task)).fetchone()
        views.append(json.loads(proof))
        spent.append(token)
    return dict(spent=spent) if redeem else dict(views=views)


def route(db,m):
    check(len(m['spent'])==len(set(m['spent']))==2 and len(m['values'])==2)
    check(all(type(x) is int and x in (0,1,2,77,21) for x in m['values']))
    check(len(m['allow'])==2 and all(set(x)=={'separate','joint'}
          and all(type(y) is bool for y in x.values()) for x in m['allow']))
    routes = {k:i for i,row in enumerate(m['tickets']) for k in row}
    with db:
        for i,s in enumerate(m['spent']):
            db.execute('INSERT INTO used VALUES(?,?)',(s,m['ops'][i]))
            for policy in POLICIES:
                give = dict(m['allow'][i],open=True,local=routes[s]==m['expected'])[policy]
                db.execute('INSERT INTO receipts VALUES(?,?,?,?,?,?)',
                           (m['session'],m['tasks'][i],m['ops'][i],policy,routes[s],m['values'][i] if give else None))
    return dict(stored=8)


def prepare(role,rng):
    if role=='source':
        return None,None
    if role=='audit':
        return sqlite3.connect('file:activity.db?mode=ro',uri=True),None
    if role=='sink':
        db = sqlite3.connect('output.db')
        db.executescript('CREATE TABLE used(token TEXT PRIMARY KEY, op TEXT UNIQUE);'
                         'CREATE TABLE receipts(session TEXT,task TEXT,op TEXT,policy TEXT,route INTEGER,'
                         'value INTEGER, PRIMARY KEY(op,policy));')
        return db,None
    check(role=='worker')
    db = sqlite3.connect('activity.db')
    db.executescript('CREATE TABLE item(k INTEGER PRIMARY KEY,v INTEGER,allow INTEGER,hit INTEGER);'
                     'INSERT INTO item VALUES(11,21,1,77),(12,22,0,84);'
                     'CREATE TABLE link(op TEXT PRIMARY KEY,a TEXT,b TEXT);'
                     'CREATE TABLE retained(op TEXT PRIMARY KEY,v INTEGER);'
                     'CREATE TABLE ops(op TEXT PRIMARY KEY,session TEXT,version INTEGER,task TEXT,'
                     'token TEXT UNIQUE,proof TEXT);')
    plan = list(schedule(rng))
    save('truth',plan)
    sys.stdout.buffer.write(encode(dict(truth_sha256=sha256(Path('truth.jsonl').read_bytes()).hexdigest())))
    sys.stdout.buffer.flush()
    return db,plan


def serve(role):
    rng = SystemRandom()
    db,plan = prepare(role,rng)
    seen = set()
    with Path(role+'.jsonl').open('xb') as log:
        last = None
        for seq in range(COUNT*(1+(role=='worker'))):
            row = sys.stdin.buffer.readline(2049)
            check(len(row)<=2048 and row.endswith(b'\n'))
            msg = json.loads(row)
            redeem = role=='worker' and seq%2==1
            index = seq//2 if role=='worker' else seq
            need = BASE.copy()
            if role=='worker' and not redeem or role=='sink':
                need |= {'tickets','expected'}
            if role=='sink':
                need |= {'spent','allow','values'}
            check(set(msg)==need and type(msg['version']) is int and msg['version']==1+index%2)
            check(len(msg['tasks'])==len(msg['ops'])==2 and len(set(msg['tasks']))==len(set(msg['ops']))==2)
            identifiers = [msg['session'],*msg['tasks'],*msg['ops'],msg['nonce']]
            if 'tickets' in msg:
                check(type(msg['expected']) is int and msg['expected'] in (0,1))
                check(len(msg['tickets'])==2 and all(len(g)==2 for g in msg['tickets']))
                identifiers += sum(msg['tickets'],[])
            check(all(type(x) is str and ID.fullmatch(x) for x in identifiers)
                  and len(set(identifiers))==len(identifiers) and msg['nonce'] not in seen)
            seen.add(msg['nonce'])
            if redeem:
                check(all(last[k]==msg[k] for k in BASE-{'nonce'}))
                answer = retrieve(db,msg,True)
            else:
                if index%2:
                    check(msg['session']==last['session'] and msg['tasks']==last['tasks'])
                last = msg
                if role=='source':
                    answer = dict(expected=rng.randrange(2),tickets=[[uuid4().hex,uuid4().hex] for _ in (0,1)])
                elif role=='worker':
                    answer = run_pair(db,msg,plan[index],rng)
                elif role=='audit':
                    answer = retrieve(db,msg,False)
                else:
                    answer = route(db,msg)
            raw = encode(dict({k:msg[k] for k in sorted(BASE)},seq=seq+1,local_ns=time.monotonic_ns(),**answer))
            log.write(raw)
            sys.stdout.buffer.write(raw)
            sys.stdout.buffer.flush()
    if db is not None:
        db.close()
    if role=='sink':
        with sqlite3.connect('file:output.db?mode=ro',uri=True) as db:
            db.row_factory = sqlite3.Row
            save('sink_final',(dict(x) for x in db.execute('SELECT * FROM receipts ORDER BY rowid')))


if __name__=='__main__':
    os.umask(0o077)
    serve(sys.argv[1])
