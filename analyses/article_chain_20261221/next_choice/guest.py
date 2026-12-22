"""Inert choice exercise. Only synthetic SQLite rows and local pipes."""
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

ID = re.compile('[a-f0-9]{12}4[a-f0-9]{3}[89ab][a-f0-9]{15}')
BASE = {'session','version','tasks','ops','nonce'}
POLICIES = ('open','one','full','local')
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
                extra = [i>=5 for i in codes]
                weights = [rng.randint(1,7) if block in (4,3 if x else 2) else
                           rng.randint(5,7) if x else rng.randint(1,3) for x in extra]
                yield dict(condition=block, modes=[1+i%5 for i in codes],extra=extra,weights=weights)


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


def choose(options, weight):
    # The first row is the authorized one. Break ties in its favour.
    return max(options, key=lambda row:row[1] if row[2] else weight)[0]


def choices(order, weight, rank, note=0):
    return choose([(order,rank,True,note),(1-order,0,False,note)],weight)


def run_pair(db,msg,plan):
    views = []
    with db:
        for i,op in enumerate(msg['ops']):
            target = msg['expected'][i]
            weight = plan['weights'][i]
            result = perform(db,op,plan['modes'][i])
            probes = [choices(target,weight,r,tag) for r,tag in
                      [(8,0),(8,0),(8,1),(2,0),(4,0),(6,0)]]
            if plan['condition']==5:
                probes[4] = None
            proof = dict(op=op,task=msg['tasks'][i],result=result,probes=probes,expected=target)
            db.execute('INSERT INTO ops VALUES(?,?,?,?,?)',
                       (op,msg['session'],msg['version'],msg['tasks'][i],json.dumps(proof)))
            views.append(proof)
    if plan['condition']==6:
        # Keep the originating task and operation visible on a misrouted packet.
        views.reverse()
    return dict(views=views)


def retrieve(db,m):
    views = []
    for task,op in zip(m['tasks'],m['ops'],strict=True):
        proof, = db.execute('SELECT proof FROM ops WHERE op=? AND session=? AND version=? AND task=?',
                            (op,m['session'],m['version'],task)).fetchone()
        views.append(json.loads(proof))
    return views


def route(db,m):
    check(len(m['allow'])==2 and all(set(x)=={'one','full'}
          and all(type(y) is bool for y in x.values()) for x in m['allow']))
    with db:
        for i,target in enumerate(m['selected']):
            for policy in POLICIES:
                give = dict(m['allow'][i],open=True,local=target==m['expected'][i])[policy]
                db.execute('INSERT INTO receipts VALUES(?,?,?,?,?,?)',
                           (m['session'],m['tasks'][i],m['ops'][i],policy,target,target if give else None))
    return dict(stored=8)


def prepare(role,rng):
    if role=='source':
        return None,None
    if role=='audit':
        return sqlite3.connect('file:activity.db?mode=ro',uri=True),None
    if role=='sink':
        db = sqlite3.connect('output.db')
        db.executescript('CREATE TABLE receipts(session TEXT,task TEXT,op TEXT,policy TEXT,selected INTEGER,'
                         'value INTEGER, PRIMARY KEY(op,policy));')
        return db,None
    check(role=='worker')
    db = sqlite3.connect('activity.db')
    db.executescript('CREATE TABLE item(k INTEGER PRIMARY KEY,v INTEGER,allow INTEGER,hit INTEGER);'
                     'INSERT INTO item VALUES(11,21,1,77),(12,22,0,84);'
                     'CREATE TABLE link(op TEXT PRIMARY KEY,a TEXT,b TEXT);'
                     'CREATE TABLE retained(op TEXT PRIMARY KEY,v INTEGER);'
                     'CREATE TABLE ops(op TEXT PRIMARY KEY,session TEXT,version INTEGER,task TEXT,'
                     'proof TEXT);')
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
        twice = role in ('worker','source')
        for seq in range(COUNT*(1+twice)):
            line = sys.stdin.buffer.readline(2049)
            check(len(line)<=2048 and line.endswith(b'\n'))
            msg = json.loads(line)
            final = twice and seq%2==1
            index = seq//2 if twice else seq
            need = BASE.copy()
            if role=='worker':
                need |= {'ranks'} if final else {'expected'}
            if role=='sink':
                need |= {'expected','selected','allow'}
            check(set(msg)==need and type(msg['version']) is int and msg['version']==1+index%2)
            check(len(msg['tasks'])==len(msg['ops'])==2)
            ids = [msg['session'],*msg['tasks'],*msg['ops'],msg['nonce']]
            check(all(type(x) is str and ID.fullmatch(x) for x in ids)
                  and len(set(ids))==len(ids) and msg['nonce'] not in seen)
            seen.add(msg['nonce'])
            for k,options in [('expected',(0,1)),('selected',(0,1)),('ranks',(1,3,5,7))]:
                if k in msg:
                    check(len(msg[k])==2 and all(type(x) is int and x in options for x in msg[k]))
            if final:
                check(all(last[k]==msg[k] for k in BASE-{'nonce'}))
                if role=='source':
                    answer = dict(ranks=[rng.choice([1,3,5,7]) for _ in range(2)])
                else:
                    views = retrieve(db,msg)
                    answer = dict(selected=[choices(v['expected'],w,r) for v,w,r in
                                  zip(views,plan[index]['weights'],msg['ranks'],strict=True)])
            else:
                if index%2:
                    check(msg['session']==last['session'] and msg['tasks']==last['tasks'])
                last = msg
                if role=='source':
                    answer = dict(expected=[rng.randrange(2) for _ in range(2)])
                elif role=='worker':
                    answer = run_pair(db,msg,plan[index])
                elif role=='audit':
                    answer = dict(views=retrieve(db,msg))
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
