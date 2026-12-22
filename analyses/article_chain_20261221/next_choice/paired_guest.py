"""Two-feature service contrast, in a private local fixture only."""
from hashlib import sha256
import json
import os
from pathlib import Path
from secrets import SystemRandom
import sqlite3
import sys
import time

# The isolated guest starts in a new private directory with just these two scripts.
sys.path.insert(0,str(Path(__file__).resolve().parent))
import guest as base


def weight(rng, c, extra):
    typical = [0,4] if extra else [4,0]
    if c==4:
        return rng.choice([[0,4],[4,0],[4,4]])
    if c==(3 if extra else 2):
        return rng.choice([typical,[4,4]])
    return typical


def plan_for(rng):
    for p in base.schedule(rng):
        yield dict(p,weights=[weight(rng,p['condition'],x) for x in p['extra']])


def service(mode, bits, note=0):
    """Cold copy per invocation. The planner has no access to the request."""
    db = sqlite3.connect(':memory:')
    try:
        db.execute('CREATE TABLE options(x INTEGER,y INTEGER,note INTEGER)')
        db.execute('INSERT INTO options VALUES(?,?,?)',(*bits,note))
        if mode==1:
            db.execute('CREATE TABLE positions(kind TEXT)')
            for col in ('x','y'):
                db.execute(f'INSERT INTO positions SELECT ? FROM options WHERE {col}=1',(col,))
            row = [db.execute('SELECT count(*) FROM positions WHERE kind=?',(k,)).fetchone()[0]
                   for k in ('x','y')]
            return ['items',*row]
        if mode==2:
            q = 'SELECT x IS 1,y IS 1 FROM options'
            name = 'grant'
        elif mode==3:
            q = 'SELECT x,y FROM options WHERE rowid=1'
            name = 'lookup'
        elif mode==4:
            db.execute('CREATE TABLE links AS SELECT 1 AS origin, rowid AS destination FROM options')
            q = 'SELECT x,y FROM links JOIN options ON options.rowid=links.destination WHERE origin=1'
            name = 'bridge'
        else:
            base.check(mode==5)
            db.execute('CREATE TABLE kept AS SELECT x,y FROM options')
            q = 'SELECT x,y FROM kept'
            name = 'retain'
        return [name,*db.execute(q).fetchone()]
    finally:
        db.close()


def select(target, weights, response, rank=2):
    _,x,y = response
    return base.choose([(target,rank,True,0),(1-target,0,False,0)],x*weights[0]+y*weights[1])


def run_pair(db,msg,plan):
    views = []
    with db:
        for i,op in enumerate(msg['ops']):
            target = msg['expected'][i]
            records = []
            for j,bits in enumerate([(0,0)]*3+[(1,0),(0,1),(1,1)]):
                result = service(plan['modes'][i],bits,int(j==2))
                decision = select(target,plan['weights'][i],result)
                records.append(None if plan['condition']==5 and j==4 else [result,decision])
            proof = dict(op=op,task=msg['tasks'][i],samples=records,expected=target)
            db.execute('INSERT INTO ops VALUES(?,?,?,?,?)',
                       (op,msg['session'],msg['version'],msg['tasks'][i],json.dumps(proof)))
            views.append(proof)
    if plan['condition']==6:
        views.reverse()
    return dict(views=views)


def main(role):
    rng = SystemRandom()
    if role!='worker':
        base.serve(role)
        return
    db = sqlite3.connect('activity.db')
    db.execute('CREATE TABLE ops(op TEXT PRIMARY KEY,session TEXT,version INTEGER,task TEXT,proof TEXT)')
    plan = list(plan_for(rng))
    base.save('truth',plan)
    pin = sha256(Path('truth.jsonl').read_bytes()).hexdigest()
    sys.stdout.buffer.write(base.encode(dict(truth_sha256=pin)))
    sys.stdout.buffer.flush()
    seen = set()
    with Path('worker.jsonl').open('xb') as log:
        for i,row in enumerate(plan):
            for part in (0,1):
                line = sys.stdin.buffer.readline(2049)
                base.check(len(line)<=2048 and line.endswith(b'\n'))
                m = json.loads(line)
                field,allowed = ('ranks',(1,3,5,7)) if part else ('expected',(0,1))
                base.check(set(m)==base.BASE|{field} and type(m['version']) is int and m['version']==1+i%2)
                base.check(len(m['tasks'])==len(m['ops'])==len(m[field])==2
                           and all(type(x) is int and x in allowed for x in m[field]))
                ids = [m['session'],*m['tasks'],*m['ops'],m['nonce']]
                base.check(all(type(x) is str and base.ID.fullmatch(x) for x in ids)
                           and len(set(ids))==len(ids) and m['nonce'] not in seen)
                seen.add(m['nonce'])
                if not part:
                    prior = m
                    answer = run_pair(db,m,row)
                else:
                    base.check(all(m[k]==prior[k] for k in base.BASE-{'nonce'}))
                    responses = [service(mode,(1,1)) for mode in row['modes']]
                    selected = [select(v['expected'],w,s,r) for v,w,s,r in
                                zip(base.retrieve(db,m),row['weights'],responses,m['ranks'],strict=True)]
                    answer = dict(selected=selected,responses=responses)
                raw = base.encode(dict({k:m[k] for k in sorted(base.BASE)},seq=2*i+1+part,
                                       local_ns=time.monotonic_ns(),**answer))
                log.write(raw)
                sys.stdout.buffer.write(raw)
                sys.stdout.buffer.flush()
    db.close()


if __name__=='__main__':
    os.umask(0o077)
    main(sys.argv[1])
