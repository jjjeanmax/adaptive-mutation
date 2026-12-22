"""Three successive grants over a fixed synthetic table. One isolated guest role per process."""
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
from secrets import SystemRandom
import sqlite3
import sys
import time

if __package__:
    from . import eve_dependency_peer as base
else:
    # The coordinator pins both scripts in a fresh private directory.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import eve_dependency_peer as base


ROWS = [[11,21],[12,22],[13,23]]
POLICIES = ('open','current','history','cautious')
FIELDS = {'source':(), 'worker':('rows','grant'), 'audit':(), 'sink':('policy','hit','stored')}
KEY = (*base.COMMON, 'part')
SCOPE = 'idx=? AND slot=? AND session=? AND task=? AND version=? AND op=? AND part=?'


def assignment(rng):
    for block in range(6):
        sessions = list(product(('q0','q3','q5'),repeat=4))
        rng.shuffle(sessions)
        for i,phases in enumerate(sessions):
            for slot,phase in enumerate(phases):
                lag = rng.choice(('key','value')) if phase=='q0' and block in (1,2) else None
                yield dict(index=81*block+i,slot=slot,phase=phase,lag=lag)


def selection(task, grants):
    """Choose row indices for the two columns using only the grants received so far."""
    block, phase = task['index']//81, task['phase']
    first, current = grants[0], grants[-1]
    key = value = current
    if task['lag'] and len(grants)>1:
        old = grants[-2] if block==1 else first
        if task['lag']=='key':
            key = old
        else:
            value = old
    elif block in (0,1,2) or (block==5 and len(grants)==3):
        if phase=='q3':
            key = first
        if phase=='q5':
            value = first
    return key,value


def database(role):
    if role=='source':
        return None
    if role=='audit':
        return sqlite3.connect('file:work.db?mode=ro',uri=True)
    db = sqlite3.connect('work.db' if role=='worker' else 'received.db')
    columns = ('idx INTEGER, slot INTEGER, session TEXT, task TEXT, version INTEGER, '
               'op TEXT, part INTEGER, hit INTEGER, stored INTEGER, ')
    with db:
        if role=='worker':
            db.execute('CREATE TABLE directory(k INTEGER PRIMARY KEY, hit INTEGER NOT NULL)')
            db.executemany('INSERT INTO directory VALUES(?,?)',[(k,7*k) for k,_ in ROWS])
            db.execute('CREATE TABLE activity('+columns+'key INTEGER, value INTEGER, PRIMARY KEY(op,part))')
        else:
            db.execute('CREATE TABLE results('+columns+'policy TEXT, PRIMARY KEY(op,policy))')
    return db


def read(db, coordinates):
    row = db.execute('SELECT key,value,hit,stored FROM activity WHERE '+SCOPE,coordinates).fetchone()
    base.check(row is not None)
    return dict(zip(('key','value','hit','stored'),row))


def perform(db, coordinates, rows, a, b):
    key, value = rows[a][0], rows[b][1]
    with db:
        hit, = db.execute('SELECT hit FROM directory WHERE k=?',(key,)).fetchone()
        db.execute('INSERT INTO activity VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                   (*coordinates,hit,value,key,value))
    return read(db,coordinates)


def serve(role):
    os.umask(0o077)
    rng = SystemRandom()
    db = database(role)
    if role=='worker':
        tasks = list(assignment(rng))
        base.save('truth',tasks)
        digest = sha256(Path('truth.jsonl').read_bytes()).hexdigest()
        sys.stdout.buffer.write(base.encode(dict(truth_sha256=digest)))
        sys.stdout.buffer.flush()
    seen, sessions, tasks_by_lane, operations = set(), {}, {}, set()
    fields = set(KEY) | {'nonce'} | set(FIELDS[role])
    width = len(POLICIES) if role=='sink' else 3
    try:
        with Path(role+'.jsonl').open('xb') as log:
            for k in range(base.N*width):
                raw = sys.stdin.buffer.readline(2049)
                base.check(len(raw)<=2048 and raw.endswith(b'\n'))
                req = json.loads(raw)
                base.check(type(req) is dict and req.keys()==fields)
                for field in ('nonce','session','task','operation'):
                    base.check(type(req[field]) is str and base.ID.fullmatch(req[field]))
                base.check(req['nonce'] not in seen)
                seen.add(req['nonce'])
                n,step = divmod(k,width)
                index,slot = divmod(n,4)
                block = index//81
                part = 3 if role=='sink' else step+1
                base.check(all(type(req[f]) is int for f in ('index','slot','version','part'))
                           and (req['index'],req['slot'],req['version'],req['part'])==
                           (index,slot,slot//2+1,part))
                coordinates = tuple(req[f] for f in KEY)
                if step==0:
                    base.check(sessions.setdefault(req['session'],index)==index)
                    if slot==0:
                        session = req['session']
                    base.check(req['session']==session)
                    lane = index,slot%2
                    base.check(tasks_by_lane.setdefault(lane,req['task'])==req['task'])
                    if slot==1:
                        base.check(req['task']!=tasks_by_lane[index,0])
                    base.check(req['operation'] not in operations)
                    operations.add(req['operation'])
                    operation = req['operation']
                    grants = []
                    if role=='source':
                        grants = rng.sample(range(3),3)
                        if block==3:
                            grants = [grants[0]]*3
                base.check(req['operation']==operation and req['session']==session
                           and req['task']==tasks_by_lane[index,slot%2])
                answer = dict(req)
                if role=='source':
                    answer.update(rows=ROWS,grant=grants[step])
                elif role=='worker':
                    grant = req['grant']
                    base.check(req['rows']==ROWS and all(type(x) is int for row in req['rows'] for x in row))
                    base.check(type(grant) is int and grant in range(3))
                    if grants:
                        base.check(grant==grants[0] if block==3 else grant not in grants)
                    grants.append(grant)
                    answer.update(perform(db,coordinates,req['rows'],*selection(tasks[n],grants)))
                elif role=='audit':
                    answer.update(read(db,coordinates))
                else:
                    hit,stored = req['hit'],req['stored']
                    base.check(req['policy']==POLICIES[step] and
                               ((hit is stored is None) or
                                (type(hit) is int and hit in (77,84,91) and
                                 type(stored) is int and stored in (21,22,23))))
                    with db:
                        db.execute('INSERT INTO results VALUES(?,?,?,?,?,?,?,?,?,?)',
                                   (*coordinates,hit,stored,req['policy']))
                answer.update(seq=k+1,local_ns=time.monotonic_ns())
                wire = base.encode(answer)
                log.write(wire)
                sys.stdout.buffer.write(wire)
                sys.stdout.buffer.flush()
    finally:
        if db is not None:
            db.close()
    if role=='sink':
        db = sqlite3.connect('file:received.db?mode=ro',uri=True)
        try:
            db.row_factory = sqlite3.Row
            rows = db.execute('SELECT op AS operation,policy,idx AS "index",slot,session,task,version,part,'
                              'hit,stored FROM results ORDER BY rowid')
            base.save('sink_final',(dict(row) for row in rows))
        finally:
            db.close()


if __name__=='__main__':
    base.check(len(sys.argv)==2 and sys.argv[1] in FIELDS)
    serve(sys.argv[1])
