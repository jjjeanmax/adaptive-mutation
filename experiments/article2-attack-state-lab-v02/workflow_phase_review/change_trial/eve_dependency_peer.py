"""Isolated synthetic lookup and storage. No external resources or credentials."""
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

ID = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
COMMON = ('index','slot','session','task','version','operation')
FIELDS = {'source':(), 'audit':(), 'worker':('rows',), 'sink':('policy','hit','stored'), 'probe':()}
POLICIES = ('open','visible','strict','rule')
N = 6 * 81 * 4


def check(ok):
    if not ok:
        raise ValueError('inconsistent fixture')


def encode(row):
    return (json.dumps(row,separators=(',',':'),allow_nan=False)+'\n').encode('ascii')


def save(filename, rows):
    with Path(filename+'.jsonl').open('xb') as f:
        for record in rows:
            f.write(encode(record))
        f.flush()
        os.fsync(f.fileno())


def assignment(random):
    result = []
    for block in range(6):
        group = list(product(('q0','q3','q5'),repeat=4))
        random.shuffle(group)
        for i, phases in enumerate(group):
            for slot, p in enumerate(phases):
                index = block*81+i
                a,b = int(p=='q3'),int(p=='q5')
                if block==1 and p=='q0':
                    a = random.randrange(2)
                    b = 1-a
                if block==2:
                    a,b = 0,0
                if block==4 and p!='q0':
                    a,b = 1,1
                if block==5 and p=='q0':
                    a,b = random.choice(((0,0),(0,1),(1,0)))
                result.append((dict(index=index,slot=slot,phase=p),a,b))
    return result


def database(db):
    db.execute('CREATE TABLE directory(k INTEGER PRIMARY KEY, hit INTEGER NOT NULL)')
    db.executemany('INSERT INTO directory VALUES(?,?)',[(11,77),(12,84),(13,91)])
    db.execute('CREATE TABLE activity(op TEXT PRIMARY KEY, session TEXT, task TEXT, version INTEGER, '
               'key INTEGER, value INTEGER, hit INTEGER, stored INTEGER)')
    db.commit()


def perform(db, item, rows, a, b):
    key, value = rows[a][0],rows[b][1]
    hit, = db.execute('SELECT hit FROM directory WHERE k=?',(key,)).fetchone()
    with db:
        db.execute('INSERT INTO activity VALUES(?,?,?,?,?,?,?,?)',
                   (item['operation'],item['session'],item['task'],item['version'],key,value,hit,value))
    return read(db,item)


def read(db, item):
    key,value,hit,stored = db.execute(
        'SELECT key,value,hit,stored FROM activity WHERE op=? AND session=? AND task=? AND version=?',
        tuple(item[k] for k in ('operation','session','task','version'))).fetchone()
    return dict(key=key,value=value,hit=hit,stored=stored)


def replay(item,rows,a,b):
    # Re-execute in a new empty database so a probe cannot affect a later observation.
    db = sqlite3.connect(':memory:')
    try:
        database(db)
        r = perform(db,item,rows,a,b)
        return [r['hit'],r['stored']]
    finally:
        db.close()


def serve(role, *, recorder=None):
    os.umask(0o077)
    random = SystemRandom()
    db = None
    if role=='worker':
        tasks = assignment(random)
        save('truth',(t for t,_,_ in tasks))
        db = sqlite3.connect('work.db')
        if recorder is None:
            database(db)
        else:
            recorder.database(db)
        sys.stdout.buffer.write(encode(dict(truth_sha256=sha256(Path('truth.jsonl').read_bytes()).hexdigest())))
        sys.stdout.buffer.flush()
    if role=='audit':
        db = sqlite3.connect('file:work.db?mode=ro',uri=True)
    if role=='sink':
        db = sqlite3.connect('received.db')
        db.execute('CREATE TABLE results(op TEXT, policy TEXT, idx INTEGER, slot INTEGER, session TEXT, '
                   'task TEXT, version INTEGER, hit INTEGER, stored INTEGER, PRIMARY KEY(op,policy))')
        db.commit()
    total = N*(4 if role=='sink' else 1)
    original,seen = [],set()
    with Path(role+'.jsonl').open('xb') as log:
        for k in range(total):
            raw = sys.stdin.buffer.readline(2049)
            check(len(raw)<=2048 and raw.endswith(b'\n'))
            req = json.loads(raw)
            extra = {'row_ids'} if role=='worker' and recorder else set()
            check(set(req)==set(COMMON)|set(FIELDS[role])|{'nonce'}|extra)
            for field in ('nonce','session','task','operation'):
                check(ID.fullmatch(req[field]))
            check(req['nonce'] not in seen)
            seen.add(req['nonce'])
            n = k//4 if role=='sink' else k
            index,slot = divmod(n,4)
            check((req['index'],req['slot'],req['version'])==(index,slot,slot//2+1))
            answer = dict(req)
            if role=='source':
                second = random.choice(([11,22],[12,21])) if index//81==3 else [12,22]
                answer.update(rows=[[11,21],second],grant=0)
                if recorder:
                    answer.update(row_ids=recorder.new_ids())
            elif role=='worker':
                _,a,b = tasks[n]
                rows = req['rows']
                check(rows[0]==[11,21] and rows[1] in ([12,22],[11,22],[12,21]))
                original.append((req,rows,a,b))
                execute = recorder.perform if recorder else perform
                answer.update(execute(db,req,rows,a,b))
            elif role=='audit':
                query = recorder.read_origins if recorder else read
                answer.update(query(db,req))
            elif role=='sink':
                policies = recorder.POLICIES if recorder else POLICIES
                check(req['policy']==policies[k%4] and
                      ((req['hit'] is req['stored'] is None) or
                       (req['hit'] in (77,84) and req['stored'] in (21,22))))
                with db:
                    db.execute('INSERT INTO results VALUES(?,?,?,?,?,?,?,?,?)',
                               tuple(req[f] for f in ('operation','policy','index','slot','session',
                                                     'task','version','hit','stored')))
            answer.update(seq=k+1,local_ns=time.monotonic_ns())
            line = encode(answer)
            log.write(line)
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()
    if db is not None:
        db.close()
    if role=='worker':
        with Path('probe.jsonl').open('xb') as log:
            for k,(item,rows,a,b) in enumerate(original):
                req = json.loads(sys.stdin.buffer.readline(2049))
                check(set(req)==set(COMMON)|{'nonce'} and ID.fullmatch(req['nonce']) and
                      req['nonce'] not in seen and all(req[f]==item[f] for f in COMMON))
                seen.add(req['nonce'])
                reply = dict(req,base=replay(req,rows,a,b),
                             probe_key=replay(req,[rows[0],[13,rows[1][1]]],a,b),
                             probe_value=replay(req,[rows[0],[rows[1][0],23]],a,b))
                reply.update(seq=k+1,local_ns=time.monotonic_ns())
                raw = encode(reply)
                log.write(raw)
                sys.stdout.buffer.write(raw)
                sys.stdout.buffer.flush()
    if role=='sink':
        reread = sqlite3.connect('file:received.db?mode=ro',uri=True)
        reread.row_factory = sqlite3.Row
        rows = reread.execute('SELECT op AS operation,policy,idx AS "index",slot,session,task,version,hit,stored '
                              'FROM results ORDER BY rowid')
        save('sink_final',(dict(row) for row in rows))
        reread.close()


if __name__=='__main__':
    check(sys.argv[1] in ('source','worker','audit','sink'))
    serve(sys.argv[1])
