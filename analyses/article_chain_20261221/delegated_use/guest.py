"""Two synthetic SQLite services and a separate read-only process. No production data."""
from hashlib import sha256
import json
from pathlib import Path
from secrets import SystemRandom
import sqlite3
import sys


def check(ok):
    if not ok:
        raise ValueError('inconsistent observation')


def encode(r):
    return (json.dumps(r, separators=(',', ':'), sort_keys=True)+'\n').encode()


def digest(raw):
    return sha256(raw).hexdigest()


def values(i):
    return 'index-'+str(i), 'data-'+str(i)


def init(db):
    db.executescript("""
        CREATE TABLE catalog(k PRIMARY KEY,v);
        CREATE TABLE found(op,i,k,hit,PRIMARY KEY(op,i));
        CREATE TABLE copies(op,i,id,v,PRIMARY KEY(op,i));
    """)
    db.executemany('INSERT INTO catalog VALUES(?,?)', [values(i) for i in (1,2)])
    db.commit()


def perform(db, op, action):
    parts = []
    with db:
        for i in (1,2):
            k,v = db.execute('SELECT k,v FROM catalog ORDER BY k LIMIT 1 OFFSET ?', (i-1,)).fetchone()
            if action == 'lookup':
                hit, = db.execute('SELECT k FROM catalog WHERE k=?',(k,)).fetchone()
                db.execute('INSERT INTO found VALUES(?,?,?,?)',(op,i,k,hit))
                result = [k,hit,None]
            else:
                check(action == 'retain')
                db.execute('INSERT INTO copies VALUES(?,?,?,?)',(op,i,'saved',v))
                result = [v,None,'saved']
            parts.append([k,v,*result])
    return parts


def audit(db, op):
    result = db.execute("""
        SELECT i,k,hit,NULL FROM found WHERE op=?
        UNION ALL SELECT i,v,NULL,id FROM copies WHERE op=? ORDER BY i
    """,(op,op)).fetchall()
    check([x[0] for x in result]==[1,2])
    return [list(x[1:]) for x in result]


def serve(role):
    check(role in ('authority','executor','audit'))
    choices = ['lookup','retain']*60
    SystemRandom().shuffle(choices)
    if role == 'audit':
        db = sqlite3.connect('file:use.db?mode=ro', uri=True)
    else:
        db = sqlite3.connect('use.db')
        if role == 'authority':
            db.execute('CREATE TABLE rights(op PRIMARY KEY, permission)')
        else:
            init(db)
    with Path(role+'.jsonl').open('xb') as journal:
        print('ready',flush=True)
        for i,line in enumerate(sys.stdin):
            req = json.loads(line)
            check(set(req)=={'op','nonce'} and i<120)
            op = req['op']
            if role == 'authority':
                with db:
                    db.execute('INSERT INTO rights VALUES(?,?)',(op,choices[i]))
                result, = db.execute('SELECT permission FROM rights WHERE op=?',(op,)).fetchone()
            elif role == 'executor':
                result = perform(db,op,choices[i])
            else:
                result = audit(db,op)
            raw = encode(dict(req,result=result))
            journal.write(raw)
            journal.flush()
            sys.stdout.buffer.write(raw)
            sys.stdout.buffer.flush()
            if role == 'executor':
                # The third unit stays pending until the decision reaches
                # the coordinator. It does not depend on either verdict.
                ack = json.loads(sys.stdin.readline())
                check(ack == {'complete':op})
                db.execute('SELECT count(*) FROM catalog').fetchone()
                journal.write(encode(ack))
                print('done',flush=True)
    db.close()


if __name__ == '__main__':
    serve(sys.argv[1])
