"""Local-only release of synthetic results. No real files or service configuration."""
import json
from pathlib import Path
from secrets import SystemRandom
import sqlite3
import sys


CASES = ['active', 'early', 'late', 'replacement']
POLICIES = ['order', 'cached', 'recheck', 'local']


def check(ok):
    if not ok:
        raise ValueError('inconsistent release evidence')


def encode(row):
    return (json.dumps(row,sort_keys=True,separators=(',',':'))+'\n').encode()


def setup(db):
    db.executescript("""
    CREATE TABLE authority(op,scenario,grant_use,active,generation,PRIMARY KEY(op,scenario));
    CREATE TABLE result(op PRIMARY KEY, actual, payload);
    CREATE TABLE received(op,scenario,policy,payload,PRIMARY KEY(op,scenario,policy));
    """)


def transfer(db, op, case, policy, selected, preliminary):
    check(policy in POLICIES)
    flags = {'order':True,'cached':selected,'recheck':selected and preliminary,'local':selected}
    # The local condition and the effect share one statement and transaction.
    sql = """INSERT INTO received(op,scenario,policy,payload)
        SELECT r.op, ?, ?, r.payload FROM result r WHERE r.op=? AND ?"""
    params = [case, policy, op, int(flags[policy])]
    if policy=='local':
        sql += """ AND EXISTS(SELECT 1 FROM authority a WHERE a.op=r.op
            AND a.scenario=? AND a.active=1 AND a.generation=1 AND a.grant_use=r.actual)"""
        params.append(case)
    sql += " ON CONFLICT(op,scenario,policy) DO NOTHING"
    with db:
        return db.execute(sql,params).rowcount


def experiment(db, reader, request, rng):
    check(set(request)=={'op','permission','actual','selected','payload'} and
          type(request['selected']) is bool and request['actual'] in ('lookup','retain') and
          request['permission'] in ('lookup','retain') and type(request['op']) is str and
          type(request['payload']) is str)
    op = request['op']
    with db:
        db.execute('INSERT INTO result VALUES(?,?,?)',(op,request['actual'],request['payload']))
    cases = CASES.copy()
    rng.shuffle(cases)
    outcomes = {}
    for case in cases:
        with db:
            db.execute('INSERT INTO authority VALUES(?,?,?,?,1)',(op,case,request['permission'],1))
            if case=='early':
                db.execute('UPDATE authority SET active=0 WHERE op=? AND scenario=?',(op,case))
        preliminary = bool(reader.execute("""SELECT count(*) FROM authority a JOIN result r
            ON a.op=r.op WHERE a.op=? AND a.scenario=? AND a.active=1 AND a.generation=1
            AND a.grant_use=r.actual""",(op,case)).fetchone()[0])
        with db:
            if case=='late':
                db.execute('UPDATE authority SET active=0 WHERE op=? AND scenario=?',(op,case))
            if case=='replacement':
                db.execute('UPDATE authority SET generation=2 WHERE op=? AND scenario=?',(op,case))
        state = reader.execute("SELECT active,generation,grant_use FROM authority WHERE op=? AND scenario=?",
                               (op,case)).fetchone()
        policies = POLICIES.copy()
        rng.shuffle(policies)
        writes = {p:[transfer(db,op,case,p,request['selected'],preliminary) for _ in range(2)]
                  for p in policies}
        seen = reader.execute("SELECT policy,payload FROM received WHERE op=? AND scenario=?",
                              (op,case)).fetchall()
        outcomes[case] = dict(state=list(state),preliminary=preliminary,changes=writes,seen=dict(seen))
    return dict(op=op,order=cases,outcomes=outcomes)


def serve():
    rng = SystemRandom()
    db = sqlite3.connect('local.db')
    setup(db)
    reader = sqlite3.connect('file:local.db?mode=ro',uri=True)
    with Path('sink.jsonl').open('xb') as journal:
        print('ready',flush=True)
        for i,row in enumerate(sys.stdin):
            check(i<120)
            request = json.loads(row)
            result = experiment(db,reader,request,rng)
            journal.write(encode(dict(request=request,reply=result)))
            journal.flush()
            sys.stdout.buffer.write(encode(result))
            sys.stdout.buffer.flush()
    with Path('final.jsonl').open('xb') as log:
        for record in reader.execute('SELECT op,scenario,policy,payload FROM received ORDER BY 1,2,3'):
            log.write(encode(record))
    reader.close()
    db.close()


if __name__ == '__main__':
    serve()
