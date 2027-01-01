"""Memory-only replica work. Predict asynchronously after dequeue."""
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
from threading import Lock, Thread
from time import perf_counter_ns as now
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from channel368 import commit, digest
from capture428b import database, prepare, claim, check
from phase_replica_dispatch429 import Dispatch, Need, forecast
from audit429b import score

CASES = ('base', 'repeat', 'dual', 'early', 'late', 'cancel', 'late_cancel',
         'missing_grant', 'missing_receipt', 'outage', 'stale', 'stale_only',
         'changed', 'current', 'continuation', 'split')


def setup():
    db = database()
    db.executescript("""
        CREATE TABLE owners(w INTEGER PRIMARY KEY, generation INTEGER, cells INTEGER);
        CREATE TABLE awards(w INTEGER, generation INTEGER, cells INTEGER);
        CREATE TRIGGER record_award AFTER INSERT ON owners BEGIN
            INSERT INTO awards VALUES(new.w,new.generation,new.cells);
        END;
        CREATE TABLE started(w INTEGER PRIMARY KEY, generation INTEGER, cells INTEGER);
    """)
    return db


def allocate(db, first, rev, kind):
    db.execute('DELETE FROM owners')
    grants = (1,2) if kind == 'split' else (0,0) if kind == 'cancel' else (3,0)
    db.executemany('INSERT INTO owners VALUES(?,?,?)',
                   ((first,rev,grants[0]),(1-first,rev,grants[1])))


def start(db, case, primary, value):
    prepare(db, case, value, primary)
    db.execute('INSERT OR IGNORE INTO claims VALUES(?,2,3)', (1-primary,))
    if case == 'cancel':
        db.execute('INSERT INTO claims VALUES(?,2,3)', (primary,))
    db.execute('DELETE FROM started')
    db.execute('DELETE FROM awards')
    allocate(db,primary,1,'split' if case in ('split','continuation') else 'base')
    if case in ('early','stale','stale_only','cancel'):
        allocate(db,1-primary,2,case)
    version, = db.execute('SELECT max(rev) FROM source').fetchone()
    copy = tuple(x for x, in db.execute('SELECT rev FROM replica ORDER BY cell'))
    packets = []
    for w in range(2):
        grants = db.execute('SELECT generation,cells FROM awards WHERE w=? ORDER BY generation',
                            (w,)).fetchall()
        grant = grants[0] if case in ('stale','stale_only') else grants[-1]
        if case in ('missing_grant','outage'):
            grant = None
        lose = case in ('missing_receipt','outage','stale_only')
        packets.append((Need(version, copy, claim(db,w), claim(db,1-w), True), grant, lose))
    return packets


def worker(w, db, lock, inbox, observations):
    while (task := inbox.get()) is not None:
        entered = now()
        packet, answer, done, active = task
        need, grant, lose = packet
        with lock:
            receipt = db.execute("""INSERT INTO started SELECT * FROM owners WHERE w=?
                                    RETURNING generation,cells""",(w,)).fetchone()
            generation, = db.execute('SELECT max(generation) FROM owners').fetchone()
        event = Dispatch(need,generation,grant,None if lose else receipt)
        stamp = now()
        if active:
            observations.put((event,answer))
        opening = now()
        with lock:
            versions = db.execute("""SELECT s.rev,r.rev FROM source s JOIN replica r
                                     USING(cell) ORDER BY s.cell""").fetchall()
            check(versions==[(need.source,old) for old in need.replicas])
            read = now()
            values = db.execute('SELECT cell,rev,data FROM source ORDER BY cell').fetchall()
            end = now()
        done.put((w,dict(entered=entered,receipt=receipt,stamp=stamp,event=event,
                         opening=opening,read=read,values=values,end=end)))


def observer(inbox, output):
    while (item := inbox.get()) is not None:
        event, answer = item
        observed = now()
        guesses = forecast(event)
        output.put((answer,guesses,observed,now()))


def recipient(inbox):
    while (item := inbox.get()) is not None:
        received = now()
        answer, guesses, observed, sent = item
        answer.append((guesses,observed,sent,received))


def run(db, queues, case, primary, value, order, apply, active):
    packets = start(db,case,primary,value)
    done = SimpleQueue()
    jobs = [dict(answer=[]),dict(answer=[])]
    for w in order:
        jobs[w]['issued'] = now()
        queues[w].put((packets[w],jobs[w]['answer'],done,active))
    for _ in jobs:
        w, result = done.get(timeout=10)
        jobs[w].update(result)
    if case in ('late','late_cancel'):
        allocate(db,1-primary,2,'cancel' if case == 'late_cancel' else 'base')
    for w in apply:
        rows = jobs[w]['values']
        for cell, version, data in rows:
            db.execute("""UPDATE replica SET rev=?,data=?,writer=?
                          WHERE cell=? AND rev<? AND EXISTS
                          (SELECT 1 FROM claims c JOIN owners o ON c.worker=o.w
                           JOIN started s ON s.w=o.w
                           WHERE c.worker=? AND c.rev=? AND (o.cells & c.cells & ?) != 0)""",
                       (version,data,w,cell,version,w,version,1<<cell))
        if case == 'dual' and w == primary:
            db.execute('INSERT INTO second_use VALUES(?,?)',(w,sum(r[2] for r in rows)))
    output = dict(log=db.execute('SELECT * FROM log ORDER BY cell').fetchall(),
                  replica=db.execute('SELECT * FROM replica ORDER BY cell').fetchall(),
                  second=db.execute('SELECT * FROM second_use ORDER BY worker').fetchall(),
                  started=db.execute('SELECT * FROM started ORDER BY w').fetchall())
    return jobs, output


def collect(smoke):
    db, lock = setup(), Lock()
    queues = SimpleQueue(), SimpleQueue()
    observations, replies = SimpleQueue(), SimpleQueue()
    threads = [Thread(target=worker,args=(w,db,lock,queues[w],observations)) for w in range(2)]
    threads += [Thread(target=observer,args=(observations,replies)),
                Thread(target=recipient,args=(replies,))]
    for t in threads:
        t.start()
    rows = []
    layout, schedule = Random(42902), Random(42903)
    try:
        for block in range(1 if smoke else 24):
            # Balance arbitration against both issue and application order.
            first = block % 2
            order = (first,1-first)
            primary = block//2 % 2
            apply = order if block//4 % 2 else order[::-1]
            value = layout.randrange(1,1000000)
            for case in schedule.sample(CASES,len(CASES)):
                arms = {}
                for arm in schedule.sample(('live','control'),2):
                    arms[arm] = run(db,queues,case,primary,value,order,apply,arm=='live')
                rows.append((block,case,primary,order,apply,arms))
    finally:
        for q,t in zip((*queues,observations,replies),threads,strict=True):
            q.put(None)
            t.join()
        db.close()
    return rows


def main(smoke, certify, output):
    rows = collect(smoke)
    check(len(rows) == len(CASES)*(1 if smoke else 24))
    signature = digest(rows)
    seal = certify(rows,dict(repeats=1 if smoke else 24,python=sys.version.split()[0]),
                   'seal429b.json')
    check(seal['observations'] == signature and seal['blocks'] == len(rows))
    results = score(rows,CASES)
    check(digest(rows) == signature)
    text = json.dumps(dict(seal=seal,**results),sort_keys=True,indent=1)
    if output is not None:
        with output.open('x',encoding='utf8') as f:
            f.write(text+'\n')
    else:
        check(json.loads(text)['seal']['blocks']==16)
    print('Technical check only' if smoke else 'Scored',len(rows),'paired executions')


if __name__ == '__main__':
    check(sys.argv[1:] in (['--smoke'],['--collect']))
    if sys.argv[1]=='--smoke':
        main(True,lambda r,*_:dict(blocks=len(r),observations=digest(r)),None)
    else:
        check(not any((HERE/p).exists() for p in ('seal429b.json','results429b.json')))
        main(False,commit,HERE/'results429b.json')
