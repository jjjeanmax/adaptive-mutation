"""Local SQL operations and passive receipt measurements only."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys
import threading
import time
import subprocess

sys.path.insert(0, str(Path(__file__).resolve().parent))
from workflow_phase_review.task_continuation import ARMS, predict

now = time.perf_counter_ns
TABLES = ('listing', 'admission', 'catalogue', 'section', 'kept')


def wire(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode()


def digest(raw):
    return sha256(raw).hexdigest()


def check(ok):
    if not ok:
        raise ValueError('inconsistent observation')


def issue(db, role, incoming, log):
    published = []
    for key, chain in incoming:
        tx = key[3]
        with db:
            db.executemany('INSERT INTO history VALUES(?,?,?)',
                           [(tx, i+1, json.dumps(v)) for i, v in enumerate(chain)])
        rows = list(db.execute('SELECT rev, value FROM history WHERE tx=? ORDER BY rev', (tx,)))
        current = [json.loads(v) for _,v in rows]
        check(current == chain)
        log.append(dict(attempt=key, chain=current, registered=now()))
        source = {'owner':'notice', 'order':'route', 'budget':'budget'}[role]
        for rev, value in rows:
            # The owner's actual choice is never released by the notice channel.
            published.append(dict(attempt=key, version=rev, source=source,
                                  value=None if role=='owner' else json.loads(value)))
    return published


def init(db, page):
    db.execute('CREATE TABLE inbox(k PRIMARY KEY, body)')
    db.execute('INSERT INTO inbox VALUES(?,?)', page)
    db.execute('CREATE TABLE service(id PRIMARY KEY, units)')
    db.executemany('INSERT INTO service VALUES(?,0)', [(i,) for i in range(3)])
    for table in TABLES:
        db.execute('CREATE TABLE '+table+'(k, result)')
    db.commit()


def perform(db, handler):
    # Every current operation first reads the very same (key, body) row.
    key, body = db.execute('SELECT k,body FROM inbox').fetchone()
    before = counts(db)
    if handler == 1:
        db.execute('INSERT INTO listing SELECT k,length(k) FROM inbox')
    elif handler == 2:
        db.execute('INSERT INTO admission SELECT k,body IS NOT NULL FROM inbox')
    elif handler == 3:
        db.execute('INSERT INTO catalogue SELECT k,k=? FROM inbox', (key,))
    elif handler == 4:
        db.execute("INSERT INTO section VALUES(?,'from_a_to_b')", (key,))
    else:
        check(handler == 5)
        db.execute('INSERT INTO kept VALUES(?,?)', (key,body))
    return dict(before=before, after=counts(db))


def counts(db):
    return [db.execute('SELECT count(*) FROM '+t).fetchone()[0] for t in TABLES]


def execute(db, rec, gate, current, account):
    gate.wait()
    limit = rec['opened'] + 6_000_000
    while (rest := limit - now()) > 0:
        time.sleep(rest / 1e9)
    rec['start'] = now()
    with db:
        rec['effect'] = perform(db, current)
        db.execute('UPDATE service SET units=units+1 WHERE id=?', (account,))
    rec['finish'] = now()
    rec['units'] = [v for v, in db.execute('SELECT units FROM service ORDER BY id')]
    rec['rows'] = [list(db.execute('SELECT * FROM '+t+' ORDER BY rowid')) for t in TABLES]


def reader():
    print('ready', flush=True)
    for line in sys.stdin.buffer:
        payload, methods = json.loads(line)
        check(sorted(methods) == sorted(ARMS))
        for m in methods:
            result = dict(attempt=payload['attempt'], lab=predict(payload, m, exercise=True),
                          public=predict(payload, m))
            sys.stdout.buffer.write(wire([m, result]))
            sys.stdout.buffer.flush()


def deliver(proc, data):
    page, accounts, dest, pair, methods = data
    gate = threading.Event()
    with closing(sqlite3.connect(':memory:', check_same_thread=False)) as a, \
            closing(sqlite3.connect(':memory:', check_same_thread=False)) as b:
        recs, threads, feeds, delayed = [], [], [], []
        for db, (attempt, prior, current, hide, records, late) in zip((a,b), pair):
            init(db, page)
            with db:
                previous = perform(db, prior)
            record = dict(attempt=attempt, page=page, prior=previous, ready=now())
            recs.append(record)
            threads.append(threading.Thread(target=execute, args=(db,record,gate,current,dest)))
            threads[-1].start()
            events = [dict(e, received=now()) for e in records]
            if not hide:
                growth = [y-x for x,y in zip(previous['before'],previous['after'])]
                events.append(dict(attempt=attempt, source='previous', version=1, value=growth, received=now()))
            feeds.append(events)
            delayed.append(late)
        opened = now()
        for rec in recs:
            rec['opened'] = opened
        gate.set()
        try:
            cut = now()
            payloads = [dict(attempt=r['attempt'], accounts=accounts, cut=cut,
                             request={'read':'page','destination':accounts[dest]},
                             events=[e for e in feed if e['received'] < cut])
                        for r,feed in zip(recs, feeds)]
            for p,child in zip(payloads,proc):
                child.stdin.write(wire([p,methods]))
                child.stdin.flush()
            # Delayed documents arrive to the local reader mailbox after the
            # immutable cut. They are logged but cannot rewrite that decision.
            arrivals = [[dict(e, received=now()) for e in batch] for batch in delayed]
            outputs = {}
            for m in methods:
                answers = []
                for child,r in zip(proc,recs):
                    arm,answer = json.loads(child.stdout.readline())
                    check(arm==m and answer['attempt']==r['attempt'])
                    answers.append(answer)
                ack = digest(wire(answers))
                outputs[m] = dict(received=now(), answers=answers, ack=ack)
        finally:
            for th in threads:
                th.join()
        check(all('rows' in r for r in recs))
        return dict(opened=opened,cut=cut,input=payloads,late=arrivals,outputs=outputs),recs


def main(role):
    log = []
    db = sqlite3.connect(':memory:')
    db.execute('CREATE TABLE history(tx,rev,value,PRIMARY KEY(tx,rev))')
    if role == 'receiver':
        proc = [subprocess.Popen([sys.executable,'-IBS','-u',__file__,'reader'],
                                stdin=subprocess.PIPE,stdout=subprocess.PIPE) for _ in range(2)]
        check(all(child.stdout.readline().strip()==b'ready' for child in proc))
    info=time.get_clock_info('perf_counter')
    print(json.dumps(dict(role=role,python=sys.version.split()[0],clock=info.implementation,
                          resolution=info.resolution,utc_ns=time.time_ns())))
    for line in sys.stdin.buffer:
        op,data=json.loads(line)
        start=now()
        if op=='audit':
            out=log
        elif role=='receiver':
            check(op=='pair')
            out,recs=deliver(proc,data)
            log.extend(recs)
        else:
            check(op==role)
            out=issue(db,role,data,log)
        sys.stdout.buffer.write(wire([start,now(),out]))
        sys.stdout.buffer.flush()
    if role=='receiver':
        for child in proc:
            child.stdin.close()
            check(child.wait(timeout=10)==0)
    db.close()


if __name__=='__main__':
    if sys.argv[1]=='reader':
        reader()
    else:
        main(sys.argv[1])
