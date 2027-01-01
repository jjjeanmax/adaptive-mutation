"""Local synthetic dispatcher with and without holding the current replica owner."""
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
from sqlite3 import IntegrityError
import sys
from threading import Lock, Thread
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from channel368 import commit, digest
from capture429b import CASES, setup, start, worker, recipient, allocate, forecast, check
from phase_replica_reserve430 import Issuance, issue
from audit430b import score


def dispatch_db():
    db = setup()
    db.execute('CREATE TABLE reservation AS SELECT * FROM owners WHERE 0')
    for action in ('DELETE','INSERT','UPDATE'):
        db.execute(f"""CREATE TRIGGER forbid_{action} BEFORE {action} ON owners
                       WHEN EXISTS(SELECT 1 FROM reservation)
                       BEGIN SELECT RAISE(ABORT,'owner reserved'); END""")
    return db


def observer(inbox, output):
    while (item := inbox.get()) is not None:
        event, answer = item
        observed = now()
        guesses = issue(event) if type(event) is Issuance else forecast(event)
        output.put((answer,guesses,observed,now()))


def run(db, queues, observations, case, primary, value, order, apply, held, active):
    packets = start(db,case,primary,value)
    begun = now()
    if held:
        db.execute('INSERT INTO reservation SELECT * FROM owners')
    table = 'reservation' if held else 'owners'
    snapshots = db.execute('SELECT generation,cells FROM '+table+' ORDER BY w').fetchall()
    reserved = now()
    done = SimpleQueue()
    jobs = [dict(answer=[],early=[]),dict(answer=[],early=[])]
    for w in order:
        job = jobs[w]
        job['issued'] = now()
        need,grant,_ = packets[w]
        job['packet'] = Issuance(need,grant,snapshots[w])
        if active:
            observations.put((job['packet'],job['early']))
        queues[w].put((packets[w],job['answer'],done,active))
    for _ in jobs:
        w, result = done.get(timeout=10)
        jobs[w].update(result)
    requested = accepted = None
    delayed = False
    if case in ('late','late_cancel'):
        change = (1-primary,2,'cancel' if case=='late_cancel' else 'base')
        requested = now()
        try:
            allocate(db,*change)
            accepted = now()
        except IntegrityError as exc:
            if str(exc) != 'owner reserved':
                raise
            delayed = True
    for w in apply:
        rows = jobs[w]['values']
        for cell, version, data in rows:
            db.execute("""UPDATE replica SET rev=?,data=?,writer=?
                          WHERE cell=? AND rev<? AND EXISTS
                          (SELECT 1 FROM claims c JOIN owners o ON c.worker=o.w
                           JOIN started s ON s.w=o.w
                           WHERE c.worker=? AND c.rev=? AND (o.cells & c.cells & ?) != 0)""",
                       (version,data,w,cell,version,w,version,1<<cell))
        if case=='dual' and w==primary:
            db.execute('INSERT INTO second_use VALUES(?,?)',(w,sum(r[2] for r in rows)))
    applied = now()
    if held:
        db.execute('DELETE FROM reservation')
    if delayed:
        allocate(db,*change)
        accepted = now()
    finished = now()
    output = dict(log=db.execute('SELECT * FROM log ORDER BY cell').fetchall(),
                  replica=db.execute('SELECT * FROM replica ORDER BY cell').fetchall(),
                  second=db.execute('SELECT * FROM second_use ORDER BY worker').fetchall(),
                  started=db.execute('SELECT * FROM started ORDER BY w').fetchall(),
                  final=db.execute('SELECT * FROM owners ORDER BY w').fetchall())
    return jobs,output,dict(begun=begun,reserved=reserved,requested=requested,accepted=accepted,
                            delayed=delayed,applied=applied,finished=finished)


def collect(smoke):
    db,lock = dispatch_db(),Lock()
    queues = SimpleQueue(), SimpleQueue()
    observations,replies = SimpleQueue(),SimpleQueue()
    threads = [Thread(target=worker,args=(w,db,lock,queues[w],observations)) for w in range(2)]
    threads += [Thread(target=observer,args=(observations,replies)),
                Thread(target=recipient,args=(replies,))]
    for t in threads:
        t.start()
    rows = []
    layout,schedule = Random(42902),Random(43003)
    try:
        for block in range(1 if smoke else 24):
            first = block%2
            order = (first,1-first)
            primary = block//2%2
            apply = order if block//4%2 else order[::-1]
            value = layout.randrange(1,1000000)
            for case in schedule.sample(CASES,len(CASES)):
                arms = {}
                for arm in schedule.sample(('free','held','free_control','held_control'),4):
                    arms[arm] = run(db,queues,observations,case,primary,value,order,apply,
                                    arm.startswith('held'),not arm.endswith('_control'))
                rows.append((block,case,primary,order,apply,arms))
    finally:
        for q,t in zip((*queues,observations,replies),threads,strict=True):
            q.put(None)
            t.join()
        db.close()
    return rows


def main(smoke,certify,output):
    rows = collect(smoke)
    check(len(rows)==len(CASES)*(1 if smoke else 24))
    signature = digest(rows)
    seal = certify(rows,dict(repeats=1 if smoke else 24,python=sys.version.split()[0]),
                   'seal430b.json')
    check(seal['observations']==signature and seal['blocks']==len(rows))
    baseline = json.loads((HERE/'results429b.json').read_text(encoding='utf8'))
    results = score(rows,CASES,baseline)
    check(digest(rows)==signature)
    text = json.dumps(dict(seal=seal,**results),sort_keys=True,indent=1)
    if output is not None:
        with output.open('x',encoding='utf8') as f:
            f.write(text+'\n')
    else:
        check(json.loads(text)['seal']['blocks']==16)
    print('Technical check only' if smoke else 'Scored',len(rows),'sets')


if __name__=='__main__':
    check(sys.argv[1:] in (['--smoke'],['--collect']))
    if sys.argv[1]=='--smoke':
        main(True,lambda r,*_:dict(blocks=len(r),observations=digest(r)),None)
    else:
        check(not any((HERE/p).exists() for p in ('seal430b.json','results430b.json')))
        main(False,commit,HERE/'results430b.json')
