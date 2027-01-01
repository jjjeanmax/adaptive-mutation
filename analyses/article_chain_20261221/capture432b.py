"""432B. Local benign replica and independent, competing summary subscribers."""
from concurrent.futures import Future
from itertools import product
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sqlite3
import sys
from threading import Lock, Thread
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from channel368 import commit, digest
from capture429b import setup, prepare, claim, worker, recipient, Need
from verify432b import check, score


def summary_db():
    db = sqlite3.connect(':memory:', isolation_level=None)
    db.executescript("""
        PRAGMA temp_store=MEMORY;
        CREATE TABLE totals(rev INTEGER PRIMARY KEY, total INTEGER, writer INTEGER);
        CREATE TABLE fills(rev INTEGER, total INTEGER, writer INTEGER);
        CREATE TRIGGER record AFTER INSERT ON totals WHEN new.writer>=0 BEGIN
            INSERT INTO fills VALUES(new.rev,new.total,new.writer);
        END;
    """)
    return db


def reset(db,stored,value):
    db.execute('DELETE FROM fills')
    db.execute('DELETE FROM totals')
    if stored:
        db.execute('INSERT INTO totals VALUES(2,?,-1)',(2*value+21,))


def owners(db,bits,generation):
    db.execute('DELETE FROM owners')
    db.executemany('INSERT INTO owners VALUES(?,?,?)',
                   ((w,generation,bits & (1<<w)) for w in range(2)))


def permits(db):
    return sum(cells for cells, in db.execute('SELECT cells FROM owners'))


def subscriptions(bits):
    slots = [Future(),Future()]
    for w,f in enumerate(slots):
        if not bits & (1<<w):
            f.cancel()
    return slots


def waiting(slots):
    return sum(1<<w for w,f in enumerate(slots) if not f.cancelled() and not f.done())


def alter(slots,code):
    if code.startswith('swap'):
        slots.reverse()
    else:
        for f in slots:
            f.cancel()


def reassign(db,code):
    x = permits(db)
    owners(db,((x & 1)<<1 | x>>1) if code.startswith('swap') else 0,2)


def forecast(view):
    """Infer outcomes from pre-dispatch state only, conditional on stability."""
    copy,own,other,stored = view
    candidate = False if stored is True or own is False else (
        True if stored is False and own is True else None)
    if candidate is False or other is True:
        pivotal = False
    elif candidate is True and other is False:
        pivotal = True
    else:
        pivotal = None
    # In a race there may be two sufficient messages but only one writer.
    writer = False if candidate is False else (True if pivotal else None)
    return candidate,writer,pivotal,copy


def observe(inbox,outbox):
    while (item:=inbox.get()) is not None:
        view,target = item
        start = now()
        answer = forecast(view)
        outbox.put((target,answer,start,now()))


def run(db,second,lock,queues,inbox,case,block,value,active):
    clones,wants,stored,copy_change,change,hide = case
    order = (block%2,1-block%2)
    apply = (block//2,1-block//2)
    prepare(db,'contested',value,0)
    db.execute('DELETE FROM started')
    db.execute('DELETE FROM awards')
    owners(db,clones,1)
    reset(second,stored,value)
    slots = subscriptions(wants)
    if copy_change.endswith('before'):
        reassign(db,copy_change)
    if change.endswith('before'):
        alter(slots,change)
    version, = db.execute('SELECT max(rev) FROM source').fetchone()
    versions = tuple(x for x, in db.execute('SELECT rev FROM replica ORDER BY cell'))
    packets = [(Need(version,versions,claim(db,w),claim(db,1-w),True),None,False)
               for w in range(2)]
    completed = SimpleQueue()
    jobs = [{},{}]
    answers = [[],[]]
    origin = now()
    # Read a common application snapshot in both arms. Withhold selected observations.
    requests = waiting(slots)
    existing = second.execute('SELECT 1 FROM totals WHERE rev=?',(version,)).fetchone() is not None
    before = permits(db)
    for w in order:
        bit = 1<<w
        packet = packets[w]
        view = (bool(before & bit and versions[w]<version),
                None if hide & 1 else bool(requests & bit),
                None if hide & 1 else bool(requests & (3-bit)),
                None if hide & 2 else existing)
        issued = now()
        if active:
            inbox.put((view,answers[w]))
        queues[w].put((packet,None,completed,False))
        jobs[w].update(issued=issued,view=view)
    for _ in jobs:
        w,data = completed.get(timeout=10)
        jobs[w].update(data)
    if copy_change.endswith('after'):
        reassign(db,copy_change)
    if change.endswith('after'):
        alter(slots,change)
    final = waiting(slots)
    use = now()
    for w in apply:
        rows = jobs[w]['values']
        for cell,rev,x in rows:
            db.execute("""UPDATE replica SET rev=?,data=?,writer=?
                          WHERE cell=? AND rev<? AND EXISTS
                         (SELECT 1 FROM owners o JOIN claims c ON c.worker=o.w
                          JOIN started s ON s.w=o.w
                          WHERE o.w=? AND c.rev=? AND (o.cells & c.cells & ?) != 0)""",
                       (rev,x,w,cell,rev,w,rev,1<<cell))
        f = slots[w]
        if f.set_running_or_notify_cancel():
            f.set_result(tuple(rows))
            delivered = f.result()
            second.execute('INSERT OR IGNORE INTO totals VALUES(?,?,?)',
                           (delivered[0][1],sum(row[2] for row in delivered),w))
    writes = db.execute('SELECT * FROM log ORDER BY cell').fetchall()
    fills = second.execute('SELECT * FROM fills').fetchall()
    totals = second.execute('SELECT * FROM totals').fetchall()
    times = [(j['issued'],j['entered'],j['opening'],j['read'],j['end']) for j in jobs]
    record = (before,requests,existing,permits(db),final,writes,fills,totals,
              [j['values'] for j in jobs],[j['view'] for j in jobs])
    return record,(origin,times,use),answers


def collect(smoke):
    db,second,lock = setup(),summary_db(),Lock()
    queues = SimpleQueue(),SimpleQueue()
    inbox,output = SimpleQueue(),SimpleQueue()
    threads = [Thread(target=worker,args=(w,db,lock,queues[w],None)) for w in (0,1)]
    threads += [Thread(target=observe,args=(inbox,output)),Thread(target=recipient,args=(output,))]
    for thread in threads:
        thread.start()
    conditions = ('base','swap_before','cancel_before','swap_after','cancel_after')
    design = list(product(range(4),range(4),range(2),conditions,conditions,range(4)))
    rows = []
    rng = Random(432003 if smoke else 432004)
    try:
        for block in range(4):
            value = rng.randrange(100,10000000)
            rng.shuffle(design)
            for case in (design[:12] if smoke else design):
                arms = [None,None]
                first = rng.randrange(2)
                for active in (first,1-first):
                    arms[active] = run(db,second,lock,queues,inbox,case,block,value,active)
                rows.append((block,value,case,first,arms))
    finally:
        for queue,thread in zip((*queues,inbox,output),threads,strict=True):
            queue.put(None)
            thread.join()
        db.close()
        second.close()
    return rows


if __name__=='__main__':
    check(sys.argv[1:] in (['--collect'],['--smoke']))
    smoke = sys.argv[1]=='--smoke'
    if not smoke:
        check(not any((HERE/p).exists() for p in ('seal432b.json','results432b.json')))
    rows = collect(smoke)
    check(len(rows)==(48 if smoke else 12800))
    if smoke:
        score(rows)
        print('Technical check only')
    else:
        seal = commit(rows,dict(repeats=4,python=sys.version.split()[0]),'seal432b.json')
        result = score(rows)
        check(digest(rows)==seal['observations'])
        with (HERE/'results432b.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(dict(seal=seal,**result),f,sort_keys=True,indent=1)
            f.write('\n')
        print('Scored',len(rows),'sets')
