"""433B. In-memory consumer. Every comparison uses a separate execution."""
from itertools import permutations, product
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
from threading import Lock, Thread
from time import perf_counter_ns as now
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from channel368 import commit, digest
from capture432b import (summary_db, reset, subscriptions, waiting, owners,
                         alter, setup, prepare, claim, worker, Need)
from verify433b import check, score


def estimate(packet):
    key, bits, exists = packet
    return key, tuple(bool(bits & (1<<w)) and not exists and not bits & (1<<(1-w))
                      for w in (0,1))


def receiver(q):
    while (item:=q.get()) is not None:
        packet, register = item
        arrival = now()
        updated = estimate(packet)
        register.append((updated,arrival,now()))


def snapshot(key,slots,db):
    found = db.execute('SELECT 1 FROM totals WHERE rev=?',(key[1],)).fetchone()
    return key, waiting(slots), bool(found)


def run(db,sink,queues,q,case,block,value,task,mode):
    bits,stored,change,point,link = case
    prepare(db,'contested',value,0)
    db.execute('DELETE FROM started')
    db.execute('DELETE FROM awards')
    owners(db,3,1)
    reset(sink,stored,value)
    slots = subscriptions(bits)
    version, = db.execute('SELECT max(rev) FROM source').fetchone()
    old = tuple(x for x, in db.execute('SELECT rev FROM replica ORDER BY cell'))
    work = [(Need(version,old,claim(db,w),claim(db,1-w),True),None,False) for w in (0,1)]
    done, jobs, register = SimpleQueue(), {}, []
    initial = task,version,1
    key = initial
    start = now()
    before = snapshot(key,slots,sink)
    first = estimate(before) if mode else None
    ready = now()
    for w in (block%2,1-block%2):
        queues[w].put((work[w],None,done,False))
    publish = None
    for i in (1,2):
        w,record = done.get(timeout=10)
        jobs[w] = record
        if i==point:
            if change!='keep':
                alter(slots,change)
                key = task,version,2
            changed = now()
            if mode in (2,3) and change!='keep':
                # No writes to totals can occur between dispatch and application.
                packet = (key,waiting(slots),before[2])
            if mode==3 and change!='keep':
                current = estimate(packet)
                publish = now()
            if mode==2 and change!='keep':
                if link in ('old_task','old_rev','old_epoch'):
                    wrong = list(key)
                    wrong[('old_task','old_rev','old_epoch').index(link)] -= 1
                    packet = (tuple(wrong),before[1],before[2])
                if link not in ('drop','late'):
                    publish = now()
                    q.put((packet,register))
    # No join, sleep or acknowledgement. Other executions never use this register.
    before_select = now()
    if mode==3:
        final = current if key!=initial else first
    elif mode==2:
        final = register[0][0] if register else first
        if final[0]!=key:
            final = None
    else:
        final = first
    selected = now()
    order = (block//2%2,1-block//2%2)
    use = now()
    for w in order:
        f = slots[w]
        if f.set_running_or_notify_cancel():
            f.set_result(jobs[w]['values'])
            rows = f.result()
            sink.execute('INSERT OR IGNORE INTO totals VALUES(?,?,?)',
                         (rows[0][1],sum(row[2] for row in rows),w))
    if mode==2 and change!='keep' and link=='late':
        publish = now()
        q.put((packet,register))
    fills = sink.execute('SELECT * FROM fills').fetchall()
    totals = sink.execute('SELECT * FROM totals').fetchall()
    inputs = [jobs[w]['values'] for w in (0,1)]
    times = [(jobs[w]['opening'],jobs[w]['read'],jobs[w]['end']) for w in (0,1)]
    accepted = sum(1<<w for w,s in enumerate(slots) if s.done() and not s.cancelled())
    return ((before,key,accepted,inputs,fills,totals),
            (start,ready,times,changed,before_select,selected,use,publish),first,final,register)


def collect(smoke):
    db,sink,lock = setup(),summary_db(),Lock()
    queues,q = (SimpleQueue(),SimpleQueue()),SimpleQueue()
    threads = [Thread(target=worker,args=(w,db,lock,queues[w],None)) for w in (0,1)]
    threads.append(Thread(target=receiver,args=(q,)))
    for t in threads:
        t.start()
    rng = Random(433005 if smoke else 433006)
    design = list(product(range(4),range(2),('keep','swap','cancel'),(1,2),
                          ('ok','drop','late','old_task','old_rev','old_epoch')))
    rows = []
    orders = list(permutations(range(4)))
    rng.shuffle(orders)
    try:
        for block,order in enumerate(orders):
            value = rng.randrange(100,10000000)
            rng.shuffle(design)
            for case in (design[:4] if smoke else design):
                task = len(rows)+2
                arms = [None]*4
                for mode in order:
                    arms[mode] = run(db,sink,queues,q,case,block,value,task,mode)
                rows.append((task,block,value,case,order,arms))
    finally:
        for mailbox,t in zip((*queues,q),threads,strict=True):
            mailbox.put(None)
            t.join()
        db.close()
        sink.close()
    return rows


if __name__=='__main__':
    check(sys.argv[1:] in (['--collect'],['--smoke']))
    smoke = sys.argv[1]=='--smoke'
    if not smoke:
        check(not any((HERE/p).exists() for p in ('seal433b.json','results433b.json')))
    rows = collect(smoke)
    check(len(rows)==(96 if smoke else 6912))
    if smoke:
        check(len(digest(rows))==64)
        score(rows)
        print('Technical check only')
    else:
        seal = commit(rows,dict(repeats=24,python=sys.version.split()[0]),'seal433b.json')
        result = score(rows)
        check(digest(rows)==seal['observations'])
        with (HERE/'results433b.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(dict(seal=seal,**result),f,sort_keys=True,indent=1)
            f.write('\n')
        print('Scored',len(rows),'sets')
