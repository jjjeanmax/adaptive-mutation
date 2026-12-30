"""Only in-memory reads, no access control actions. See PLAN371B.md."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sys
from threading import Thread
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture371 import apply_value, counts, store, digest, commit, require
from phase_request_partial371 import partial_use

SIZES = (0,512,8192)


def publish(box, uid, event):
    box[uid] = partial_use(uid,event)
    box[uid] = (box[uid],now())


def worker(inbox, box):
    while True:
        job = inbox.get()
        if job is None:
            return
        publish(box,*job)


def serve(db, uid, val, length, first, second, observed, local_first, inbox, box):
    inp = [(k,b'v',val+k) for k in range(2)]
    db.execute('DELETE FROM pending')
    db.execute('DELETE FROM edges')
    db.execute('DELETE FROM directory')
    db.executemany('INSERT INTO pending VALUES (?,NULL)',[(0,),(1,)])
    db.executemany('INSERT INTO directory VALUES (?,?,?)',inp)
    if observed:
        old = counts(db)
    query = 'SELECT value FROM directory WHERE k=?'
    start = now()
    a = db.execute(query,(0,)).fetchone()[0]
    db.execute('BEGIN')
    apply_value(db,0,a,first)
    db.execute('COMMIT')
    applied = now()
    if observed:
        event = (uid,old,counts(db))
        if local_first:
            publish(box,uid,event)
            inbox.put((uid,event))
        else:
            inbox.put((uid,event))
            publish(box,uid,event)
    total = sum((a+j)%251 for j in range(length))
    read = now()
    b = db.execute(query,(1,)).fetchone()[0]
    apply_value(db,1,b,second)
    db.execute('INSERT INTO sums VALUES (?)',(total,))
    receipt = db.execute('SELECT p.k,p.value,e.value FROM pending p '
                         'LEFT JOIN edges e ON e.k=p.k ORDER BY p.k').fetchall()
    return (start,applied,read), (receipt,total), (event if observed else None)


def collect(n=64):
    rng = Random(37102)
    jobs = list(product(range(n),SIZES,range(2),range(2)))
    rng.shuffle(jobs)
    db = store()
    db.execute('CREATE TABLE sums(total INTEGER)')
    local,remote,inbox = {},{},SimpleQueue()
    thread = Thread(target=worker,args=(inbox,remote))
    thread.start()
    data,refs,ids = [],[],[]
    try:
        for i,(v,size,x,y) in enumerate(jobs):
            uid = rng.randbytes(16)
            ids.append(uid)
            first = rng.randrange(2)
            pair = {}
            for obs in (first,1-first):
                pair[obs] = serve(db,uid,v+701,size,x,y,obs,i%2,inbox,local)
            event = pair[1][2]
            missing = partial_use(uid,None if i%4==0 else event)
            stale = partial_use(uid+b'z',event)
            data.append([v,size,i%2,first,pair[0][0],pair[1][0],missing,stale])
            refs.append((pair[0][1],pair[1][1]))
        require([r[0] for r in db.execute('SELECT total FROM sums ORDER BY rowid')]
                ==[x[1] for ref in refs for x in ref])
    finally:
        inbox.put(None)
        thread.join()
        db.close()
    require(len(jobs)==len(local)==len(remote)==len(set(ids)))
    for row,uid in zip(data,ids):
        row.extend([local[uid],remote[uid]])
    return data,refs


def truth(receipt,v,size):
    baseline,actual = receipt
    require(baseline==actual)
    rows,total = actual
    # Verify the sum independently by counting full periods.
    times,left = divmod(size,251)
    expected = times*(250*251//2)+sum((v+701+j)%251 for j in range(left))
    require(expected==total and len(rows)==2)
    result = []
    for k,(key,settled,edge) in enumerate(rows):
        value = v+701+k
        require(k==key and (settled,edge) in ((value,None),(None,value)))
        result.append(3 if edge==value else 0)
    return tuple(result)


def score(data,refs,n=64):
    by = defaultdict(lambda:defaultdict(Counter))
    seen = set()
    for i,(row,ref) in enumerate(zip(data,refs)):
        v,size,local_first,first,control,watched,loss,stale,sync,async_ = row
        x,y = truth(ref,v,size)
        seen.add((v,size,x,y))
        c0,c1,c2 = control
        x0,x1,x2 = watched
        require(c0<=c1<=c2 and x0<=x1<=x2 and stale==9)
        require(local_first==i%2 and first in (0,1))
        require(sync[0]==async_[0] and loss==(9 if i%4==0 else sync[0]))
        for arm,(mask,at) in (
                ('local',sync), ('queue',async_), ('loss',(loss,sync[1])),
                ('stale',(stale,sync[1])), ('both',(9,sync[1]))):
            require(at>=x1 and mask in (1,8,9))
            own = at-x0<250_000_000 and at<x2
            strict = own and at-x0<c2-c0 and at-x1<c2-c1
            g = 'stable' if x==y else 'changed'
            for label,q in (('applied',x),('next',y)):
                exact = mask==1<<q
                counts_ = dict(n=1,exact=int(exact),excluded=int(not(mask & 1<<q)),
                               uncertain=int(mask==9),own=int(own and exact),
                               strict=int(strict and exact))
                for group in ('all',g,str(size),f'{size}/q{q}',f'{size}/{g}',
                              f'local_first={local_first}'):
                    by[f'{label}/{group}'][arm].update(counts_)
    require(len(data)==len(refs)==n*12 and
            seen==set(product(range(n),SIZES,(0,3),(0,3))))
    return by


def main():
    data,refs = collect()
    seal = commit(data,dict(receipt_digest=digest(refs)),'seal371b.json')
    require(digest(refs)==seal['receipt_digest'])
    result = score(data,refs)
    with (HERE/'results371b.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,by=result),f,sort_keys=True,indent=2)
        f.write('\n')
    print(result['applied/all']['local'],result['next/all']['local'])


if __name__=='__main__':
    main()
