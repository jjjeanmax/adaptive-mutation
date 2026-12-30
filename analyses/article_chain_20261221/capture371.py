"""In-memory matched controls for PLAN371. No live sessions or credentials."""
from itertools import product
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sqlite3
import sys
from threading import Thread
from time import perf_counter_ns as now, sleep

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from calibration369 import fit, digest, require, a, read_set
from channel368 import commit
from phase_request_exclusions import Stream
from phase_request_continuation370 import Continuation
from phase_request_lineage371 import (
    WorkOrigin, observed_change, diagnostic, preserve,
)

VIEWS = ('full','lost401','resumed')
ARMS = ('guard370','item','previous','agreement','no_parent','no_store','open_set')


def histories():
    for _,_,_,_,_,lines in read_set('train'):
        for line in lines:
            seq = tuple((op,status) for op,status,_ in line)
            for i in range(1,len(seq)):
                if seq[i-1:i+1] == (('O',401),('O',200)):
                    yield seq[:i+1]
                    break


def prepare(model, line):
    stream, signal = Stream(*model), Continuation()
    for i,(op,status) in enumerate(line):
        signal.begin(op,stream.issue(i,*a.request(op)))
        stream.finish(status)
        signal.finish(status)
    return stream,signal


def listener(inbox, output, errors):
    try:
        while True:
            work = inbox.get()
            if work is None:
                return
            ticket,signal,graph,generation,token,resource,old,new = work
            guarded = signal.suspend()[1]
            origin = graph.selected(generation,token,resource)
            change = observed_change(old,new)
            by_item,by_store,joint = diagnostic(origin,change)
            absent = graph.selected(generation,b'missing',resource)
            predictions = (guarded,by_item,by_store,joint,
                           diagnostic(absent,change)[2],
                           diagnostic(origin,observed_change(old,None))[2],
                           preserve(guarded))
            output[ticket] = (predictions, origin.name, change.name)
            output[ticket] += (now(),)
            graph.close()
    except Exception as exc:
        errors.append(exc)


def store():
    db = sqlite3.connect(':memory:', isolation_level=None)
    db.executescript("""
        PRAGMA temp_store=MEMORY;
        CREATE TABLE pending(k INTEGER PRIMARY KEY, value INTEGER);
        CREATE TABLE edges(k INTEGER PRIMARY KEY, value INTEGER);
        CREATE TABLE directory(k INTEGER PRIMARY KEY, version BLOB, value INTEGER);
    """)
    return db


def apply_value(db, k, value, extend):
    if extend:
        db.execute('INSERT INTO edges VALUES (?,?)',(k,value))
    else:
        db.execute('UPDATE pending SET value=? WHERE k=? AND value IS NULL',(value,k))


def counts(db):
    return db.execute('SELECT (SELECT COUNT(*) FROM pending WHERE value IS NULL),'
                      '(SELECT COUNT(*) FROM edges)').fetchone()


def run(db, serial, prefix, pause, parent, past, use, ticket, inbox, model, line, nonce):
    # The observer never receives the branch of apply_value, target label,
    # pause, position, order, control, or record identity.
    db.execute('DELETE FROM pending')
    db.execute('DELETE FROM edges')
    db.execute('DELETE FROM directory')
    db.executemany('INSERT INTO pending VALUES (?,NULL)',[(0,),(1,)])
    version = b'v'+prefix.to_bytes(2,'big')
    db.execute('INSERT INTO directory VALUES (1,?,?)',(version,serial))
    observe = ticket is not None
    if observe:
        stream,signal = prepare(model,line)
    launch = now()
    initial = (nonce[0],version)
    if observe:
        graph = WorkOrigin(nonce[1])
        graph.pending(*initial)
        old = counts(db)
    apply_value(db,0,serial+1,past)
    found = (nonce[2],db.execute('SELECT version FROM directory WHERE k=1').fetchone()[0])
    queue = [initial,found]
    selected = queue.pop(parent)
    copied = (nonce[3], selected[1])
    if observe:
        graph.returned(*found)
        graph.derive(*copied, (selected[0],))
        new = counts(db)
    start = now()
    if observe:
        inbox.put((ticket,signal,graph,nonce[1],*copied,old,new))
    sleep(pause/1000)
    read = now()
    at_call = stream.issue(len(line),*a.request('C')) if observe else None
    value = db.execute('SELECT value FROM directory WHERE k=1 AND version=?',
                       (copied[1],)).fetchone()[0]
    apply_value(db,1,value,use)
    # Recipient records are held separately. No call to the scorer here.
    receipt = db.execute('SELECT value, (SELECT value FROM edges WHERE k=1)'
                         ' FROM pending WHERE k=1').fetchone()
    return (launch,start,read), (value,receipt), at_call


def collect(model, prefixes):
    random = Random(371001)
    jobs = list(product(range(len(prefixes)),VIEWS,range(2)))
    jobs = [(*triple,*cross) for triple in jobs for cross in product(range(2),repeat=3)]
    random.shuffle(jobs)
    db = store()
    inbox,output,errors = SimpleQueue(),{},[]
    rows,receipts = [],[]
    worker = Thread(target=listener,args=(inbox,output,errors))
    worker.start()
    try:
        for i,(p,view,pause,item,past,use) in enumerate(jobs):
            line = prefixes[p]
            if view == 'resumed':
                line = (('G',200),)
            if view == 'lost401':
                line = line[:-2]+(('O',None),line[-1])
            nonce = tuple(random.randbytes(16) for _ in range(4))
            require(len(set(nonce))==4)
            # Same payload for all variants of this prefix.
            pair = {}
            first = random.randrange(2)
            for observe in (first,1-first):
                pair[observe] = run(db,10000+p,p,pause,item,past,use,
                                    i if observe else None,inbox,model,line,nonce)
            rows.append([p,view,pause,digest(line),first,pair[0][0],pair[1][0],pair[1][2]])
            receipts.append((pair[0][1],pair[1][1]))
    finally:
        inbox.put(None)
        worker.join()
        db.close()
    if errors:
        raise errors[0]
    require(len(output)==len(jobs))
    for i,row in enumerate(rows):
        row.extend(output[i])
    return rows,receipts


def main():
    prefixes = list(histories())
    require(len(prefixes)==48 and len(set(prefixes))==46)
    model = fit()
    rows,receipts = collect(model,prefixes)
    require(len(rows)==2304)
    seal = commit(rows,dict(prefixes=digest(prefixes),receipt_digest=digest(receipts)),
                  'seal371.json')
    require(digest(receipts)==seal['receipt_digest'])
    from score371 import score
    result = score(rows,receipts,ARMS)
    with (HERE/'results371.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**result),f,sort_keys=True,indent=2)
        f.write('\n')
    print(result['all'],flush=True)


if __name__ == '__main__':
    main()
